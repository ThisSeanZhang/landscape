use arc_swap::ArcSwap;
use landscape_common::LANDSCAPE_DEFAULE_DHCP_V4_SERVER_PORT;
use landscape_common::domain::wan::link::{
    LinkStateHandle, V4Runtime, WanUpstreamDns, WanV4Lease, swap_if_changed,
};
use landscape_common::net_proto::udp::dhcp::{DhcpV4Message, DhcpV4Option, DhcpV4OptionCode};
use landscape_common::service::{ServiceHandle, ServiceStatus};
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, sleep_until};

use super::fsm::{DhcpV4Fsm, FsmAction, FsmEvent, LeaseParams};
use super::socket::AdaptiveDhcpV4Socket;
use super::system::{self, AppliedAddr};
use super::{DhcpV4ClientServiceRuntimeConfig, DhcpV4ClientServices};

const SOCKET_RETRY: Duration = Duration::from_secs(1);

#[async_trait::async_trait]
pub(crate) trait DhcpV4Io: Send {
    fn update_lease(&mut self, ip: Option<Ipv4Addr>) -> io::Result<()>;
    fn udp_bound(&self) -> bool;
    async fn send(&self, msg: &DhcpV4Message, dest_ip: Ipv4Addr) -> io::Result<()>;
    async fn recv(&self) -> io::Result<DhcpV4Message>;
}

#[async_trait::async_trait]
impl DhcpV4Io for AdaptiveDhcpV4Socket {
    fn update_lease(&mut self, ip: Option<Ipv4Addr>) -> io::Result<()> {
        AdaptiveDhcpV4Socket::update_lease(self, ip)
    }

    fn udp_bound(&self) -> bool {
        AdaptiveDhcpV4Socket::udp_bound(self)
    }

    async fn send(&self, msg: &DhcpV4Message, dest_ip: Ipv4Addr) -> io::Result<()> {
        AdaptiveDhcpV4Socket::send(self, msg, dest_ip).await
    }

    async fn recv(&self) -> io::Result<DhcpV4Message> {
        AdaptiveDhcpV4Socket::recv(self).await
    }
}

#[async_trait::async_trait]
pub(crate) trait DhcpV4SystemOps: Send {
    async fn setup(&mut self, iface_name: &str);
    async fn apply_lease(&mut self, params: &LeaseParams) -> bool;
    async fn release(&mut self);
}

struct RealSystemOps {
    config: DhcpV4ClientServiceRuntimeConfig,
    services: DhcpV4ClientServices,
    applied: Option<AppliedAddr>,
}

#[async_trait::async_trait]
impl DhcpV4SystemOps for RealSystemOps {
    async fn setup(&mut self, iface_name: &str) {
        system::disable_rp_filter(iface_name);
    }

    async fn apply_lease(&mut self, params: &LeaseParams) -> bool {
        system::apply_lease(params, &self.config, &self.services, &mut self.applied).await;
        self.applied.is_some()
    }

    async fn release(&mut self) {
        system::release(&self.applied, &self.config, &self.services).await;
        self.applied = None;
    }
}

pub(crate) async fn run(
    config: DhcpV4ClientServiceRuntimeConfig,
    services: DhcpV4ClientServices,
    service_status: ServiceHandle,
) {
    let io = AdaptiveDhcpV4Socket::new(
        services.chain_dataplane.ctrl_hub().clone(),
        config.ifindex,
        services.chain_dataplane.vlan(),
        config.chain_id,
        config.mac_addr.octets(),
        config.client_port,
        LANDSCAPE_DEFAULE_DHCP_V4_SERVER_PORT,
    );
    let session = services.session.clone();
    let runtime = services.runtime.clone();
    let ops = RealSystemOps { config: config.clone(), services, applied: None };
    run_with(config, io, ops, session, runtime, service_status).await;
}

pub(crate) async fn run_with<IO, OPS>(
    config: DhcpV4ClientServiceRuntimeConfig,
    mut io: IO,
    mut ops: OPS,
    session: Option<LinkStateHandle>,
    runtime: Arc<ArcSwap<V4Runtime>>,
    service_status: ServiceHandle,
) where
    IO: DhcpV4Io,
    OPS: DhcpV4SystemOps,
{
    service_status.just_change_status(ServiceStatus::Staring);
    tracing::info!("DHCP V4 Client Starting");

    ops.setup(&config.iface_name).await;

    let mut fsm = DhcpV4Fsm::new(config.mac_addr, config.hostname.clone());

    swap_if_changed(&runtime, fsm.runtime_status().into());

    let mut deadline = Instant::now();
    let mut packet: Option<(DhcpV4Message, Ipv4Addr)> = None;
    let mut waiting_for_udp = false;
    let stop_token = service_status.stop_token();

    service_status.just_change_status(ServiceStatus::Running);
    tracing::info!("DHCP V4 Client Running");

    'driver: loop {
        let retry_socket = match io.update_lease(fsm.leased_ip()) {
            Ok(()) => false,
            Err(e) => {
                // A failed bind must not disable the other receive path or
                // postpone the lease timer while waiting to retry.
                tracing::error!("Failed to update DHCP socket: {e}");
                true
            }
        };

        // The next Renew timer is at or before T2. Within the last 50 ms
        // the timer wins, even if the UDP bind keeps failing.
        let retry_delay = if waiting_for_udp {
            let remaining = deadline.saturating_duration_since(Instant::now());
            (remaining / 2).clamp(Duration::from_millis(50), SOCKET_RETRY)
        } else {
            SOCKET_RETRY
        };
        let send = async {
            let Some((msg, dest)) = &packet else { return std::future::pending().await };
            (*dest, io.send(msg, *dest).await)
        };
        let event = tokio::select! {
            biased;
            () = stop_token.cancelled() => break,
            _ = sleep_until(deadline) => FsmEvent::TimerFired,
            _ = tokio::time::sleep(retry_delay), if retry_socket => continue,
            (dest, result) = send, if !waiting_for_udp || io.udp_bound() => {
                match result {
                    Ok(()) => fsm.on_sent(),
                    Err(e) => {
                        tracing::error!("Error sending DHCP packet: {e}");
                        // A raw subscription error can outlast the UDP bind
                        // failure. Retry unicast Renew as soon as UDP is ready.
                        if !dest.is_broadcast() && !io.udp_bound() {
                            waiting_for_udp = true;
                            continue;
                        }
                    }
                }
                packet = None;
                waiting_for_udp = false;
                continue;
            }
            res = io.recv() => match res {
                Ok(msg) => FsmEvent::Recv(msg),
                Err(e) => {
                    tracing::error!("Error receiving packet: {:?}", e);
                    continue;
                }
            },
        };

        // Unrelated packets leave the pending send intact. A valid reply or
        // timer supersedes it, including a transition to Rebind or expiry.
        let actions = fsm.on_event(event);
        if actions.is_empty() {
            continue;
        }
        packet = None;
        waiting_for_udp = false;
        let mut actions = actions.into_iter();
        while let Some(action) = actions.next() {
            match action {
                FsmAction::Send { msg, dest } => packet = Some((msg, dest)),
                FsmAction::ScheduleTimer(at) => deadline = at,
                FsmAction::BindLease(params) => {
                    let applied = Instant::now() < params.expiry && ops.apply_lease(&params).await;
                    if Instant::now() >= params.expiry {
                        // Replace the stale T1 timer with normal expiry cleanup and rediscovery.
                        actions = fsm.on_event(FsmEvent::TimerFired).into_iter();
                        continue;
                    }
                    // Never publish an address to NAT or probes if the kernel rejected it.
                    if !applied {
                        break 'driver;
                    }
                    if let Some(session) = session.as_ref() {
                        let dns = match params.options.get(DhcpV4OptionCode::DomainNameServer) {
                            Some(DhcpV4Option::DomainNameServer(servers)) => {
                                WanUpstreamDns::from_ipv4(servers.iter().copied())
                            }
                            _ => WanUpstreamDns::default(),
                        };
                        session.set_v4_lease_with_dns(
                            Some(WanV4Lease::new(config.ifindex, params.yiaddr)),
                            dns,
                        );
                    }
                }
                FsmAction::ReleaseLease => {
                    if let Err(e) = io.update_lease(None) {
                        tracing::error!("Failed to reset DHCP socket: {e}");
                    }
                    ops.release().await;
                    if let Some(session) = session.as_ref() {
                        session.set_v4_lease(None);
                    }
                }
            }
        }

        swap_if_changed(&runtime, fsm.runtime_status().into());
    }

    drop(io);
    tracing::info!("DHCPv4 Client Stop: {:#?}", service_status);

    if let Some(session) = session.as_ref() {
        session.set_v4_lease(None);
    }
    ops.release().await;

    swap_if_changed(&runtime, V4Runtime::Stopped);

    if !service_status.is_stop() {
        service_status.just_change_status(if service_status.is_exit() {
            ServiceStatus::Stop
        } else {
            ServiceStatus::Failed
        });
    }
}
