use arc_swap::ArcSwap;
use landscape_common::domain::wan::link::{
    Dhcpv4ClientPhase, WanIpv4Status, WanLinkState, WanLinkStateHandle, WanSessionIface,
};
use landscape_common::net_proto::dhcp::{
    Dhcpv4Message, Dhcpv4MessageType as MessageType, Dhcpv4Option as DhcpOption,
    Dhcpv4OptionCode as OptionCode,
};
use landscape_common::service::{ServiceHandle, ServiceStatus};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use uuid::Uuid;

use super::Dhcpv4ClientServiceRuntimeConfig;
use super::driver::{Dhcpv4Io, Dhcpv4SystemOps, run_with};
use super::fsm::LeaseParams;
use super::test_fsm::{OFFER_IP, SERVER_IP, TEST_MAC, ack_msg, msg_type_of, server_msg};

enum IoBehavior {
    Normal,
    StallLeaseRequestsAfter(usize),
    BindRetry { udp_ready_at: Instant, raw_error: bool },
}

struct MockIo {
    behavior: IoBehavior,
    inbox: tokio::sync::Mutex<mpsc::Receiver<Dhcpv4Message>>,
    sent: Arc<Mutex<Vec<(Dhcpv4Message, Ipv4Addr)>>>,
    udp_bindings: Arc<Mutex<Vec<Option<Ipv4Addr>>>>,
}

#[async_trait::async_trait]
impl Dhcpv4Io for MockIo {
    fn update_lease(&mut self, ip: Option<Ipv4Addr>) -> io::Result<()> {
        if ip.is_some()
            && let IoBehavior::BindRetry { udp_ready_at, raw_error } = self.behavior
        {
            if Instant::now() < udp_ready_at {
                self.udp_bindings.lock().unwrap().push(None);
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
            if raw_error {
                self.udp_bindings.lock().unwrap().push(ip);
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        self.udp_bindings.lock().unwrap().push(ip);
        Ok(())
    }

    fn udp_bound(&self) -> bool {
        self.udp_bindings.lock().unwrap().last().copied().flatten().is_some()
    }

    async fn send(&self, msg: &Dhcpv4Message, dest_ip: Ipv4Addr) -> io::Result<()> {
        self.sent.lock().unwrap().push((msg.clone(), dest_ip));
        if !dest_ip.is_broadcast() && !self.udp_bound() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if let IoBehavior::StallLeaseRequestsAfter(count) = self.behavior
            && !msg.ciaddr().is_unspecified()
            && self
                .sent
                .lock()
                .unwrap()
                .iter()
                .filter(|(m, _)| !m.ciaddr().is_unspecified())
                .count()
                > count
        {
            return std::future::pending().await;
        }
        Ok(())
    }

    async fn recv(&self) -> io::Result<Dhcpv4Message> {
        match self.inbox.lock().await.recv().await {
            Some(msg) => Ok(msg),
            None => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "inbox closed")),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum OpsCall {
    Setup,
    Apply { yiaddr: Ipv4Addr, lease_time: u64 },
    Release,
}

struct MockOps {
    calls: Arc<Mutex<Vec<OpsCall>>>,
    apply_delay: Duration,
}

#[async_trait::async_trait]
impl Dhcpv4SystemOps for MockOps {
    async fn setup(&mut self, _iface_name: &str) {
        self.calls.lock().unwrap().push(OpsCall::Setup);
    }

    async fn apply_lease(&mut self, params: &LeaseParams) -> bool {
        self.calls.lock().unwrap().push(OpsCall::Apply {
            yiaddr: params.yiaddr,
            lease_time: params.lease_time,
        });
        if !self.apply_delay.is_zero() {
            tokio::time::sleep(self.apply_delay).await;
        }
        true
    }

    async fn release(&mut self) {
        self.calls.lock().unwrap().push(OpsCall::Release);
    }
}

struct Harness {
    tx: mpsc::Sender<Dhcpv4Message>,
    sent: Arc<Mutex<Vec<(Dhcpv4Message, Ipv4Addr)>>>,
    udp_bindings: Arc<Mutex<Vec<Option<Ipv4Addr>>>>,
    ops_calls: Arc<Mutex<Vec<OpsCall>>>,
    link_rx: tokio::sync::watch::Receiver<WanLinkState>,
    runtime: Arc<ArcSwap<WanIpv4Status>>,
    status: ServiceHandle,
    task: JoinHandle<()>,
}

fn spawn_driver() -> Harness {
    spawn_driver_with(IoBehavior::Normal)
}

fn spawn_driver_with(behavior: IoBehavior) -> Harness {
    spawn_driver_with_delay(behavior, Duration::ZERO)
}

fn spawn_driver_with_delay(behavior: IoBehavior, apply_delay: Duration) -> Harness {
    let (tx, inbox) = mpsc::channel(16);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let udp_bindings = Arc::new(Mutex::new(Vec::new()));
    let io = MockIo {
        behavior,
        inbox: tokio::sync::Mutex::new(inbox),
        sent: sent.clone(),
        udp_bindings: udp_bindings.clone(),
    };
    let ops_calls = Arc::new(Mutex::new(Vec::new()));
    let ops = MockOps { calls: ops_calls.clone(), apply_delay };
    let (link, link_rx) = WanLinkStateHandle::new(None);
    link.session_up(WanSessionIface::new(42, "test0", Some(TEST_MAC)), None);
    let runtime = Arc::new(ArcSwap::from_pointee(WanIpv4Status::Idle));
    let status = ServiceHandle::new();
    let task =
        tokio::spawn(run_with(test_config(), io, ops, Some(link), runtime.clone(), status.clone()));
    Harness {
        tx,
        sent,
        udp_bindings,
        ops_calls,
        link_rx,
        runtime,
        status,
        task,
    }
}

fn test_config() -> Dhcpv4ClientServiceRuntimeConfig {
    Dhcpv4ClientServiceRuntimeConfig {
        link_id: Uuid::new_v4(),
        chain_id: 1,
        ifindex: 42,
        iface_name: "test0".to_string(),
        mac_addr: TEST_MAC,
        client_port: 68,
        hostname: "test-host".to_string(),
        default_router: false,
    }
}

async fn wait_for(cond: impl Fn() -> bool) {
    let mut polls = 0;
    while !cond() {
        polls += 1;
        assert!(polls < 200_000, "condition never met");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn shutdown(h: Harness) {
    h.status.just_change_status(ServiceStatus::Stopping);
    let runtime = h.runtime.clone();
    h.task.await.unwrap();
    assert_eq!(**runtime.load(), WanIpv4Status::Stopped);
}

fn sent_len(h: &Harness) -> usize {
    h.sent.lock().unwrap().len()
}

fn sent_at(h: &Harness, i: usize) -> (Dhcpv4Message, Ipv4Addr) {
    h.sent.lock().unwrap()[i].clone()
}

fn udp_ip(h: &Harness) -> Option<Ipv4Addr> {
    h.udp_bindings.lock().unwrap().last().copied().flatten()
}

fn runtime_now(h: &Harness) -> WanIpv4Status {
    (**h.runtime.load()).clone()
}

async fn complete_dora(h: &Harness) {
    complete_dora_with_lease(h, 100).await;
}

async fn request_lease(h: &Harness) -> u32 {
    wait_for(|| sent_len(h) >= 1).await;
    let (discover, dest) = sent_at(h, 0);
    assert_eq!(msg_type_of(&discover), Some(MessageType::Discover));
    assert_eq!(dest, Ipv4Addr::BROADCAST);
    let xid = discover.xid();

    assert!(matches!(runtime_now(h), WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Discovering { .. })));

    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    offer.set_siaddr(SERVER_IP);
    h.tx.send(offer).await.unwrap();
    wait_for(|| sent_len(h) >= 2).await;
    let (request, dest) = sent_at(h, 1);
    assert_eq!(msg_type_of(&request), Some(MessageType::Request));
    assert_eq!(dest, Ipv4Addr::BROADCAST);

    assert_eq!(
        runtime_now(h),
        WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Requesting { offered_ip: OFFER_IP })
    );
    xid
}

async fn complete_dora_with_lease(h: &Harness, lease: u32) {
    let xid = request_lease(h).await;
    let mut ack = ack_msg(xid, OFFER_IP, lease);
    ack.opts_mut().insert(DhcpOption::DomainNameServer(vec![SERVER_IP]));
    h.tx.send(ack).await.unwrap();
    wait_for(|| {
        h.ops_calls.lock().unwrap().iter().any(|c| {
            matches!(c, OpsCall::Apply { yiaddr, lease_time } if *yiaddr == OFFER_IP && *lease_time == u64::from(lease))
        })
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn dora_binds_lease_on_existing_session() {
    let h = spawn_driver();
    complete_dora(&h).await;

    wait_for(|| {
        h.link_rx.borrow().session.is_up()
            && h.link_rx.borrow().session.v4_ip() == Some(IpAddr::V4(OFFER_IP))
    })
    .await;

    let udp_bindings = h.udp_bindings.lock().unwrap().clone();
    assert_eq!(udp_bindings.first(), Some(&None), "discovery must start in raw mode");
    assert_eq!(udp_bindings.last(), Some(&Some(OFFER_IP)));
    assert_eq!(h.status.current(), ServiceStatus::Running);

    assert!(
        matches!(runtime_now(&h), WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Bound { ip, .. }) if ip == OFFER_IP)
    );

    shutdown(h).await;
}

#[tokio::test(start_paused = true)]
async fn lease_expiring_during_apply_is_released_without_publication() {
    let mut h = spawn_driver_with_delay(IoBehavior::Normal, Duration::from_millis(20));
    let xid = request_lease(&h).await;
    // Mark session_up as seen so even a transient publication fails this test.
    h.link_rx.borrow_and_update();
    tokio::time::advance(Duration::from_millis(990)).await;
    h.tx.send(ack_msg(xid, OFFER_IP, 1)).await.unwrap();
    wait_for(|| sent_len(&h) >= 3).await;

    assert!(!h.link_rx.has_changed().unwrap());
    assert_eq!(
        h.ops_calls.lock().unwrap().as_slice(),
        [OpsCall::Setup, OpsCall::Apply { yiaddr: OFFER_IP, lease_time: 1 }, OpsCall::Release]
    );
    assert_eq!(udp_ip(&h), None);
    assert!(matches!(runtime_now(&h), WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Discovering { .. })));
    assert_eq!(msg_type_of(&sent_at(&h, 2).0), Some(MessageType::Discover));
    shutdown(h).await;
}

#[tokio::test(start_paused = true)]
async fn same_ip_renewal_replaces_dns_and_an_ack_without_option_six_clears_it() {
    let h = spawn_driver();
    complete_dora(&h).await;
    assert_eq!(h.link_rx.borrow().session.upstream_dns.ipv4, [SERVER_IP]);
    let epoch = h.link_rx.borrow().session.epoch;
    let first = Ipv4Addr::new(192, 0, 2, 53);
    let second = Ipv4Addr::new(192, 0, 2, 54);

    tokio::time::advance(Duration::from_secs(50)).await;
    wait_for(|| sent_len(&h) >= 3).await;
    let (renew, _) = sent_at(&h, 2);
    assert_eq!(h.link_rx.borrow().session.upstream_dns.ipv4, [SERVER_IP]);
    let mut ack = ack_msg(renew.xid(), OFFER_IP, 100);
    ack.opts_mut().insert(DhcpOption::DomainNameServer(vec![
        first,
        Ipv4Addr::UNSPECIFIED,
        second,
        first,
        SERVER_IP,
    ]));
    h.tx.send(ack).await.unwrap();
    wait_for(|| h.link_rx.borrow().session.upstream_dns.ipv4 == [first, second, SERVER_IP]).await;

    tokio::time::advance(Duration::from_secs(50)).await;
    wait_for(|| sent_len(&h) >= 4).await;
    let (renew, _) = sent_at(&h, 3);
    h.tx.send(ack_msg(renew.xid(), OFFER_IP, 100)).await.unwrap();
    wait_for(|| h.link_rx.borrow().session.upstream_dns.ipv4.is_empty()).await;
    assert_eq!(h.link_rx.borrow().session.epoch, epoch);
    assert_eq!(h.link_rx.borrow().session.v4_ip(), Some(IpAddr::V4(OFFER_IP)));
    shutdown(h).await;
}

#[tokio::test(start_paused = true)]
async fn renew_timer_fires_unicast_request() {
    let h = spawn_driver();
    complete_dora(&h).await;

    wait_for(|| udp_ip(&h) == Some(OFFER_IP)).await;
    tokio::time::advance(Duration::from_secs(50)).await;
    wait_for(|| sent_len(&h) >= 3).await;

    let (renew, dest) = sent_at(&h, 2);
    assert_eq!(msg_type_of(&renew), Some(MessageType::Request));
    assert_eq!(dest, SERVER_IP);
    assert!(renew.opts().get(OptionCode::RequestedIpAddress).is_none());
    assert_eq!(h.link_rx.borrow().session.v4_ip(), Some(IpAddr::V4(OFFER_IP)));

    shutdown(h).await;
}

async fn reach_rebinding(h: &Harness) -> Dhcpv4Message {
    complete_dora(h).await;
    tokio::time::advance(Duration::from_secs(50)).await;
    wait_for(|| sent_len(h) == 3).await;
    assert_eq!(sent_at(h, 2).1, SERVER_IP);
    tokio::time::advance(Duration::from_millis(37_500)).await;
    wait_for(|| sent_len(h) == 4).await;
    let (request, dest) = sent_at(h, 3);
    assert_eq!(dest, Ipv4Addr::BROADCAST);
    assert_eq!(request.ciaddr(), OFFER_IP);
    assert!(!request.flags().broadcast());
    assert_eq!(runtime_now(h), WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Rebinding { ip: OFFER_IP }));
    assert_eq!(udp_ip(h), Some(OFFER_IP));
    assert_eq!(h.link_rx.borrow().session.v4_ip(), Some(IpAddr::V4(OFFER_IP)));
    request
}

#[tokio::test(start_paused = true)]
async fn failover_ack_preserves_socket_and_session_past_original_expiry() {
    let h = spawn_driver();
    let request = reach_rebinding(&h).await;
    let mut ack = ack_msg(request.xid(), OFFER_IP, 3600);
    let failover = Ipv4Addr::new(192, 0, 2, 2);
    ack.opts_mut().insert(DhcpOption::ServerIdentifier(failover));
    h.tx.send(ack).await.unwrap();
    wait_for(|| {
        matches!(
            runtime_now(&h),
            WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Bound { lease_secs: 3600, .. })
        )
    })
    .await;

    tokio::time::advance(Duration::from_secs(1800)).await;
    wait_for(|| sent_len(&h) == 5).await;
    assert_eq!(sent_at(&h, 4).1, failover);
    assert_eq!(h.link_rx.borrow().session.v4_ip(), Some(IpAddr::V4(OFFER_IP)));
    let mut bindings = h.udp_bindings.lock().unwrap().clone();
    bindings.dedup();
    assert_eq!(bindings, [None, Some(OFFER_IP)]);
    assert!(!h.ops_calls.lock().unwrap().contains(&OpsCall::Release));
    shutdown(h).await;
}

#[tokio::test(start_paused = true)]
async fn stalled_sends_cannot_postpone_rebinding_or_expiration() {
    let h = spawn_driver_with(IoBehavior::StallLeaseRequestsAfter(0));
    let start = tokio::time::Instant::now();
    reach_rebinding(&h).await;
    assert!(start.elapsed() < Duration::from_secs(88));
    tokio::time::advance(Duration::from_millis(12_500)).await;
    wait_for(|| sent_len(&h) == 5).await;
    assert!(start.elapsed() < Duration::from_secs(101));
    assert_eq!(msg_type_of(&sent_at(&h, 4).0), Some(MessageType::Discover));
    assert_eq!(udp_ip(&h), None);
    assert!(!h.link_rx.borrow().session.has_v4_lease());
    shutdown(h).await;
}

#[tokio::test(start_paused = true)]
async fn stalled_retransmit_does_not_block_the_previous_renew_reply() {
    for nak in [false, true] {
        let h = spawn_driver_with(IoBehavior::StallLeaseRequestsAfter(1));
        complete_dora_with_lease(&h, 200).await;
        tokio::time::advance(Duration::from_secs(100)).await;
        wait_for(|| sent_len(&h) == 3).await;
        let (renew, dest) = sent_at(&h, 2);
        assert_eq!(dest, SERVER_IP);
        // T2 is at 175s. The retransmission at 160s never becomes writable.
        tokio::time::advance(Duration::from_secs(60)).await;
        wait_for(|| sent_len(&h) == 4).await;
        assert_eq!(sent_at(&h, 3).0.xid(), renew.xid());
        tokio::time::advance(Duration::from_secs(5)).await;
        let received_at = Instant::now();
        let reply = if nak {
            server_msg(MessageType::Nak, renew.xid())
        } else {
            ack_msg(renew.xid(), OFFER_IP, 3600)
        };
        h.tx.send(reply).await.unwrap();
        if nak {
            wait_for(|| !h.link_rx.borrow().session.has_v4_lease()).await;
            assert!(h.ops_calls.lock().unwrap().contains(&OpsCall::Release));
        } else {
            wait_for(|| {
                matches!(
                    runtime_now(&h),
                    WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Bound { lease_secs: 3600, .. })
                )
            })
            .await;
            assert_eq!(
                h.ops_calls.lock().unwrap().last(),
                Some(&OpsCall::Apply { yiaddr: OFFER_IP, lease_time: 3535 })
            );
        }
        assert!(received_at.elapsed() < Duration::from_secs(1));
        if !nak {
            tokio::time::advance(Duration::from_secs(40)).await;
            tokio::task::yield_now().await;
            assert_eq!(sent_len(&h), 4);
            assert_eq!(h.link_rx.borrow().session.v4_ip(), Some(IpAddr::V4(OFFER_IP)));
            assert!(!h.ops_calls.lock().unwrap().contains(&OpsCall::Release));
        }
        shutdown(h).await;
    }
}

#[tokio::test(start_paused = true)]
async fn failed_t1_unicast_is_retried_as_soon_as_udp_binds() {
    for raw_error in [false, true] {
        let ready_at = Instant::now() + Duration::from_secs(51);
        let h = spawn_driver_with(IoBehavior::BindRetry { udp_ready_at: ready_at, raw_error });
        complete_dora(&h).await;
        tokio::time::advance(Duration::from_secs(50)).await;
        wait_for(|| sent_len(&h) == 3).await;
        let (failed, dest) = sent_at(&h, 2);
        assert_eq!(dest, SERVER_IP);
        assert_eq!(udp_ip(&h), None);
        assert_eq!(
            runtime_now(&h),
            WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Renewing { ip: OFFER_IP })
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        wait_for(|| sent_len(&h) == 4).await;
        assert!(ready_at.elapsed() < Duration::from_millis(100));
        assert_eq!(udp_ip(&h), Some(OFFER_IP));
        let (retry, dest) = sent_at(&h, 3);
        assert_eq!(dest, SERVER_IP);
        assert_eq!(retry.xid(), failed.xid());
        assert_eq!(retry.ciaddr(), OFFER_IP);
        h.tx.send(ack_msg(retry.xid(), OFFER_IP, 10)).await.unwrap();
        wait_for(|| {
            matches!(runtime_now(&h), WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Bound { .. }))
        })
        .await;
        // The failed send at T1 cannot consume any of the newly granted lease.
        assert_eq!(
            h.ops_calls.lock().unwrap().last(),
            Some(&OpsCall::Apply { yiaddr: OFFER_IP, lease_time: 10 })
        );
        shutdown(h).await;
    }
}

#[tokio::test(start_paused = true)]
async fn short_lease_retries_udp_before_t2_on_an_idle_link() {
    let start = Instant::now();
    let h = spawn_driver_with(IoBehavior::BindRetry {
        udp_ready_at: start + Duration::from_millis(1100),
        raw_error: false,
    });
    complete_dora_with_lease(&h, 2).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_for(|| sent_len(&h) >= 3).await;
    let (failed, dest) = sent_at(&h, 2);
    assert_eq!(dest, SERVER_IP);
    assert_eq!(udp_ip(&h), None);

    wait_for(|| sent_len(&h) >= 4).await;
    assert!(start.elapsed() < Duration::from_millis(1750));
    assert_eq!(udp_ip(&h), Some(OFFER_IP));
    let (retry, dest) = sent_at(&h, 3);
    assert_eq!(dest, SERVER_IP);
    assert_eq!(retry.xid(), failed.xid());
    assert_eq!(retry.ciaddr(), OFFER_IP);
    shutdown(h).await;
}

#[tokio::test(start_paused = true)]
async fn udp_recovery_at_t2_cannot_resend_the_failed_unicast() {
    let h = spawn_driver_with(IoBehavior::BindRetry {
        udp_ready_at: Instant::now() + Duration::from_millis(87_500),
        raw_error: false,
    });
    complete_dora(&h).await;
    tokio::time::advance(Duration::from_secs(50)).await;
    wait_for(|| sent_len(&h) == 3).await;
    assert_eq!(sent_at(&h, 2).1, SERVER_IP);
    assert_eq!(udp_ip(&h), None);
    tokio::time::advance(Duration::from_millis(37_500)).await;
    wait_for(|| sent_len(&h) >= 4).await;
    assert_eq!(udp_ip(&h), Some(OFFER_IP));
    assert_eq!(sent_at(&h, 3).1, Ipv4Addr::BROADCAST);
    assert_eq!(runtime_now(&h), WanIpv4Status::Dhcp(Dhcpv4ClientPhase::Rebinding { ip: OFFER_IP }));
    shutdown(h).await;
}

#[tokio::test(start_paused = true)]
async fn rebind_nak_or_expiry_drops_udp_and_lease_before_rediscovery() {
    for nak in [true, false] {
        let h = spawn_driver();
        let request = reach_rebinding(&h).await;
        if nak {
            h.tx.send(server_msg(MessageType::Nak, request.xid())).await.unwrap();
        } else {
            tokio::time::advance(Duration::from_secs(13)).await;
        }
        wait_for(|| sent_len(&h) == 5).await;
        let (discover, dest) = sent_at(&h, 4);
        assert_eq!(msg_type_of(&discover), Some(MessageType::Discover));
        assert_eq!(dest, Ipv4Addr::BROADCAST);
        assert_eq!(udp_ip(&h), None);
        assert!(h.link_rx.borrow().session.is_up());
        assert!(!h.link_rx.borrow().session.has_v4_lease());
        assert_eq!(
            h.ops_calls.lock().unwrap().as_slice(),
            [
                OpsCall::Setup,
                OpsCall::Apply { yiaddr: OFFER_IP, lease_time: 100 },
                OpsCall::Release
            ]
        );
        shutdown(h).await;
    }
}

#[tokio::test(start_paused = true)]
async fn nak_during_requesting_restarts_discover() {
    let h = spawn_driver();

    wait_for(|| sent_len(&h) >= 1).await;
    let (discover, _) = sent_at(&h, 0);
    let xid = discover.xid();

    let mut offer = server_msg(MessageType::Offer, xid);
    offer.set_yiaddr(OFFER_IP);
    h.tx.send(offer).await.unwrap();
    wait_for(|| sent_len(&h) >= 2).await;

    h.tx.send(server_msg(MessageType::Nak, xid)).await.unwrap();
    wait_for(|| sent_len(&h) >= 3).await;

    let (rediscover, dest) = sent_at(&h, 2);
    assert_eq!(msg_type_of(&rediscover), Some(MessageType::Discover));
    assert_eq!(dest, Ipv4Addr::BROADCAST);
    assert_ne!(rediscover.xid(), xid);
    assert!(!h.link_rx.borrow().session.has_v4_lease());
    // No address was ever applied, so the NAK must not release anything.
    assert!(!h.ops_calls.lock().unwrap().iter().any(|c| matches!(c, OpsCall::Release)));

    shutdown(h).await;
}

#[tokio::test(start_paused = true)]
async fn nak_during_renewing_releases_only_ipv4_lease() {
    let h = spawn_driver();
    complete_dora(&h).await;
    wait_for(|| udp_ip(&h) == Some(OFFER_IP)).await;

    tokio::time::advance(Duration::from_secs(50)).await;
    wait_for(|| sent_len(&h) >= 3).await;
    let (renew, _) = sent_at(&h, 2);
    assert_eq!(msg_type_of(&renew), Some(MessageType::Request));
    assert!(h.link_rx.borrow().session.is_up());

    h.tx.send(server_msg(MessageType::Nak, renew.xid())).await.unwrap();
    wait_for(|| h.ops_calls.lock().unwrap().iter().any(|c| matches!(c, OpsCall::Release))).await;
    wait_for(|| !h.link_rx.borrow().session.has_v4_lease()).await;
    assert!(h.link_rx.borrow().session.upstream_dns.ipv4.is_empty());
    assert!(h.link_rx.borrow().session.is_up());

    shutdown(h).await;
}

#[tokio::test(start_paused = true)]
async fn stop_releases_lease_and_finalizes_status() {
    let h = spawn_driver();
    complete_dora(&h).await;
    wait_for(|| udp_ip(&h) == Some(OFFER_IP)).await;

    h.status.just_change_status(ServiceStatus::Stopping);
    let runtime = h.runtime.clone();
    h.task.await.unwrap();

    let calls = h.ops_calls.lock().unwrap().clone();
    assert_eq!(
        calls.iter().filter(|c| matches!(c, OpsCall::Release)).count(),
        1,
        "stop path must release the lease exactly once"
    );
    assert_eq!(calls.last(), Some(&OpsCall::Release), "release must be the final ops call");
    assert_eq!(h.status.current(), ServiceStatus::Stop);
    assert!(h.link_rx.borrow().session.is_up());
    assert!(!h.link_rx.borrow().session.has_v4_lease());
    assert!(h.link_rx.borrow().session.upstream_dns.ipv4.is_empty());
    assert_eq!(**runtime.load(), WanIpv4Status::Stopped);
}
