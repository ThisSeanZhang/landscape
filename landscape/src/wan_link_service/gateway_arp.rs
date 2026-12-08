use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use landscape_common::domain::wan::link::{GatewayArpTarget, GatewayNsTarget, LinkState};
use landscape_common::net::MacAddr;
use landscape_ebpf::chain::wan_ctrl::{CtrlKind, VlanEncap};
use landscape_ebpf::chain::wan_link::WanLinkDataplane;
use netlink_packet_route::neighbour::NeighbourState;
use tokio::io::Interest;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::arp::{
    build_arp_reply_for_request, build_na_reply_for_ns, interface_ipv6_addrs, open_tx_l2_socket,
    probe_gateway_mac, probe_gateway_mac_vlan, probe_gateway_mac6, probe_gateway_mac6_vlan,
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const RETRY_INTERVAL: Duration = Duration::from_secs(5);
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);

async fn upsert_vlan_kernel_neigh(ifindex: u32, gateway_ip: IpAddr, mac: MacAddr) {
    let Ok((connection, handle, _)) = rtnetlink::new_connection() else {
        return;
    };
    let conn_task = tokio::spawn(connection);
    let res = handle
        .neighbours()
        .add(ifindex, gateway_ip)
        .link_layer_address(&mac.octets())
        .state(NeighbourState::Permanent)
        .replace()
        .execute()
        .await;
    if let Err(err) = res {
        tracing::debug!(ifindex, %gateway_ip, %mac, %err, "failed to sync VLAN gateway neighbor");
    }
    conn_task.abort();
}

async fn delete_vlan_kernel_neigh(ifindex: u32, gateway_ip: IpAddr) {
    let Ok((connection, handle, _)) = rtnetlink::new_connection() else {
        return;
    };
    let conn_task = tokio::spawn(connection);
    let msg = handle.neighbours().add(ifindex, gateway_ip).message_mut().clone();
    let res = handle.neighbours().del(msg).execute().await;
    if let Err(err) = res {
        tracing::debug!(ifindex, %gateway_ip, %err, "failed to delete VLAN gateway neighbor");
    }
    conn_task.abort();
}

/// Tracks the last kernel `Permanent` neighbor installed for a native VLAN WAN
/// gateway so rebind and shutdown remove stale entries.
#[derive(Default)]
struct VlanKernelNeighTracker {
    current: Mutex<Option<(u32, IpAddr)>>,
}

impl VlanKernelNeighTracker {
    fn sync(&self, ifindex: u32, gateway_ip: IpAddr, mac: MacAddr) {
        let prev = {
            let mut guard = self.current.lock().unwrap();
            let next = (ifindex, gateway_ip);
            let old = guard.filter(|&old| old != next);
            *guard = Some(next);
            old
        };
        tokio::spawn(async move {
            if let Some((old_ifindex, old_ip)) = prev {
                delete_vlan_kernel_neigh(old_ifindex, old_ip).await;
            }
            upsert_vlan_kernel_neigh(ifindex, gateway_ip, mac).await;
        });
    }

    fn clear_async(&self) {
        if let Some((ifindex, ip)) = self.current.lock().unwrap().take() {
            tokio::spawn(delete_vlan_kernel_neigh(ifindex, ip));
        }
    }

    async fn clear_now(&self) {
        let prev = self.current.lock().unwrap().take();
        if let Some((ifindex, ip)) = prev {
            delete_vlan_kernel_neigh(ifindex, ip).await;
        }
    }
}

async fn run_vlan_arp_ndp_responder(
    dataplane: Arc<WanLinkDataplane>,
    mut state_rx: watch::Receiver<LinkState>,
) {
    if dataplane.vlan().layers() == 0 {
        std::future::pending::<()>().await;
        return;
    }
    let vlan = dataplane.vlan();
    loop {
        let carrier = state_rx
            .wait_for(|s| s.carrier.as_ref().and_then(|c| c.mac).is_some())
            .await
            .ok()
            .and_then(|s| s.carrier.clone());
        let Some(carrier) = carrier else { return };
        let Some(local_mac) = carrier.mac else { continue };
        let ifindex = carrier.index;

        let Ok(socket) = open_tx_l2_socket(ifindex) else {
            tokio::time::sleep(RETRY_INTERVAL).await;
            continue;
        };
        let key = dataplane.vlan_key(ifindex);
        let Ok((mut arp_rx, _arp_guard)) = dataplane.ctrl_hub().subscribe(key, CtrlKind::Arp, 128)
        else {
            tokio::time::sleep(RETRY_INTERVAL).await;
            continue;
        };
        let Ok((mut v6_rx, _v6_guard)) =
            dataplane.ctrl_hub().subscribe(key, CtrlKind::Ipv6Ctrl, 128)
        else {
            tokio::time::sleep(RETRY_INTERVAL).await;
            continue;
        };

        loop {
            tokio::select! {
                changed = state_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let same_carrier = state_rx
                        .borrow()
                        .carrier
                        .as_ref()
                        .is_some_and(|c| c.index == ifindex && c.mac == Some(local_mac));
                    if !same_carrier {
                        break;
                    }
                }
                frame = arp_rx.recv() => {
                    let Some(frame) = frame else { return; };
                    let Some(IpAddr::V4(local_ip)) = state_rx.borrow().session.v4_ip() else { continue; };
                    let stripped = VlanEncap::strip_inline_vlans(&frame.data);
                    if let Some(reply) = build_arp_reply_for_request(&stripped, local_mac, local_ip) {
                        let wire = vlan.wrap_eth_frame(&reply);
                        let _ = socket.async_io(Interest::WRITABLE, |s| s.send(&wire)).await;
                    }
                }
                frame = v6_rx.recv() => {
                    let Some(frame) = frame else { return; };
                    let stripped = VlanEncap::strip_inline_vlans(&frame.data);
                    let mut local_ips = interface_ipv6_addrs(ifindex).unwrap_or_default();
                    if let Some(wan_v6) = state_rx.borrow().session.wan_v6_addr()
                        && !local_ips.contains(&wan_v6)
                    {
                        local_ips.push(wan_v6);
                    }
                    if let Some(reply) = build_na_reply_for_ns(&stripped, local_mac, &local_ips) {
                        let wire = vlan.wrap_eth_frame(&reply);
                        let _ = socket.async_io(Interest::WRITABLE, |s| s.send(&wire)).await;
                    }
                }
            }
        }
    }
}

pub(super) async fn run(
    dataplane: Arc<WanLinkDataplane>,
    state_rx: watch::Receiver<LinkState>,
    stop: CancellationToken,
) {
    let v4_neigh = Arc::new(VlanKernelNeighTracker::default());
    let v6_neigh = Arc::new(VlanKernelNeighTracker::default());
    let arp = {
        let probe_dp = dataplane.clone();
        let confirm_dp = dataplane.clone();
        let neigh_confirm = v4_neigh.clone();
        let neigh_clear = v4_neigh.clone();
        run_probes_with_cleanup(
            dataplane.subscribe_gateway_arp(),
            move |target: GatewayArpTarget| {
                let dp = probe_dp.clone();
                async move {
                    if dp.vlan().layers() > 0 {
                        probe_gateway_mac_vlan(
                            dp.ctrl_hub(),
                            dp.vlan(),
                            dp.vlan_key(target.ifindex),
                            target,
                            PROBE_TIMEOUT,
                        )
                        .await
                    } else {
                        probe_gateway_mac(
                            target.ifindex,
                            target.local_mac,
                            target.local_ip,
                            target.gateway_ip,
                            PROBE_TIMEOUT,
                        )
                        .await
                    }
                }
            },
            move |target: &Arc<GatewayArpTarget>, mac| {
                if confirm_dp.confirm_gateway_mac(target, mac) {
                    tracing::info!(chain = confirm_dp.id(), ifindex = target.ifindex, gateway = %target.gateway_ip, %mac, "confirmed WAN gateway MAC");
                }
                if confirm_dp.vlan().layers() > 0 {
                    neigh_confirm.sync(target.ifindex, IpAddr::V4(target.gateway_ip), mac);
                }
            },
            move || neigh_clear.clear_async(),
        )
    };
    let ns = {
        let probe_dp = dataplane.clone();
        let confirm_dp = dataplane.clone();
        let neigh_confirm = v6_neigh.clone();
        let neigh_clear = v6_neigh.clone();
        run_probes_with_cleanup(
            dataplane.subscribe_gateway_ns(),
            move |target: GatewayNsTarget| {
                let dp = probe_dp.clone();
                async move {
                    if dp.vlan().layers() > 0 {
                        probe_gateway_mac6_vlan(
                            dp.ctrl_hub(),
                            dp.vlan(),
                            dp.vlan_key(target.ifindex),
                            target.ifindex,
                            target.local_mac,
                            target.gateway_ip,
                            PROBE_TIMEOUT,
                        )
                        .await
                    } else {
                        probe_gateway_mac6(
                            target.ifindex,
                            target.local_mac,
                            target.gateway_ip,
                            PROBE_TIMEOUT,
                        )
                        .await
                    }
                }
            },
            move |target: &Arc<GatewayNsTarget>, mac| {
                if confirm_dp.confirm_gateway_mac6(target, mac) {
                    tracing::info!(chain = confirm_dp.id(), ifindex = target.ifindex, gateway = %target.gateway_ip, %mac, "confirmed WAN gateway MAC over NS");
                }
                if confirm_dp.vlan().layers() > 0 {
                    neigh_confirm.sync(target.ifindex, IpAddr::V6(target.gateway_ip), mac);
                }
            },
            move || neigh_clear.clear_async(),
        )
    };
    let responder = run_vlan_arp_ndp_responder(dataplane.clone(), state_rx);
    tokio::select! {
        biased;
        _ = stop.cancelled() => {},
        _ = arp => {},
        _ = ns => {},
        _ = responder => {},
    }
    v4_neigh.clear_now().await;
    v6_neigh.clear_now().await;
    dataplane.clear_gateway_arp();
}

#[cfg(test)]
async fn run_probes<T, F: Future<Output = io::Result<Option<MacAddr>>>>(
    targets: watch::Receiver<Option<Arc<T>>>,
    probe: impl Fn(T) -> F,
    confirm: impl Fn(&Arc<T>, MacAddr),
) where
    T: Copy + Send + Sync + std::fmt::Debug + 'static,
{
    run_probes_with_cleanup(targets, probe, confirm, || {}).await;
}

async fn run_probes_with_cleanup<T, F: Future<Output = io::Result<Option<MacAddr>>>>(
    mut targets: watch::Receiver<Option<Arc<T>>>,
    probe: impl Fn(T) -> F,
    confirm: impl Fn(&Arc<T>, MacAddr),
    on_clear: impl Fn(),
) where
    T: Copy + Send + Sync + std::fmt::Debug + 'static,
{
    loop {
        let target = targets.wait_for(Option::is_some).await.ok().and_then(|t| t.clone());
        let Some(target) = target else {
            on_clear();
            return;
        };
        let maintain = async {
            loop {
                let delay = match probe(*target).await {
                    Ok(Some(mac)) => {
                        confirm(&target, mac);
                        REFRESH_INTERVAL
                    }
                    Ok(None) => RETRY_INTERVAL,
                    Err(err) => {
                        tracing::debug!(target = ?*target, %err, "WAN gateway probe failed");
                        RETRY_INTERVAL
                    }
                };
                tokio::time::sleep(delay).await;
            }
        };
        // A new binding interrupts both the socket wait and the refresh timer.
        tokio::select! {
            biased;
            changed = targets.changed() => {
                on_clear();
                if changed.is_err() { return; }
            }
            _ = maintain => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::sync::{mpsc, oneshot};
    use tokio::time::Instant;

    #[tokio::test(start_paused = true)]
    async fn probes_on_bind_refreshes_retries_and_cancels_on_rebind() {
        let (bindings, targets) = watch::channel(None);
        let (requests, mut attempts) = mpsc::unbounded_channel();
        let (confirmed, mut confirmations) = mpsc::unbounded_channel();
        let probe = move |target| {
            let (reply, result) = oneshot::channel();
            requests.send((Instant::now(), target, reply)).unwrap();
            async move { result.await.unwrap() }
        };
        let worker = tokio::spawn(run_probes(targets, probe, move |target, mac| {
            confirmed.send((**target, mac)).unwrap();
        }));
        tokio::task::yield_now().await;
        assert!(attempts.try_recv().is_err());

        let first = GatewayArpTarget {
            ifindex: 7,
            local_mac: MacAddr(2, 0, 0, 0, 0, 7),
            local_ip: Ipv4Addr::new(192, 0, 2, 10),
            gateway_ip: Ipv4Addr::new(192, 0, 2, 1),
        };
        let start = Instant::now();
        bindings.send_replace(Some(Arc::new(first)));
        let (at, target, reply) = attempts.recv().await.unwrap();
        assert_eq!((at, target), (start, first));
        let peer = MacAddr(2, 1, 2, 3, 4, 5);
        reply.send(Ok(Some(peer))).unwrap();
        assert_eq!(confirmations.recv().await, Some((first, peer)));

        let (refresh, _, reply) = attempts.recv().await.unwrap();
        assert_eq!(refresh - start, REFRESH_INTERVAL);
        reply.send(Ok(None)).unwrap();
        let (retry, _, reply) = attempts.recv().await.unwrap();
        assert_eq!(retry - refresh, RETRY_INTERVAL);
        reply.send(Err(io::Error::other("interface unavailable"))).unwrap();
        let (again, _, old_reply) = attempts.recv().await.unwrap();
        assert_eq!(again - retry, RETRY_INTERVAL);
        assert!(confirmations.try_recv().is_err());

        let next = GatewayArpTarget { gateway_ip: Ipv4Addr::new(192, 0, 2, 2), ..first };
        bindings.send_replace(Some(Arc::new(next)));
        let (at, target, reply) = attempts.recv().await.unwrap();
        assert_eq!((at, target), (again, next));
        assert!(old_reply.send(Ok(Some(peer))).is_err());
        reply.send(Ok(Some(peer))).unwrap();
        assert_eq!(confirmations.recv().await, Some((next, peer)));

        bindings.send_replace(None);
        tokio::time::advance(REFRESH_INTERVAL).await;
        tokio::task::yield_now().await;
        assert!(attempts.try_recv().is_err());
        drop(bindings);
        worker.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn ns_worker_probes_refreshes_and_confirms_like_arp() {
        let (bindings, targets) = watch::channel(None);
        let (requests, mut attempts) = mpsc::unbounded_channel();
        let (confirmed, mut confirmations) = mpsc::unbounded_channel();
        let probe = move |target| {
            let (reply, result) = oneshot::channel();
            requests.send((Instant::now(), target, reply)).unwrap();
            async move { result.await.unwrap() }
        };
        let worker = tokio::spawn(run_probes(targets, probe, move |target, mac| {
            confirmed.send((**target, mac)).unwrap();
        }));
        tokio::task::yield_now().await;
        assert!(attempts.try_recv().is_err());

        let first = GatewayNsTarget {
            ifindex: 7,
            local_mac: MacAddr(2, 0, 0, 0, 0, 7),
            gateway_ip: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        };
        let start = Instant::now();
        bindings.send_replace(Some(Arc::new(first)));
        let (at, target, reply) = attempts.recv().await.unwrap();
        assert_eq!((at, target), (start, first));
        let peer = MacAddr(2, 1, 2, 3, 4, 5);
        reply.send(Ok(Some(peer))).unwrap();
        assert_eq!(confirmations.recv().await, Some((first, peer)));

        let (refresh, _, reply) = attempts.recv().await.unwrap();
        assert_eq!(refresh - start, REFRESH_INTERVAL);
        reply.send(Ok(None)).unwrap();
        let (retry, _, reply) = attempts.recv().await.unwrap();
        assert_eq!(retry - refresh, RETRY_INTERVAL);
        reply.send(Ok(Some(peer))).unwrap();
        assert_eq!(confirmations.recv().await, Some((first, peer)));

        drop(bindings);
        worker.await.unwrap();
    }
}
