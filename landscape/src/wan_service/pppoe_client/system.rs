use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::{Arc, Mutex};

use landscape_common::domain::iface::get_interface_index_by_name;
use landscape_common::domain::wan::chain::dataplane::PppoeEgressTmpl;
use landscape_common::ebpf::DataplaneGuard;
use landscape_common::net::MacAddr;
use landscape_common::route::{LanRouteInfo, LanRouteMode, RouteTargetInfo, WanRouteTarget};
use landscape_ebpf::chain::wan_ctrl::VlanKey;
use landscape_ebpf::chain::wan_link::WanLinkDataplane;

use uuid::Uuid;

use crate::get_existing_linklocal;
use crate::sys_service::route::IpRouteService;

use super::PPPoEClientConfig;
use super::error::PppoeError;
use super::lcp::LcpPhaseResult;
use super::negotiation::NegotiationResult;

/// Native sessions share kernel addresses and neighbours on a carrier, even
/// across VLANs. Keep ownership local to this WAN service and network namespace.
#[derive(Clone, Default)]
pub struct NativeSessions(Arc<Mutex<HashMap<u32, Carrier>>>);

#[derive(Default)]
struct Carrier {
    sessions: HashMap<Uuid, Peer>,
    previous_linklocal: Option<Ipv6Addr>,
}

struct Peer {
    vlan: VlanKey,
    sid: u16,
    client: Ipv4Addr,
    gateway: Ipv4Addr,
    mac: MacAddr,
    neighbours: Vec<IpAddr>,
    linklocal: Option<Ipv6Addr>,
}

struct KernelLease {
    sessions: NativeSessions,
    link: Uuid,
    index: u32,
    iface: String,
}

fn set_neighbour(iface: &str, addr: IpAddr, mac: MacAddr) {
    let result = Command::new("ip")
        .args(["neigh", "replace", &addr.to_string(), "lladdr", &mac.to_string(), "dev", iface])
        .output();
    if !result.as_ref().is_ok_and(|out| out.status.success()) {
        tracing::warn!(iface, %addr, ?result, "failed to install PPPoE neighbour");
    }
}

fn set_address(iface: &str, client: Ipv4Addr, gateway: Ipv4Addr) -> Result<(), PppoeError> {
    let result = Command::new("ip")
        .args([
            "addr",
            "replace",
            &client.to_string(),
            "peer",
            &format!("{gateway}/32"),
            "dev",
            iface,
        ])
        .output()
        .map_err(|e| PppoeError::SessionSetupFailed(format!("{iface}: {e}")))?;
    if !result.status.success() {
        return Err(PppoeError::SessionSetupFailed(format!(
            "{iface}: {}",
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    Ok(())
}

impl NativeSessions {
    fn install(
        &self,
        config: &PPPoEClientConfig,
        lcp: &LcpPhaseResult,
        nego: &NegotiationResult,
        vlan: VlanKey,
    ) -> Result<(KernelLease, Option<Ipv6Addr>), PppoeError> {
        let iface = &config.iface_name;
        let mut carriers = self.0.lock().unwrap();
        if get_interface_index_by_name(iface) != Some(config.index) {
            return Err(PppoeError::IfaceNotFound(iface.clone()));
        }
        let carrier = carriers.entry(config.index).or_default();
        // Do not overwrite a live session's ingress key or IP address binding.
        if carrier.sessions.contains_key(&config.link_id)
            || carrier
                .sessions
                .values()
                .any(|p| (p.vlan == vlan && p.sid == lcp.session_id) || p.client == nego.client_ip)
        {
            return Err(PppoeError::SessionSetupFailed(format!(
                "duplicate native PPPoE session or address on {iface}"
            )));
        }
        set_address(iface, nego.client_ip, nego.server_ip)?;
        let mac = MacAddr::new(
            lcp.server_mac[0],
            lcp.server_mac[1],
            lcp.server_mac[2],
            lcp.server_mac[3],
            lcp.server_mac[4],
            lcp.server_mac[5],
        );
        let mut neighbours =
            vec![IpAddr::V4(nego.server_ip), IpAddr::V6(eui64_linklocal_from_mac(&lcp.server_mac))];
        if let Some(id) = nego.ipv6cp_server_id.as_deref().filter(|id| id.len() == 8) {
            let remote = IpAddr::V6(iface_id_linklocal(id));
            if !neighbours.contains(&remote) {
                neighbours.push(remote);
            }
        }
        for &addr in &neighbours {
            set_neighbour(iface, addr, mac);
        }

        let linklocal =
            nego.ipv6cp_client_id.as_deref().filter(|id| id.len() == 8).and_then(|id| {
                let addr = iface_id_linklocal(id);
                if carrier.sessions.values().any(|p| p.linklocal == Some(addr)) {
                    return Some(addr);
                }
                if carrier.sessions.values().any(|p| p.linklocal.is_some()) {
                    // Never flush a sibling's negotiated link-local address.
                    return install_linklocal(iface, addr);
                }
                let (prev, new) = setup_linklocal(iface, Some(id));
                carrier.previous_linklocal = prev;
                new
            });
        carrier.sessions.insert(
            config.link_id,
            Peer {
                vlan,
                sid: lcp.session_id,
                client: nego.client_ip,
                gateway: nego.server_ip,
                mac,
                neighbours,
                linklocal,
            },
        );
        let lease = KernelLease {
            sessions: self.clone(),
            link: config.link_id,
            index: config.index,
            iface: iface.clone(),
        };
        Ok((lease, linklocal))
    }
}

impl Drop for KernelLease {
    fn drop(&mut self) {
        let mut carriers = self.sessions.0.lock().unwrap();
        let Some(carrier) = carriers.get_mut(&self.index) else { return };
        let Some(peer) = carrier.sessions.remove(&self.link) else { return };
        let iface = &self.iface;
        // A replacement NIC can already have the old carrier's name.
        if get_interface_index_by_name(iface) != Some(self.index) {
            if carrier.sessions.is_empty() {
                carriers.remove(&self.index);
            }
            return;
        }
        let _ = Command::new("ip")
            .args([
                "addr",
                "del",
                &peer.client.to_string(),
                "peer",
                &format!("{}/32", peer.gateway),
                "dev",
                iface,
            ])
            .output();
        // Linux may withdraw secondary addresses with the same peer when
        // promote_secondaries is off. Restore only addresses we still own.
        for other in carrier.sessions.values().filter(|p| p.gateway == peer.gateway) {
            if let Err(e) = set_address(iface, other.client, other.gateway) {
                tracing::warn!(iface, %e, "failed to restore native PPPoE address");
            }
        }
        for addr in peer.neighbours {
            if let Some(other) = carrier.sessions.values().find(|p| p.neighbours.contains(&addr)) {
                if other.mac != peer.mac {
                    set_neighbour(iface, addr, other.mac);
                }
            } else {
                let _ = Command::new("ip")
                    .args(["neigh", "del", &addr.to_string(), "dev", iface])
                    .output();
            }
        }
        if let Some(addr) = peer.linklocal
            && !carrier.sessions.values().any(|p| p.linklocal == Some(addr))
        {
            let _ = Command::new("ip")
                .args(["-6", "addr", "del", &format!("{addr}/64"), "dev", iface])
                .output();
        }
        if !carrier.sessions.values().any(|p| p.linklocal.is_some())
            && let Some(prev) = carrier.previous_linklocal.take()
        {
            install_linklocal(iface, prev);
        }
        if carrier.sessions.is_empty() {
            carriers.remove(&self.index);
        }
    }
}

pub(crate) struct SessionHandle {
    _session_guard: Box<dyn DataplaneGuard>,
    kernel: KernelLease,
    pub(crate) ipv6cp_client_linklocal: Option<Ipv6Addr>,
    pub(crate) mtu: u16,
    connected_at: std::time::Instant,
}

impl SessionHandle {
    pub(crate) async fn shutdown(
        self,
        route_service: &IpRouteService,
        dataplane: &Arc<WanLinkDataplane>,
    ) {
        route_service.remove_ipv4_link_route(self.kernel.link).await;
        route_service.remove_ipv4_wan_reachable(self.kernel.link).await;
        dataplane.unbind_wan_ipv4();
        tracing::info!(
            iface = %self.kernel.iface,
            link_id = %self.kernel.link,
            connected_secs = self.connected_at.elapsed().as_secs(),
            "PPPoE system state cleaned up"
        );
    }
}

pub(crate) async fn create_session(
    config: &PPPoEClientConfig,
    lcp: &LcpPhaseResult,
    nego: &NegotiationResult,
    route_service: &IpRouteService,
    dataplane: &Arc<WanLinkDataplane>,
    sessions: &NativeSessions,
) -> Result<SessionHandle, PppoeError> {
    let mut mru = lcp.mru.min(config.requested_mru);
    if lcp.peer_mru > 0 {
        mru = mru.min(lcp.peer_mru);
    }
    let client_ip = nego.client_ip;
    let server_ip = nego.server_ip;
    let iface_name = &config.iface_name;
    let index = config.index;
    let iface_mac = config.iface_mac;

    tracing::info!(
        "applying native PPPoE system state iface={} client_ip={} peer_ip={} mru={} session_id={}",
        iface_name,
        client_ip,
        server_ip,
        mru,
        lcp.session_id
    );

    // Install encapsulation before publishing a route that can redirect LAN traffic.
    let dmac: [u8; 6] = lcp.server_mac[..6].try_into().expect("server MAC must be 6 bytes");
    let tmpl = PppoeEgressTmpl {
        dmac,
        smac: iface_mac.octets(),
        eth_proto: (0x8864u16).to_be(),
        ver_type: 0x11,
        code: 0x00,
        session_id: lcp.session_id.to_be(),
        ..Default::default()
    };
    let (kernel, client_linklocal_v6) =
        sessions.install(config, lcp, nego, dataplane.vlan_key(index))?;
    let session_guard =
        dataplane.attach_pppoe_session(index, tmpl, mru).map_err(PppoeError::EbpfInitFailed)?;

    dataplane.bind_pppoe_ipv4(index, client_ip, server_ip, iface_mac);

    let lan_info = LanRouteInfo {
        vid: None,
        ifindex: index,
        iface_name: iface_name.clone(),
        iface_ip: IpAddr::V4(client_ip),
        mac: Some(iface_mac),
        prefix: 32,
        mode: LanRouteMode::WanReachable,
    };
    route_service.insert_ipv4_wan_reachable(config.link_id, lan_info).await;
    route_service
        .insert_ipv4_link_route(
            config.link_id,
            WanRouteTarget::link(
                config.chain_id,
                RouteTargetInfo::new_gateway_v4(
                    index,
                    iface_name,
                    Some(iface_mac),
                    client_ip,
                    server_ip,
                    config.default_router,
                )
                .with_mtu(Some(mru)),
            ),
        )
        .await;

    tracing::info!(
        "native PPPoE eBPF TC enabled for iface={} session_id={}",
        iface_name,
        lcp.session_id
    );

    Ok(SessionHandle {
        _session_guard: session_guard,
        kernel,
        ipv6cp_client_linklocal: client_linklocal_v6,
        mtu: mru,
        connected_at: std::time::Instant::now(),
    })
}

fn setup_linklocal(
    iface_name: &str,
    client_iface_id: Option<&[u8]>,
) -> (Option<std::net::Ipv6Addr>, Option<std::net::Ipv6Addr>) {
    let prev = get_existing_linklocal(iface_name);
    let mut new = None;

    if let Some(iface_id) = client_iface_id
        && iface_id.len() == 8
    {
        let addr = iface_id_linklocal(iface_id);

        let _ = std::process::Command::new("ip")
            .args(["-6", "addr", "flush", "dev", iface_name, "scope", "link"])
            .output();

        new = install_linklocal(iface_name, addr);
    }

    (prev, new)
}

fn install_linklocal(iface: &str, addr: Ipv6Addr) -> Option<Ipv6Addr> {
    let result = Command::new("ip")
        .args(["-6", "addr", "replace", &format!("{addr}/64"), "dev", iface])
        .output();
    if !result.as_ref().is_ok_and(|out| out.status.success()) {
        tracing::warn!(iface, %addr, ?result, "failed to install IPv6CP address");
        return None;
    }
    // IPv6CP can add more than one link-local on a shared interface.
    // Publish only the address the kernel actually installed for this session.
    let index = get_interface_index_by_name(iface)?;
    if !crate::arp::interface_ipv6_addrs(index).is_ok_and(|addrs| addrs.contains(&addr)) {
        tracing::error!(iface, %addr, "IPv6CP link-local missing after replace");
        return None;
    }
    Some(addr)
}

fn eui64_linklocal_from_mac(mac: &[u8]) -> std::net::Ipv6Addr {
    let a = mac[0] ^ 0x02;
    let b = mac[1];
    let c = mac[2];
    let d = mac[3];
    let e = mac[4];
    let f = mac[5];
    std::net::Ipv6Addr::new(
        0xfe80,
        0,
        0,
        0,
        ((a as u16) << 8) | (b as u16),
        ((c as u16) << 8) | 0x00ff,
        0xfe00 | (d as u16),
        ((e as u16) << 8) | (f as u16),
    )
}

fn iface_id_linklocal(id: &[u8]) -> std::net::Ipv6Addr {
    std::net::Ipv6Addr::new(
        0xfe80,
        0,
        0,
        0,
        ((id[0] as u16) << 8) | (id[1] as u16),
        ((id[2] as u16) << 8) | (id[3] as u16),
        ((id[4] as u16) << 8) | (id[5] as u16),
        ((id[6] as u16) << 8) | (id[7] as u16),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLACE_IFACE: &str = "dum_ll_replace";
    const NO_OLD_IFACE: &str = "dum_ll_no_old";
    const NO_NEW_IFACE: &str = "dum_ll_no_new";
    const INVALID_ID_IFACE: &str = "dum_ll_bad_id";
    const RESTORE_IFACE: &str = "dum_ll_restore";
    const OLD_ID: [u8; 8] = [0xaa, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x00, 0x01];
    const NEW_ID: [u8; 8] = [0xbb, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x00, 0x02];

    fn old_addr() -> std::net::Ipv6Addr {
        iface_id_linklocal(&OLD_ID)
    }

    fn new_addr() -> std::net::Ipv6Addr {
        iface_id_linklocal(&NEW_ID)
    }

    fn can_create_dummy(iface: &str) -> bool {
        teardown(iface);
        let created = std::process::Command::new("ip")
            .args(["link", "add", iface, "type", "dummy"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !created {
            eprintln!("[SKIP] cannot create dummy interface (need root?)");
            return false;
        }
        let up = std::process::Command::new("ip")
            .args(["link", "set", iface, "up"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !up {
            eprintln!("[SKIP] cannot set dummy interface up");
            teardown(iface);
            return false;
        }
        let _ = std::process::Command::new("ip")
            .args(["link", "set", iface, "addrgenmode", "none"])
            .status();
        true
    }

    fn setup_with_addr(iface: &str, addr: std::net::Ipv6Addr) -> bool {
        std::process::Command::new("ip")
            .args(["-6", "addr", "add", &format!("{}/64", addr), "dev", iface])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn remove_addr(iface: &str, addr: std::net::Ipv6Addr) -> bool {
        std::process::Command::new("ip")
            .args(["-6", "addr", "del", &format!("{}/64", addr), "dev", iface])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn teardown(iface: &str) {
        let _ = std::process::Command::new("ip").args(["link", "del", iface]).output();
    }

    #[test]
    #[ignore = "requires CAP_NET_ADMIN in an isolated network namespace"]
    fn native_sessions_release_only_their_own_kernel_state() {
        let iface = "dum_native";
        assert!(can_create_dummy(iface));
        assert!(setup_with_addr(iface, old_addr()));
        let index = get_interface_index_by_name(iface).unwrap();
        let sessions = NativeSessions::default();
        let dial = |sid, client, id: [u8; 8]| {
            let config = PPPoEClientConfig::new(
                Uuid::new_v4(),
                index,
                iface.into(),
                MacAddr::new(2, 0, 0, 0, 0, 1),
                "user".into(),
                "pass".into(),
                false,
                1492,
                None,
            );
            let lcp = LcpPhaseResult {
                session_id: sid,
                server_mac: vec![2, 0, 0, 0, 0, 2],
                mru: 1492,
                magic_number: 1,
                auth_type: 0xc023,
                auth_algorithm: None,
                peer_mru: 1492,
                peer_magic: 2,
            };
            let nego = NegotiationResult {
                client_ip: Ipv4Addr::new(192, 0, 2, client),
                server_ip: Ipv4Addr::new(192, 0, 2, 1),
                ipv6cp_client_id: Some(id.to_vec()),
                ipv6cp_server_id: None,
                echo_req_id: 0,
            };
            sessions.install(&config, &lcp, &nego, VlanKey::untagged(index))
        };
        let show = |kind| {
            let out = Command::new("ip").args([kind, "show", "dev", iface]).output().unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        let (first, _) = dial(1, 2, NEW_ID).unwrap();
        assert!(dial(1, 3, NEW_ID).is_err());
        assert!(dial(2, 2, NEW_ID).is_err());
        let (second, _) = dial(2, 3, NEW_ID).unwrap();
        let mut third_id = NEW_ID;
        third_id[7] += 1;
        let (third, _) = dial(3, 4, third_id).unwrap();
        drop(first);
        let addresses = show("addr");
        assert!(!addresses.contains("192.0.2.2 "));
        assert!(addresses.contains("192.0.2.3 "));
        assert!(addresses.contains(&new_addr().to_string()));
        assert!(addresses.contains(&iface_id_linklocal(&third_id).to_string()));
        assert!(show("neigh").contains("192.0.2.1 "));
        drop(second);
        assert!(!show("addr").contains(&new_addr().to_string()));
        drop(third);
        assert!(show("addr").contains(&old_addr().to_string()));
        assert!(!show("neigh").contains("192.0.2.1 "));
        teardown(iface);
    }

    #[test]
    fn test_setup_linklocal_replace() {
        let iface = REPLACE_IFACE;
        if !can_create_dummy(iface) {
            return;
        }
        assert!(setup_with_addr(iface, old_addr()), "should set old link-local");
        assert_eq!(
            get_existing_linklocal(iface),
            Some(old_addr()),
            "old address should be present"
        );

        let (prev, new) = setup_linklocal(iface, Some(&NEW_ID));
        assert_eq!(prev, Some(old_addr()), "should return old as prev");
        assert_eq!(new, Some(new_addr()), "should return new addr");
        assert_eq!(
            get_existing_linklocal(iface),
            Some(new_addr()),
            "only new link-local should remain"
        );

        teardown(iface);
    }

    #[test]
    fn test_setup_linklocal_no_old() {
        let iface = NO_OLD_IFACE;
        if !can_create_dummy(iface) {
            return;
        }

        let (prev, new) = setup_linklocal(iface, Some(&NEW_ID));
        assert_eq!(new, Some(new_addr()), "should set new addr");
        assert_eq!(
            get_existing_linklocal(iface),
            Some(new_addr()),
            "new link-local should be on interface"
        );
        if let Some(prev) = prev {
            assert_ne!(prev, new_addr(), "prev should differ from new");
        }

        teardown(iface);
    }

    #[test]
    fn test_setup_linklocal_no_new() {
        let iface = NO_NEW_IFACE;
        if !can_create_dummy(iface) {
            return;
        }
        assert!(setup_with_addr(iface, old_addr()), "should set old link-local");

        let (prev, new) = setup_linklocal(iface, None);
        assert_eq!(prev, Some(old_addr()), "should capture old as prev");
        assert_eq!(new, None, "new should be None");
        assert_eq!(
            get_existing_linklocal(iface),
            Some(old_addr()),
            "old address should still be present"
        );

        teardown(iface);
    }

    #[test]
    fn test_setup_linklocal_invalid_id() {
        let iface = INVALID_ID_IFACE;
        if !can_create_dummy(iface) {
            return;
        }

        let before = get_existing_linklocal(iface);

        let short_id: &[u8] = &[0xaa, 0xbb];
        let (_prev, new) = setup_linklocal(iface, Some(short_id));
        assert_eq!(new, None, "new should be None for invalid id length");
        assert_eq!(
            get_existing_linklocal(iface),
            before,
            "interface should be unchanged for invalid id"
        );

        teardown(iface);
    }

    #[test]
    fn test_linklocal_restore() {
        let iface = RESTORE_IFACE;
        if !can_create_dummy(iface) {
            return;
        }
        assert!(setup_with_addr(iface, old_addr()), "should set old link-local");

        let (prev, _new) = setup_linklocal(iface, Some(&NEW_ID));
        assert_eq!(prev, Some(old_addr()));
        assert_eq!(
            get_existing_linklocal(iface),
            Some(new_addr()),
            "new link-local should be on interface"
        );

        assert!(remove_addr(iface, new_addr()), "should remove new addr");
        if let Some(prev) = prev {
            assert!(setup_with_addr(iface, prev), "should restore old addr");
        }
        assert_eq!(
            get_existing_linklocal(iface),
            Some(old_addr()),
            "old link-local should be restored"
        );

        teardown(iface);
    }
}
