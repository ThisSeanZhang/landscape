// ── TC chain: two-netns integration tests ──
//
// Attach the TC classifier programs to a real veth and observe redirected /
// encapsulated frames landing on the peer side (real skb, real meta handoff).

use std::mem::MaybeUninit;
use std::process::Command;
use std::time::Duration;

use etherparse::{IcmpEchoHeader, Icmpv4Type, PacketBuilder};
use libbpf_rs::{
    MapCore, MapFlags,
    skel::{OpenSkel, SkelBuilder as _},
};

use crate::skel::xdp_lan_route::XdpLanRouteSkelBuilder;
use crate::tests::helper::map::insert_route4_lan_entry;
use crate::tests::helper::net::{
    NetNsGuard, TCAttach, VethPair, build_tcp_pkt, dummy_recv_count, dummy_recv_other, dummy_reset,
    send_raw_packet, settle, wait_for,
};
use crate::tests::test_xdp_dummy::TestXdpDummySkelBuilder;

use super::tc_lan_member::{native_member, test_adapter};
use crate::skel::tc_lan_route::TcLanRouteSkelBuilder;

use crate::skel::tc_wan_pppoe_exit::TcWanPppoeExitSkelBuilder;
use crate::skel::tc_wan_pppoe_exit::types::pppoe_egress_tmpl;

/// Common two-veth-pair environment: an ingress pair crossing into a peer
/// netns, plus an out pair kept entirely in the test netns (redirect target).
struct TcEnv {
    test_ns: NetNsGuard,
    peer_ns: NetNsGuard,
    pair: VethPair,
    out_pair: VethPair,
    h_i: u32,
    out_h_i: u32,
}

impl TcEnv {
    fn two_pairs(prefix: &str) -> Self {
        let test_ns = NetNsGuard::create(prefix);
        let peer_ns = NetNsGuard::create(&format!("{prefix}p"));
        let (pair, out_pair) = {
            let _e = test_ns.enter();
            (VethPair::create_with_netns(prefix, &peer_ns), VethPair::create(&format!("{prefix}o")))
        };
        let (h_i, out_h_i) = {
            let _e = test_ns.enter();
            (pair.host_ifindex(), out_pair.host_ifindex())
        };
        TcEnv { test_ns, peer_ns, pair, out_pair, h_i, out_h_i }
    }
}

fn icmp_echo(src_mac: [u8; 6], dst_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(src_mac, dst_mac)
        .ipv4(src_ip, dst_ip, 64)
        .icmpv4(Icmpv4Type::EchoRequest(IcmpEchoHeader { id: 1, seq: 1 }));
    let payload = [0u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).expect("build icmp packet");
    pkt
}

fn pppoe_tmpl(session_id: u16) -> pppoe_egress_tmpl {
    pppoe_egress_tmpl {
        dmac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        smac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        eth_proto: 0x8864u16.to_be(),
        ver_type: 0x11,
        code: 0x00,
        session_id: session_id.to_be(),
        ..Default::default()
    }
}

// ── 1: tc_lan_member on a real veth redirects to the out pair ──

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_lan_ingress_redirect() {
    let env = TcEnv::two_pairs("tclin");
    let pin_root = crate::tests::isolated_pin_root("tc-lan-redir");

    let mut b = TcLanRouteSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut obj = MaybeUninit::uninit();
    let skel = b.open(&mut obj).unwrap().load().unwrap();

    let mut member_obj = MaybeUninit::uninit();
    let member = native_member(&mut member_obj, &skel, env.h_i);

    // LAN route → out-pair host veth (must differ from the ingress device)
    insert_route4_lan_entry(
        &skel.maps.rt4_lan_map,
        32,
        [10, 0, 0, 5].into(),
        [0; 4].into(),
        0,
        env.out_h_i,
        false,
        [0; 6],
    );

    // counting dummy on the out-pair peer
    let mut db = TestXdpDummySkelBuilder::default();
    db.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut dobj = MaybeUninit::uninit();
    let dummy = db.open(&mut dobj).unwrap().load().unwrap();

    let _attach;
    let _dl;
    {
        let _e = env.test_ns.enter();
        _attach = TCAttach::attach_ingress(&member.progs.tc_lan_member, env.h_i as i32);
        _dl = dummy.progs.xdp_test_dummy.attach_xdp(env.out_pair.peer_ifindex() as i32).unwrap();
    }

    let pkt = build_tcp_pkt([10, 0, 0, 1], [10, 0, 0, 5]);
    dummy_reset(&dummy.maps.dummy_recv_map);
    {
        let _e = env.peer_ns.enter();
        send_raw_packet(env.pair.peer(), &pkt);
    }
    wait_for("TC LAN redirect delivered to out peer", Duration::from_secs(5), || {
        dummy_recv_count(&dummy.maps.dummy_recv_map, false) == 1
    });

    // the sender MAC/IP was learned (learn_src_ip4_vmac_tc)
    let mut mac_key = [0u8; size_of::<crate::maps::Vmac4Key>()];
    mac_key[..4].copy_from_slice(&[10, 0, 0, 1]);
    mac_key[4..].copy_from_slice(&env.h_i.to_ne_bytes());
    let learned = skel.maps.ip4_vmac.lookup(&mac_key, MapFlags::ANY).unwrap();
    let raw = learned.expect("ip4_vmac should have learned the sender 10.0.0.1");
    assert_eq!(&raw[4..10], &[0x02, 0, 0, 0, 0, 0x01], "learned sender MAC");

    drop(dummy);
    drop(skel);
}

// ── 2: XDP→TC meta handoff bridge (XDP writes meta, TC redirects) ──

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_handoff_bridge() {
    let env = TcEnv::two_pairs("tchof");
    let pin_root = crate::tests::isolated_pin_root("tc-handoff");

    // Only metadata from XDP can select the test adapter redirect.
    let mut xb = XdpLanRouteSkelBuilder::default();
    xb.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut xobj = MaybeUninit::uninit();
    let xskel = xb.open(&mut xobj).unwrap().load().unwrap();

    let mut tobj = MaybeUninit::uninit();
    let tskel = test_adapter(&mut tobj, None);

    // LAN route → out-pair host veth; xdp_redirect_able stays EMPTY so the
    // XDP program takes the TC-handoff path (writes XDP_HANDOFF_TC_REDIRECT_MAGIC).
    insert_route4_lan_entry(
        &xskel.maps.rt4_lan_map,
        32,
        [10, 0, 0, 5].into(),
        [0; 4].into(),
        0,
        env.out_h_i,
        false,
        [0; 6],
    );

    // counting dummy on the out-pair peer
    let mut db = TestXdpDummySkelBuilder::default();
    db.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut dobj = MaybeUninit::uninit();
    let dummy = db.open(&mut dobj).unwrap().load().unwrap();

    let _xl;
    let _attach;
    let _dl;
    {
        let _e = env.test_ns.enter();
        _xl = xskel.progs.xdp_route4_lan_ingress.attach_xdp(env.h_i as i32).unwrap();
        _attach = TCAttach::attach_ingress(&tskel.progs.test_lan_handoff, env.h_i as i32);
        _dl = dummy.progs.xdp_test_dummy.attach_xdp(env.out_pair.peer_ifindex() as i32).unwrap();
    }

    let pkt = build_tcp_pkt([10, 0, 0, 1], [10, 0, 0, 5]);
    dummy_reset(&dummy.maps.dummy_recv_map);
    {
        let _e = env.peer_ns.enter();
        send_raw_packet(env.pair.peer(), &pkt);
    }
    wait_for("XDP→TC handoff meta redirected to out peer", Duration::from_secs(5), || {
        dummy_recv_count(&dummy.maps.dummy_recv_map, false) == 1
    });

    drop(dummy);
    drop(xskel);
    drop(tskel);
}

// ── 3: tc_firewall WAN egress/ingress on a real veth ──

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_firewall_wan_egress_ingress() {
    let env = TcEnv::two_pairs("tcfw");
    {
        let _e = env.test_ns.enter();
        Command::new("ip")
            .args(["link", "set", "dev", env.pair.host(), "address", "02:00:00:00:00:01"])
            .output()
            .unwrap();
        Command::new("ip")
            .args(["addr", "add", "10.0.0.1/24", "dev", env.pair.host()])
            .output()
            .unwrap();
        // the veth XDP-pass path strips the Ethernet header before the stack,
        // so the kernel cannot learn the sender MAC from the ping; seed the
        // neighbour entry so the ICMP reply goes out immediately.
        Command::new("ip")
            .args([
                "neigh",
                "replace",
                "10.0.0.2",
                "lladdr",
                "02:00:00:00:00:02",
                "dev",
                env.pair.host(),
            ])
            .output()
            .unwrap();
    }

    let pin_root = crate::tests::isolated_pin_root("tc-fw");
    let mut b = crate::skel::tc_firewall::TcFirewallSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut obj = MaybeUninit::uninit();
    let skel = b.open(&mut obj).unwrap().load().unwrap();

    let mut db = TestXdpDummySkelBuilder::default();
    db.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut dobj = MaybeUninit::uninit();
    let dummy = db.open(&mut dobj).unwrap().load().unwrap();

    let _ae;
    let _ai;
    let _dl;
    {
        let _e = env.test_ns.enter();
        _ae = TCAttach::attach_egress(&skel.progs.tc_firewall_wan_egress_v4, env.h_i as i32);
        _ai = TCAttach::attach_ingress(&skel.progs.tc_firewall_wan_ingress_v4, env.h_i as i32);
    }
    {
        let _e = env.peer_ns.enter();
        _dl = dummy.progs.xdp_test_dummy.attach_xdp(env.pair.peer_ifindex() as i32).unwrap();
    }

    // block map key: ipv4_lpm_key { prefixlen = 32, addr }
    let block_key = || {
        let mut k = [0u8; 8];
        k[0..4].copy_from_slice(&32u32.to_ne_bytes());
        k
    };
    let block_val = [1u8, 0, 0, 0];

    // 1) egress allow: outbound frame reaches the peer
    let out =
        icmp_echo([0x02, 0, 0, 0, 0, 0x02], [0x02, 0, 0, 0, 0, 0x05], [10, 0, 0, 2], [10, 0, 0, 5]);
    dummy_reset(&dummy.maps.dummy_recv_map);
    {
        let _e = env.test_ns.enter();
        send_raw_packet(env.pair.host(), &out);
    }
    wait_for("egress firewall passed frame to peer", Duration::from_secs(5), || {
        dummy_recv_count(&dummy.maps.dummy_recv_map, false) == 1
    });

    // 2) egress block (daddr) → frame dropped
    let mut k = block_key();
    k[4..8].copy_from_slice(&[10, 0, 0, 5]);
    skel.maps.firewall_block_ip4_map.update(&k, &block_val, MapFlags::ANY).unwrap();
    dummy_reset(&dummy.maps.dummy_recv_map);
    {
        let _e = env.test_ns.enter();
        send_raw_packet(env.pair.host(), &out);
    }
    settle(300);
    assert_eq!(
        dummy_recv_count(&dummy.maps.dummy_recv_map, false),
        0,
        "egress firewall should drop the blocked daddr"
    );
    skel.maps.firewall_block_ip4_map.delete(&k).unwrap();

    // 3) ingress allow: peer pings the host veth IP, reply comes back
    let ping =
        icmp_echo([0x02, 0, 0, 0, 0, 0x02], [0x02, 0, 0, 0, 0, 0x01], [10, 0, 0, 2], [10, 0, 0, 1]);
    dummy_reset(&dummy.maps.dummy_recv_map);
    {
        let _e = env.peer_ns.enter();
        send_raw_packet(env.pair.peer(), &ping);
    }
    wait_for("ingress firewall passed ping, host replied", Duration::from_secs(5), || {
        dummy_recv_count(&dummy.maps.dummy_recv_map, false) == 1
    });

    // 4) ingress block (saddr) → no reply
    let mut k = block_key();
    k[4..8].copy_from_slice(&[10, 0, 0, 2]);
    skel.maps.firewall_block_ip4_map.update(&k, &block_val, MapFlags::ANY).unwrap();
    dummy_reset(&dummy.maps.dummy_recv_map);
    {
        let _e = env.peer_ns.enter();
        send_raw_packet(env.pair.peer(), &ping);
    }
    settle(300);
    assert_eq!(
        dummy_recv_count(&dummy.maps.dummy_recv_map, false),
        0,
        "ingress firewall should drop the blocked saddr"
    );

    drop(dummy);
    drop(skel);
}

/// Force a cross-WAN redirect with an empty BPF neighbour map. The on-link
/// host answers ARP, while the gateway has a different permanent kernel MAC.
#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_wan_root_neighbour_miss_delivers_via_selected_next_hop() {
    use std::io::Read;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::fd::AsFd;
    use std::sync::Arc;

    use landscape_common::net::MacAddr;
    use landscape_common::route::{RouteTargetInfo, WanRouteTarget};

    use crate::LandscapeMapPath;
    use crate::chain::wan_link::WanLinkDataplane;
    use crate::maps::route::seed_flow_targets_v4;
    use crate::maps::wan_trie::dispatcher::WanTrieDispatcher;
    use crate::route_backbone::{RouteBackbone, pinned_map};
    use crate::skel::tc_wan_egress_route::TcWanEgressRouteSkelBuilder;

    let env = TcEnv::two_pairs("tcn4");
    let ip = |args: &[&str]| assert!(Command::new("ip").args(args).status().unwrap().success());
    let gateway = Ipv4Addr::new(192, 0, 2, 1);
    let wan = Ipv4Addr::new(192, 0, 2, 10);
    let src_mac = MacAddr(2, 0, 0, 0, 0, 10);
    let mut capture = {
        let _peer = env.peer_ns.enter();
        ip(&["link", "set", env.pair.peer(), "address", "02:00:00:00:00:50"]);
        ip(&["addr", "add", "192.0.2.80/24", "dev", env.pair.peer()]);
        let socket = socket2::Socket::new(
            socket2::Domain::PACKET,
            socket2::Type::RAW,
            Some(i32::from((libc::ETH_P_ALL as u16).to_be()).into()),
        )
        .unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        socket
    };
    let _router = env.test_ns.enter();
    ip(&["link", "set", env.pair.host(), "address", "02:00:00:00:00:0a"]);
    ip(&["addr", "add", "192.0.2.10/24", "dev", env.pair.host()]);
    ip(&[
        "neigh",
        "replace",
        "192.0.2.1",
        "lladdr",
        "02:00:00:00:00:01",
        "nud",
        "permanent",
        "dev",
        env.pair.host(),
    ]);

    // Make Linux choose the first WAN for both destinations. Landscape then
    // selects the second WAN and its own next hop, even for the /32 route.
    ip(&["addr", "add", "198.51.100.2/24", "dev", env.out_pair.host()]);
    ip(&[
        "neigh",
        "replace",
        "198.51.100.1",
        "lladdr",
        "02:00:00:00:00:99",
        "nud",
        "permanent",
        "dev",
        env.out_pair.host(),
    ]);
    for route in ["192.0.2.80/32", "203.0.113.8/32"] {
        ip(&["route", "add", route, "via", "198.51.100.1", "dev", env.out_pair.host()]);
    }

    let pins = crate::tests::isolated_pin_root("tc-wan-root-neigh");
    let paths = Arc::new(LandscapeMapPath::from_root(&pins));
    crate::maps::init_maps_for_test(&paths);
    let backbone =
        Arc::new(RouteBackbone::new(paths.clone(), Arc::new(WanTrieDispatcher::new())).unwrap());
    let link = WanLinkDataplane::new(backbone.clone(), 9, Some(env.h_i), true).unwrap();
    link.bind_wan_ipv4(env.h_i, wan, Some(gateway), 24, Some(src_mac));
    let firewall = link.attach_firewall(env.h_i, true).unwrap();
    let mut entry_builder = TcWanEgressRouteSkelBuilder::default();
    entry_builder.object_builder_mut().pin_root_path(&pins).unwrap();
    let mut entry_obj = MaybeUninit::uninit();
    let mut open = entry_builder.open(&mut entry_obj).unwrap();
    let roots = pinned_map(&paths.tc_wan_egress_roots_path()).unwrap();
    open.maps.tc_wan_egress_roots.reuse_fd(roots.as_fd()).unwrap();
    backbone
        .reuse_route_cache(&mut open.maps.rt_cache_ctrl_map, &mut open.maps.rt_cache_arena)
        .unwrap();
    let entry = open.load().unwrap();
    let target = RouteTargetInfo::new_gateway_v4(
        env.h_i,
        env.pair.host(),
        Some(src_mac),
        wan,
        gateway,
        true,
    );
    seed_flow_targets_v4(
        &entry.maps.rt4_flow_target_map,
        0,
        &[(WanRouteTarget::link(9, target), 1)],
    );

    let _first = TCAttach::attach_egress(&entry.progs.tc_wan_egress_route, env.out_h_i as i32);
    let _target = TCAttach::attach_egress(&entry.progs.tc_wan_egress_route, env.h_i as i32);
    let sender = UdpSocket::bind((wan, 0)).unwrap();
    for (dst, last_octet) in [([192, 0, 2, 80], 0x50), ([203, 0, 113, 8], 1)] {
        sender.send_to(b"tc-neigh", (Ipv4Addr::from(dst), 7777)).unwrap();
        let mut frame = [0u8; 2048];
        let mut received = false;
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            let n = capture.read(&mut frame).expect("receive resolved frame on target WAN peer");
            if n >= 50
                && frame[12..14] == [8, 0]
                && frame[30..34] == dst
                && &frame[42..50] == b"tc-neigh"
            {
                assert_eq!(frame[..6], [2, 0, 0, 0, 0, last_octet], "destination {dst:?}");
                assert_eq!(frame[6..12], src_mac.octets());
                received = true;
                break;
            }
        }
        assert!(received, "target WAN did not deliver {dst:?}");
    }
    drop(firewall);
    link.close();
}

// ── 4: tc_wan_pppoe_exit encapsulation on a real veth ──

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_wan_pppoe_exit_encap() {
    let env = TcEnv::two_pairs("tcppp");
    {
        let _e = env.test_ns.enter();
        Command::new("ip")
            .args(["addr", "add", "10.0.0.1/24", "dev", env.pair.host()])
            .output()
            .unwrap();
        Command::new("ip")
            .args([
                "neigh",
                "replace",
                "10.0.0.2",
                "lladdr",
                "02:00:00:00:00:02",
                "dev",
                env.pair.host(),
            ])
            .output()
            .unwrap();
    }
    let pin_root = crate::tests::isolated_pin_root("tc-pppoe");

    let mut b = TcWanPppoeExitSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut obj = MaybeUninit::uninit();
    let mut open = b.open(&mut obj).unwrap();
    open.maps.rodata_data.as_deref_mut().unwrap().pppoe_tmpl = pppoe_tmpl(0x2233);
    let skel = open.load().unwrap();

    let mut db = TestXdpDummySkelBuilder::default();
    db.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut dobj = MaybeUninit::uninit();
    let dummy = db.open(&mut dobj).unwrap().load().unwrap();

    let _attach;
    let _dl;
    {
        let _e = env.test_ns.enter();
        _attach = TCAttach::attach_egress(&skel.progs.tc_wan_pppoe_exit_redirect, env.h_i as i32);
    }
    {
        let _e = env.peer_ns.enter();
        _dl = dummy.progs.xdp_test_dummy.attach_xdp(env.pair.peer_ifindex() as i32).unwrap();
    }

    // ICMP echo from the host stack exits the host veth → egress encapsulation
    // → the peer receives a PPPoE frame (counted as "other", not v4)
    dummy_reset(&dummy.maps.dummy_recv_map);
    {
        let _e = env.test_ns.enter();
        let out = Command::new("ping").args(["-c", "1", "-W", "1", "10.0.0.2"]).output().unwrap();
        // Peer does not decap PPPoE so ping receives no echo reply (exit code 1);
        // fail loudly on invocation/permission errors (e.g. exit code 2 or signal).
        assert!(
            matches!(out.status.code(), Some(0 | 1)),
            "ping failed unexpectedly: status={:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    wait_for("egress PPPoE encapsulated frame reached peer", Duration::from_secs(5), || {
        dummy_recv_other(&dummy.maps.dummy_recv_map) >= 1
    });
    assert_eq!(
        dummy_recv_count(&dummy.maps.dummy_recv_map, false),
        0,
        "encapsulated frame must not be counted as plain IPv4"
    );

    drop(_attach);
    drop(dummy);
    drop(skel);
}

#[derive(Debug, Clone, Copy)]
struct EthtoolFeatureState {
    idx: usize,
    available: bool,
    active: bool,
}

fn ethtool_ioctl(sock: std::os::fd::RawFd, ifname: &str, buf: &mut [u8]) -> i32 {
    const SIOCETHTOOL: libc::c_ulong = 0x8946;
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let bytes = ifname.as_bytes();
    assert!(bytes.len() < libc::IFNAMSIZ, "ifname too long: {ifname}");
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            ifr.ifr_name.as_mut_ptr() as *mut u8,
            bytes.len(),
        );
        ifr.ifr_ifru.ifru_data = buf.as_mut_ptr() as *mut libc::c_char;
        libc::ioctl(sock, SIOCETHTOOL as _, &mut ifr)
    }
}

fn ethtool_open_socket() -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(raw >= 0, "ethtool socket failed: {}", std::io::Error::last_os_error());
    unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) }
}

fn ethtool_query_features(
    sock: std::os::fd::RawFd,
    ifname: &str,
) -> (usize, std::collections::BTreeMap<String, EthtoolFeatureState>) {
    const ETHTOOL_GSSET_INFO: u32 = 0x0000_0037;
    const ETHTOOL_GSTRINGS: u32 = 0x0000_001b;
    const ETHTOOL_GFEATURES: u32 = 0x0000_003a;
    const ETH_SS_FEATURES: u32 = 4;
    const ETH_GSTRING_LEN: usize = 32;

    let mut sset = [0u8; 20];
    sset[0..4].copy_from_slice(&ETHTOOL_GSSET_INFO.to_ne_bytes());
    sset[8..16].copy_from_slice(&(1u64 << ETH_SS_FEATURES).to_ne_bytes());
    assert_eq!(
        ethtool_ioctl(sock, ifname, &mut sset),
        0,
        "ETHTOOL_GSSET_INFO({ifname}) failed: {}",
        std::io::Error::last_os_error()
    );
    let count = u32::from_ne_bytes(sset[16..20].try_into().unwrap()) as usize;
    assert!(count > 0, "ETHTOOL_GSSET_INFO({ifname}) returned 0 features");

    let mut gstr = vec![0u8; 12 + count * ETH_GSTRING_LEN];
    gstr[0..4].copy_from_slice(&ETHTOOL_GSTRINGS.to_ne_bytes());
    gstr[4..8].copy_from_slice(&ETH_SS_FEATURES.to_ne_bytes());
    gstr[8..12].copy_from_slice(&(count as u32).to_ne_bytes());
    assert_eq!(
        ethtool_ioctl(sock, ifname, &mut gstr),
        0,
        "ETHTOOL_GSTRINGS({ifname}) failed: {}",
        std::io::Error::last_os_error()
    );

    let nblocks = count.div_ceil(32);
    let mut gfeat = vec![0u8; 8 + nblocks * 16];
    gfeat[0..4].copy_from_slice(&ETHTOOL_GFEATURES.to_ne_bytes());
    gfeat[4..8].copy_from_slice(&(nblocks as u32).to_ne_bytes());
    assert_eq!(
        ethtool_ioctl(sock, ifname, &mut gfeat),
        0,
        "ETHTOOL_GFEATURES({ifname}) failed: {}",
        std::io::Error::last_os_error()
    );

    let mut map = std::collections::BTreeMap::new();
    for i in 0..count {
        let raw = &gstr[12 + i * ETH_GSTRING_LEN..12 + (i + 1) * ETH_GSTRING_LEN];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let name = std::str::from_utf8(&raw[..end]).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let blk = i / 32;
        let bit = 1u32 << (i % 32);
        let avail = u32::from_ne_bytes(gfeat[8 + blk * 16..12 + blk * 16].try_into().unwrap());
        let active = u32::from_ne_bytes(gfeat[16 + blk * 16..20 + blk * 16].try_into().unwrap());
        map.insert(
            name.to_string(),
            EthtoolFeatureState {
                idx: i,
                available: (avail & bit) != 0,
                active: (active & bit) != 0,
            },
        );
    }
    (nblocks, map)
}

fn ethtool_set_features_verified(
    ifname: &str,
    required: &[(&str, bool)],
    optional: &[(&str, bool)],
) {
    use std::os::fd::AsRawFd;
    const ETHTOOL_SFEATURES: u32 = 0x0000_003b;

    let sock = ethtool_open_socket();
    let (nblocks, initial) = ethtool_query_features(sock.as_raw_fd(), ifname);

    let mut valid = vec![0u32; nblocks];
    let mut requested = vec![0u32; nblocks];
    for &(name, want) in required {
        let st = initial.get(name).unwrap_or_else(|| {
            panic!("kernel precondition unmet: feature {name:?} missing on {ifname}")
        });
        if st.available {
            valid[st.idx / 32] |= 1u32 << (st.idx % 32);
            if want {
                requested[st.idx / 32] |= 1u32 << (st.idx % 32);
            }
        }
    }
    for &(name, want) in optional {
        if let Some(st) = initial.get(name)
            && st.available
        {
            valid[st.idx / 32] |= 1u32 << (st.idx % 32);
            if want {
                requested[st.idx / 32] |= 1u32 << (st.idx % 32);
            }
        }
    }

    let mut sfeat = vec![0u8; 8 + nblocks * 8];
    sfeat[0..4].copy_from_slice(&ETHTOOL_SFEATURES.to_ne_bytes());
    sfeat[4..8].copy_from_slice(&(nblocks as u32).to_ne_bytes());
    for blk in 0..nblocks {
        sfeat[8 + blk * 8..12 + blk * 8].copy_from_slice(&valid[blk].to_ne_bytes());
        sfeat[12 + blk * 8..16 + blk * 8].copy_from_slice(&requested[blk].to_ne_bytes());
    }
    let sfeat_rc = ethtool_ioctl(sock.as_raw_fd(), ifname, &mut sfeat);
    assert!(
        sfeat_rc >= 0,
        "ETHTOOL_SFEATURES({ifname}) failed: {}",
        std::io::Error::last_os_error()
    );

    // Read back ETHTOOL_GFEATURES `active` bits to verify the kernel actually
    // applied every requested change (guarding against ETHTOOL_F_WISH no-ops).
    let (_, after) = ethtool_query_features(sock.as_raw_fd(), ifname);
    for &(name, want) in required {
        let st = after[name];
        assert_eq!(
            st.active, want,
            "required ethtool feature {name:?} on {ifname} did not reach active={want} \
             (actual={}, available={}, ETHTOOL_SFEATURES rc={sfeat_rc})",
            st.active, st.available
        );
    }
    for &(name, want) in optional {
        if let Some(st) = after.get(name) {
            assert_eq!(
                st.active, want,
                "ethtool feature {name:?} on {ifname} did not reach active={want} \
                 (actual={}, available={}, ETHTOOL_SFEATURES rc={sfeat_rc})",
                st.active, st.available
            );
        }
    }
}

fn assert_tx_gso_features_active(ifname: &str) {
    use std::os::fd::AsRawFd;
    let sock = ethtool_open_socket();
    let (_, feats) = ethtool_query_features(sock.as_raw_fd(), ifname);
    for name in [
        "tx-generic-segmentation",
        "tx-tcp-segmentation",
        "tx-tcp6-segmentation",
        "tx-udp-segmentation",
    ] {
        let st = feats.get(name).unwrap_or_else(|| {
            panic!("kernel precondition unmet: feature {name:?} missing on {ifname}")
        });
        assert!(
            st.active,
            "kernel precondition unmet: expected {name:?} active=true on {ifname} to emit real GSO"
        );
    }
}

fn disable_peer_gro(ifname: &str) {
    ethtool_set_features_verified(
        ifname,
        &[("rx-gro", false)],
        &[("rx-gro-hw", false), ("rx-gro-list", false)],
    );
}

fn disable_tx_gso_and_csum_offload(ifname: &str) {
    ethtool_set_features_verified(
        ifname,
        &[
            ("tx-generic-segmentation", false),
            ("tx-tcp-segmentation", false),
            ("tx-tcp6-segmentation", false),
            ("tx-udp-segmentation", false),
            ("tx-checksum-ip-generic", false),
        ],
        &[
            ("tx-tcp-ecn-segmentation", false),
            ("tx-tcp-mangleid-segmentation", false),
            ("tx-tcp-accecn-segmentation", false),
            ("tx-gso-list", false),
            ("tx-scatter-gather", false),
            ("tx-scatter-gather-fraglist", false),
        ],
    );
    let out = Command::new("ip")
        .args(["link", "set", "dev", ifname, "gso_max_segs", "1"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ip link set {ifname} gso_max_segs 1 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let verify = Command::new("ip").args(["-d", "link", "show", "dev", ifname]).output().unwrap();
    let stdout = String::from_utf8_lossy(&verify.stdout);
    let tokens: Vec<&str> = stdout.split_whitespace().collect();
    let gso_max_segs = tokens.windows(2).find_map(|w| (w[0] == "gso_max_segs").then_some(w[1]));
    assert!(
        verify.status.success() && gso_max_segs == Some("1"),
        "ip -d link show {ifname} did not confirm exact gso_max_segs 1 (got {gso_max_segs:?}): {stdout}"
    );
}

fn ones_complement_checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut carry_byte: Option<u8> = None;
    for chunk in chunks {
        let mut idx = 0;
        if let Some(prev) = carry_byte.take() {
            if let Some(&b) = chunk.first() {
                sum += u32::from(u16::from_be_bytes([prev, b]));
                idx = 1;
            } else {
                carry_byte = Some(prev);
            }
        }
        while idx + 1 < chunk.len() {
            sum += u32::from(u16::from_be_bytes([chunk[idx], chunk[idx + 1]]));
            idx += 2;
        }
        if idx < chunk.len() {
            carry_byte = Some(chunk[idx]);
        }
    }
    if let Some(last) = carry_byte {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn open_peer_vlan_capture_socket(ifindex: u32) -> std::os::fd::OwnedFd {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let raw_fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            (libc::ETH_P_ALL as u16).to_be() as libc::c_int,
        )
    };
    assert!(raw_fd >= 0, "AF_PACKET socket failed: {}", std::io::Error::last_os_error());
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let aux: libc::c_int = 1;
    let rc_aux = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            libc::PACKET_AUXDATA,
            &aux as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc_aux, 0, "setsockopt(PACKET_AUXDATA) failed: {}", std::io::Error::last_os_error());

    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    addr.sll_ifindex = ifindex as i32;
    let rc_bind = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert_eq!(rc_bind, 0, "bind(AF_PACKET) failed: {}", std::io::Error::last_os_error());
    fd
}

fn drain_captured_wire_frames(fd: std::os::fd::RawFd) -> Vec<Vec<u8>> {
    const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
    const TP_STATUS_VLAN_TPID_VALID: u32 = 1 << 6;
    const PACKET_OUTGOING: u8 = 4;

    let mut frames = Vec::new();
    let mut buf = [0u8; 8192];
    let mut ctrl = [0u64; 32];

    loop {
        let mut src_ll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = &mut src_ll as *mut libc::sockaddr_ll as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = std::mem::size_of_val(&ctrl);

        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                break;
            }
            panic!("recvmsg(AF_PACKET) failed: {err}");
        }
        let n = n as usize;
        if n < 14 || src_ll.sll_pkttype == PACKET_OUTGOING {
            continue;
        }
        // Ignore multicast/broadcast kernel noise (IPv6 DAD/RS/mDNS).
        if buf[0] & 0x01 != 0 {
            continue;
        }

        let mut outer_vlan: Option<(u16, u16)> = None;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_PACKET
                    && (*cmsg).cmsg_type == libc::PACKET_AUXDATA
                {
                    let aux = std::ptr::read_unaligned(
                        libc::CMSG_DATA(cmsg) as *const libc::tpacket_auxdata
                    );
                    if aux.tp_status & TP_STATUS_VLAN_VALID != 0 {
                        let tpid = if aux.tp_status & TP_STATUS_VLAN_TPID_VALID != 0 {
                            aux.tp_vlan_tpid
                        } else {
                            0x8100
                        };
                        outer_vlan = Some((tpid, aux.tp_vlan_tci));
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }

        if let Some((tpid, tci)) = outer_vlan {
            let mut wire = Vec::with_capacity(n + 4);
            wire.extend_from_slice(&buf[..12]);
            wire.extend_from_slice(&tpid.to_be_bytes());
            wire.extend_from_slice(&tci.to_be_bytes());
            wire.extend_from_slice(&buf[12..n]);
            frames.push(wire);
        } else {
            frames.push(buf[..n].to_vec());
        }
    }

    frames
}

struct DecodedPppoeFrame<'a> {
    is_v6: bool,
    l3_proto: u8,
    l4_slice: &'a [u8],
}

fn assert_and_decode_pppoe_wire_frame<'a>(
    prefix: &str,
    frame: &'a [u8],
    expected_tags: &[(u16, u16)],
    session_id: u16,
    inner_mtu: usize,
    verify_checksums: bool,
) -> DecodedPppoeFrame<'a> {
    let vlan_bytes = expected_tags.len() * 4;
    let top_ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    assert_ne!(top_ethertype, 0x0800, "{prefix}: raw unencapsulated IPv4 leaked on wire");
    assert_ne!(top_ethertype, 0x86DD, "{prefix}: raw unencapsulated IPv6 leaked on wire");

    assert!(
        frame.len() >= 14 + vlan_bytes + 8,
        "{prefix}: unexpected short unicast frame ({} bytes)",
        frame.len()
    );
    assert!(
        frame.len() <= 14 + vlan_bytes + 8 + inner_mtu,
        "{prefix}: wire frame ({} bytes) exceeds max PPPoE+VLAN size {}",
        frame.len(),
        14 + vlan_bytes + 8 + inner_mtu
    );

    for (idx, &(exp_tpid, exp_tci)) in expected_tags.iter().enumerate() {
        let off = 12 + idx * 4;
        let tpid = u16::from_be_bytes([frame[off], frame[off + 1]]);
        let tci = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
        assert_eq!(tpid, exp_tpid, "{prefix}: VLAN layer {idx} TPID mismatch");
        assert_eq!(tci, exp_tci, "{prefix}: VLAN layer {idx} TCI mismatch");
    }

    let pppoe_eth_off = 12 + vlan_bytes;
    let inner_ethertype = u16::from_be_bytes([frame[pppoe_eth_off], frame[pppoe_eth_off + 1]]);
    assert_eq!(
        inner_ethertype, 0x8864,
        "{prefix}: frame must carry PPPoE session (0x8864), never raw IP"
    );
    assert_eq!(frame[pppoe_eth_off + 2], 0x11, "{prefix}: PPPoE ver/type");
    assert_eq!(frame[pppoe_eth_off + 3], 0x00, "{prefix}: PPPoE code");
    assert_eq!(
        u16::from_be_bytes([frame[pppoe_eth_off + 4], frame[pppoe_eth_off + 5]]),
        session_id,
        "{prefix}: PPPoE session_id"
    );

    let pppoe_len =
        u16::from_be_bytes([frame[pppoe_eth_off + 6], frame[pppoe_eth_off + 7]]) as usize;
    let actual_ppp_payload_len = frame.len() - (pppoe_eth_off + 8);
    assert_eq!(
        pppoe_len, actual_ppp_payload_len,
        "{prefix}: RFC 2516 PPPoE Length ({pppoe_len}) != actual PPP payload ({actual_ppp_payload_len})"
    );

    let ppp_proto = u16::from_be_bytes([frame[pppoe_eth_off + 8], frame[pppoe_eth_off + 9]]);
    let l3_off = pppoe_eth_off + 10;
    let l3_slice = &frame[l3_off..];

    if ppp_proto == 0x0021 {
        assert!(l3_slice.len() >= 20, "{prefix}: truncated IPv4 inside PPPoE");
        assert_eq!(l3_slice[0] >> 4, 4, "{prefix}: inner IPv4 version");
        let ihl = ((l3_slice[0] & 0x0f) as usize) * 4;
        assert!(ihl >= 20 && ihl <= l3_slice.len(), "{prefix}: inner IPv4 IHL={ihl}");
        let tot_len = u16::from_be_bytes([l3_slice[2], l3_slice[3]]) as usize;
        assert_eq!(
            tot_len,
            l3_slice.len(),
            "{prefix}: IPv4 tot_len ({tot_len}) != wire L3 len ({})",
            l3_slice.len()
        );
        let l3_proto = l3_slice[9];
        if verify_checksums {
            assert_eq!(
                ones_complement_checksum(&[&l3_slice[..ihl]]),
                0,
                "{prefix}: IPv4 header checksum invalid"
            );
            if l3_proto == 6 || l3_proto == 17 {
                let l4 = &l3_slice[ihl..tot_len];
                let mut pseudo = [0u8; 12];
                pseudo[0..8].copy_from_slice(&l3_slice[12..20]);
                pseudo[9] = l3_proto;
                pseudo[10..12].copy_from_slice(&(l4.len() as u16).to_be_bytes());
                assert_eq!(
                    ones_complement_checksum(&[&pseudo, l4]),
                    0,
                    "{prefix}: IPv4 L4 (proto={l3_proto}) checksum invalid"
                );
            }
        }
        DecodedPppoeFrame { is_v6: false, l3_proto, l4_slice: &l3_slice[ihl..] }
    } else if ppp_proto == 0x0057 {
        assert!(l3_slice.len() >= 40, "{prefix}: truncated IPv6 inside PPPoE");
        assert_eq!(l3_slice[0] >> 4, 6, "{prefix}: inner IPv6 version");
        let payload_len = u16::from_be_bytes([l3_slice[4], l3_slice[5]]) as usize;
        assert_eq!(
            40 + payload_len,
            l3_slice.len(),
            "{prefix}: IPv6 payload_len ({payload_len}) != wire L3 len ({})",
            l3_slice.len()
        );
        let l3_proto = l3_slice[6];
        if verify_checksums && (l3_proto == 6 || l3_proto == 17) {
            let l4 = &l3_slice[40..40 + payload_len];
            let mut pseudo = [0u8; 40];
            pseudo[0..32].copy_from_slice(&l3_slice[8..40]);
            pseudo[32..36].copy_from_slice(&(l4.len() as u32).to_be_bytes());
            pseudo[39] = l3_proto;
            assert_eq!(
                ones_complement_checksum(&[&pseudo, l4]),
                0,
                "{prefix}: IPv6 L4 (nh={l3_proto}) checksum invalid"
            );
        }
        DecodedPppoeFrame { is_v6: true, l3_proto, l4_slice: &l3_slice[40..] }
    } else {
        panic!("{prefix}: unexpected PPP protocol 0x{ppp_proto:04x}");
    }
}

fn setup_veth_pair_ips_and_neigh(
    env: &TcEnv,
    host_v4: &str,
    peer_v4: &str,
    host_v6: &str,
    peer_v6: &str,
) {
    let host_mac = "02:00:00:00:00:01";
    let peer_mac = "02:00:00:00:00:02";

    {
        let _e = env.test_ns.enter();
        for args in [
            vec!["link", "set", "dev", env.pair.host(), "address", host_mac],
            vec!["addr", "add", &format!("{host_v4}/24"), "dev", env.pair.host()],
            vec!["-6", "addr", "add", &format!("{host_v6}/64"), "dev", env.pair.host(), "nodad"],
            vec!["neigh", "replace", peer_v4, "lladdr", peer_mac, "dev", env.pair.host()],
            vec!["-6", "neigh", "replace", peer_v6, "lladdr", peer_mac, "dev", env.pair.host()],
        ] {
            let out = Command::new("ip").args(&args).output().unwrap();
            assert!(
                out.status.success(),
                "ip {args:?} in test_ns failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    {
        let _e = env.peer_ns.enter();
        disable_peer_gro(env.pair.peer());
        for args in [
            vec!["link", "set", "dev", env.pair.peer(), "address", peer_mac],
            vec!["addr", "add", &format!("{peer_v4}/24"), "dev", env.pair.peer()],
            vec!["-6", "addr", "add", &format!("{peer_v6}/64"), "dev", env.pair.peer(), "nodad"],
            vec!["neigh", "replace", host_v4, "lladdr", host_mac, "dev", env.pair.peer()],
            vec!["-6", "neigh", "replace", host_v6, "lladdr", host_mac, "dev", env.pair.peer()],
        ] {
            let out = Command::new("ip").args(&args).output().unwrap();
            assert!(
                out.status.success(),
                "ip {args:?} in peer_ns failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

fn covered_tcp_bytes(segs: &[(u32, Vec<u8>)], expected_len: usize) -> usize {
    if segs.is_empty() {
        return 0;
    }
    let anchor = segs[0].0;
    let min_off = segs.iter().map(|(seq, _)| seq.wrapping_sub(anchor) as i32).min().unwrap();
    let base_seq = anchor.wrapping_add(min_off as u32);
    let mut seen = vec![false; expected_len];
    for (seq, data) in segs {
        let rel = seq.wrapping_sub(base_seq) as usize;
        for idx in 0..data.len() {
            if let Some(slot) = rel.checked_add(idx).and_then(|pos| seen.get_mut(pos)) {
                *slot = true;
            }
        }
    }
    seen.into_iter().filter(|&b| b).count()
}

fn reassemble_tcp_stream(
    prefix: &str,
    label: &str,
    segs: &[(u32, Vec<u8>)],
    expected_len: usize,
) -> (usize, Vec<u8>) {
    use std::collections::HashSet;

    assert!(!segs.is_empty(), "{prefix}: {label} captured 0 TCP data segments");
    // Use signed modular offsets from an arbitrary anchor so streams that wrap
    // across u32::MAX -> 0 still resolve the exact logical starting sequence.
    let anchor = segs[0].0;
    let min_off = segs.iter().map(|(seq, _)| seq.wrapping_sub(anchor) as i32).min().unwrap();
    let base_seq = anchor.wrapping_add(min_off as u32);

    let mut distinct_seqs = HashSet::new();
    let mut buf: Vec<Option<u8>> = vec![None; expected_len];
    for (seq, data) in segs {
        distinct_seqs.insert(*seq);
        let rel = seq.wrapping_sub(base_seq) as usize;
        assert!(
            rel.checked_add(data.len()).is_some_and(|end| end <= expected_len),
            "{prefix}: {label} segment at rel={rel} len={} exceeds expected_len={expected_len}",
            data.len()
        );
        for (idx, &byte) in data.iter().enumerate() {
            let pos = rel + idx;
            if let Some(prev) = buf[pos] {
                assert_eq!(
                    prev, byte,
                    "{prefix}: {label} duplicate/overlapping segment mismatch at offset {pos} \
                     (prev=0x{prev:02x}, new=0x{byte:02x})"
                );
            } else {
                buf[pos] = Some(byte);
            }
        }
    }

    let mut reassembled = Vec::with_capacity(expected_len);
    for (pos, maybe_b) in buf.into_iter().enumerate() {
        let b = maybe_b
            .unwrap_or_else(|| panic!("{prefix}: {label} TCP sequence gap at byte offset {pos}"));
        reassembled.push(b);
    }
    (distinct_seqs.len(), reassembled)
}

#[test]
fn tcp_stream_reassembly_handles_u32_wraparound_and_duplicate_segments() {
    let segs = vec![
        // Wrapped segment delivered first, out of order
        (0x0000_0080u32, vec![0x33u8; 4]),
        (0xFFFF_FFFCu32, vec![0x11u8; 4]),
        (0x0000_0000u32, vec![0x22u8; 128]),
        // Exact duplicate retransmit
        (0xFFFF_FFFCu32, vec![0x11u8; 4]),
        // Re-segmented overlapping retransmit spanning wraparound
        (0xFFFF_FFFEu32, vec![0x11u8, 0x11u8, 0x22u8, 0x22u8]),
    ];
    let (distinct, data) = reassemble_tcp_stream("unit", "wrap", &segs, 136);
    assert_eq!(distinct, 4);
    assert_eq!(&data[0..4], &[0x11u8; 4]);
    assert_eq!(&data[4..132], &[0x22u8; 128]);
    assert_eq!(&data[132..136], &[0x33u8; 4]);

    let bad_dup = vec![(100u32, vec![1, 2, 3, 4]), (100u32, vec![1, 2, 9, 4])];
    assert!(
        std::panic::catch_unwind(|| reassemble_tcp_stream("unit", "bad_dup", &bad_dup, 4)).is_err(),
        "conflicting duplicate TCP segment must fail consistency assertion"
    );
}

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_attach_drop_stays_isolated_to_attach_netns_on_normal_and_panic() {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

    let current_netns_id = || -> (u64, u64) {
        let meta = std::fs::metadata("/proc/thread-self/ns/net").expect("stat current netns");
        (meta.dev(), meta.ino())
    };
    let attach_sentinel = |prog: &libbpf_rs::Program, ifindex: u32, priority: u32| {
        let mut hook = libbpf_rs::TcHook::new(prog.as_fd());
        hook.ifindex(ifindex as i32)
            .attach_point(libbpf_rs::TC_EGRESS)
            .priority(priority)
            .handle(1)
            .replace(true);
        hook.create().expect("create sentinel clsact qdisc");
        hook.attach().expect("attach sentinel tc bpf filter");
        hook
    };
    let query_egress_prog =
        |prog: &libbpf_rs::Program, ifindex: u32, handle: u32, priority: u32| {
            let mut hook = libbpf_rs::TcHook::new(prog.as_fd());
            hook.ifindex(ifindex as i32)
                .attach_point(libbpf_rs::TC_EGRESS)
                .handle(handle)
                .priority(priority);
            hook.query()
        };

    let pin_root = crate::tests::isolated_pin_root("tc-iso");
    let mut b = TcWanPppoeExitSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut obj = MaybeUninit::uninit();
    let skel = b.open(&mut obj).unwrap().load().unwrap();
    let prog = &skel.progs.tc_wan_pppoe_exit_redirect;

    let caller_ns = NetNsGuard::create("tciso_c");
    let target_ns = NetNsGuard::create("tciso_t");
    let (caller_pair, caller_idx, mut caller_sentinel) = {
        let _e = caller_ns.enter();
        let p = VethPair::create("tccal");
        let idx = p.host_ifindex();
        let sentinel = attach_sentinel(prog, idx, 77);
        (p, idx, sentinel)
    };
    let (target_pair, target_idx, mut target_sentinel) = {
        let _e = target_ns.enter();
        let p = VethPair::create("tctgt");
        let idx = p.host_ifindex();
        let sentinel = attach_sentinel(prog, idx, 88);
        (p, idx, sentinel)
    };
    assert_eq!(
        caller_idx, target_idx,
        "fresh caller_ns and target_ns must collide on the exact same ifindex"
    );
    let _ = (&caller_pair, &target_pair);

    // Run both scenarios while the active thread is in `caller_ns` (which owns
    // an interface with the exact same `ifindex` as `target_ns`).
    let _in_caller = caller_ns.enter();
    let caller_ns_id = current_netns_id();
    let caller_sentinel_id = caller_sentinel.query().expect("caller sentinel before drop");
    let target_sentinel_id = {
        let _e = target_ns.enter();
        target_sentinel.query().expect("target sentinel before drop")
    };

    // Case A: normal drop of TCAttach after leaving `target_ns`.
    let (attach, handle_a, prio_a) = {
        let _e = target_ns.enter();
        let a = TCAttach::attach_egress(prog, target_idx as i32);
        let (h, p) = a.handle_and_priority();
        assert_ne!(p, 88, "TCAttach should allocate its own priority distinct from sentinel");
        assert!(
            query_egress_prog(prog, target_idx, h, p).is_ok(),
            "attached TCAttach filter must be queryable in target_ns"
        );
        (a, h, p)
    };
    assert_eq!(current_netns_id(), caller_ns_id);
    drop(attach);
    assert_eq!(
        current_netns_id(),
        caller_ns_id,
        "TCAttach::drop must restore caller netns after normal drop"
    );
    assert_eq!(
        caller_sentinel.query().expect("normal TCAttach::drop removed caller netns filter"),
        caller_sentinel_id,
        "caller netns sentinel filter must remain intact"
    );
    {
        let _e = target_ns.enter();
        assert!(
            query_egress_prog(prog, target_idx, handle_a, prio_a).is_err(),
            "normal TCAttach::drop must detach its own filter in target_ns"
        );
        assert_eq!(
            target_sentinel.query().expect("normal TCAttach::drop destroyed target sentinel"),
            target_sentinel_id,
            "target netns sentinel filter must remain intact (no hook.destroy())"
        );
    }

    // Case B: panic unwind drop of TCAttach after leaving `target_ns`.
    let mut handle_b = 0u32;
    let mut prio_b = 0u32;
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _attach = {
            let _e = target_ns.enter();
            let a = TCAttach::attach_egress(prog, target_idx as i32);
            let (h, p) = a.handle_and_priority();
            handle_b = h;
            prio_b = p;
            assert!(query_egress_prog(prog, target_idx, h, p).is_ok());
            a
        };
        panic!("simulated panic while holding TCAttach outside target_ns");
    }));
    assert!(panic_res.is_err(), "expected simulated panic");
    assert_eq!(
        current_netns_id(),
        caller_ns_id,
        "TCAttach::drop must restore caller netns after panic unwind"
    );
    assert_eq!(
        caller_sentinel.query().expect("panic TCAttach::drop removed caller netns filter"),
        caller_sentinel_id,
        "caller netns sentinel filter must remain intact after panic unwind"
    );
    {
        let _e = target_ns.enter();
        assert!(
            query_egress_prog(prog, target_idx, handle_b, prio_b).is_err(),
            "panic TCAttach::drop must detach its own filter in target_ns"
        );
        assert_eq!(
            target_sentinel.query().expect("panic TCAttach::drop destroyed target sentinel"),
            target_sentinel_id,
            "target netns sentinel filter must remain intact after panic unwind"
        );
        let _ = target_sentinel.detach();
    }
    let _ = caller_sentinel.detach();
    drop(_in_caller);
    drop(skel);
}

fn send_vnet_tcp_gso_expect_enobufs(
    ifname: &str,
    is_v6: bool,
    dport: u16,
    payload_len: usize,
    gso_size: u16,
) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const PACKET_VNET_HDR: libc::c_int = 15;
    const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
    const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
    const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;

    let raw_fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            (libc::ETH_P_ALL as u16).to_be() as libc::c_int,
        )
    };
    assert!(raw_fd >= 0, "AF_PACKET vnet socket failed: {}", std::io::Error::last_os_error());
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let enable: libc::c_int = 1;
    let rc_vnet = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            PACKET_VNET_HDR,
            &enable as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(
        rc_vnet,
        0,
        "setsockopt(PACKET_VNET_HDR) failed: {}",
        std::io::Error::last_os_error()
    );

    let ifindex = nix::net::if_::if_nametoindex(ifname).expect("if_nametoindex for vnet");
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    addr.sll_ifindex = ifindex as i32;
    let rc_bind = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert_eq!(rc_bind, 0, "bind(AF_PACKET vnet) failed: {}", std::io::Error::last_os_error());

    let mut frame = Vec::with_capacity(10 + 14 + 40 + 20 + payload_len);
    let (gso_type, l3_len): (u8, u16) =
        if is_v6 { (VIRTIO_NET_HDR_GSO_TCPV6, 40) } else { (VIRTIO_NET_HDR_GSO_TCPV4, 20) };
    let hdr_len: u16 = 14 + l3_len + 20;
    let csum_start: u16 = 14 + l3_len;
    let csum_offset: u16 = 16; // TCP checksum field offset
    // struct virtio_net_hdr (10 bytes, host endian)
    frame.push(VIRTIO_NET_HDR_F_NEEDS_CSUM);
    frame.push(gso_type);
    frame.extend_from_slice(&hdr_len.to_ne_bytes());
    frame.extend_from_slice(&gso_size.to_ne_bytes());
    frame.extend_from_slice(&csum_start.to_ne_bytes());
    frame.extend_from_slice(&csum_offset.to_ne_bytes());

    // Ethernet header
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame.extend_from_slice(&(if is_v6 { 0x86DDu16 } else { 0x0800u16 }).to_be_bytes());

    let tcp_len = (20 + payload_len) as u16;
    let pseudo_csum = if !is_v6 {
        let src = [10u8, 0, 1, 1];
        let dst = [10u8, 0, 1, 2];
        let tot = 20 + tcp_len;
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&tot.to_be_bytes());
        ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        let ip_csum = ones_complement_checksum(&[&ip]);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        frame.extend_from_slice(&ip);

        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&src);
        pseudo[4..8].copy_from_slice(&dst);
        pseudo[9] = 6;
        pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());
        !ones_complement_checksum(&[&pseudo])
    } else {
        let src: [u8; 16] = [0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst: [u8; 16] = [0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        frame.extend_from_slice(&tcp_len.to_be_bytes());
        frame.push(6);
        frame.push(64);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);

        let mut pseudo = [0u8; 40];
        pseudo[0..16].copy_from_slice(&src);
        pseudo[16..32].copy_from_slice(&dst);
        pseudo[32..36].copy_from_slice(&u32::from(tcp_len).to_be_bytes());
        pseudo[39] = 6;
        !ones_complement_checksum(&[&pseudo])
    };

    // TCP header (20 bytes) with partial pseudo-header checksum for NEEDS_CSUM
    frame.extend_from_slice(&12345u16.to_be_bytes());
    frame.extend_from_slice(&dport.to_be_bytes());
    frame.extend_from_slice(&0x1000_0000u32.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.push(0x50); // doff=5
    frame.push(0x18); // PSH | ACK
    frame.extend_from_slice(&8192u16.to_be_bytes());
    frame.extend_from_slice(&pseudo_csum.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.resize(frame.len() + payload_len, 0x56u8);

    // On noqueue veth:
    // - TC_ACT_SHOT at the explicit GSO guard returns NET_XMIT_DROP -> ENOBUFS.
    // - If the explicit GSO guard were removed, bpf_skb_adjust_room(..., flags=0)
    //   returns 0 on SKB_GSO_TCPV4/V6 and validate_xmit_skb() fails inside
    //   inet/ipv6_gso_segment(), surfacing ENOMEM instead of ENOBUFS.
    let rc = unsafe {
        libc::send(fd.as_raw_fd(), frame.as_ptr() as *const libc::c_void, frame.len(), 0)
    };
    let err = std::io::Error::last_os_error();
    assert_eq!(rc, -1, "PACKET_VNET_HDR TCP GSO must be dropped with ENOBUFS, not transmitted");
    assert_eq!(
        err.raw_os_error(),
        Some(libc::ENOBUFS),
        "expected ENOBUFS (TC_ACT_SHOT drop) on below-MTU TCP GSO, got {err:?} \
         (ENOMEM indicates GSO guard was bypassed into bpf_skb_adjust_room + gso_segment)"
    );
}

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_wan_pppoe_exit_drops_unsegmented_gso_without_raw_ip_leak() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    use crate::chain::wan_ctrl::VlanEncap;

    const UDP_SEGMENT: libc::c_int = 103;
    const SESSION_ID: u16 = 0x2233;
    const PLAIN_V4_PORT: u16 = 9001;
    const PLAIN_V6_PORT: u16 = 9002;
    const SINGLE_SEG_UDP_V4_PORT: u16 = 9011;
    const GSO_UDP_V4_PORT: u16 = 9003;
    const GSO_UDP_V6_PORT: u16 = 9004;
    const GSO_UDP_V4_SMALL_PORT: u16 = 9005;
    const GSO_UDP_V6_SMALL_PORT: u16 = 9006;
    const OVER_V4_PORT: u16 = 9998;
    const OVER_V6_PORT: u16 = 9999;
    const GSO_TCP_V4_PORT: u16 = 18080;
    const GSO_TCP_V6_PORT: u16 = 18081;
    const GSO_TCP_V4_SMALL_PORT: u16 = 18082;
    const GSO_TCP_V6_SMALL_PORT: u16 = 18083;
    const GSO_TCP_V4_VNET_PORT: u16 = 18084;
    const GSO_TCP_V6_VNET_PORT: u16 = 18085;

    struct Case<'a> {
        prefix: &'a str,
        vlan: VlanEncap,
        expected_tags: &'a [(u16, u16)],
    }

    let cases = [
        Case {
            prefix: "tcppg0",
            vlan: VlanEncap::None,
            expected_tags: &[],
        },
        Case {
            prefix: "tcppg1",
            vlan: VlanEncap::Single { vid: 100, pcp: 3 },
            expected_tags: &[(0x8100, (3u16 << 13) | 100)],
        },
        Case {
            prefix: "tcppg2",
            vlan: VlanEncap::QinQ {
                outer_tpid: 0x88a8,
                s_vid: 200,
                s_pcp: 2,
                c_vid: 100,
                c_pcp: 1,
            },
            expected_tags: &[(0x88a8, (2u16 << 13) | 200), (0x8100, (1u16 << 13) | 100)],
        },
    ];

    for Case { prefix, vlan, expected_tags } in cases {
        let env = TcEnv::two_pairs(prefix);
        setup_veth_pair_ips_and_neigh(&env, "10.0.1.1", "10.0.1.2", "fd00:1::1", "fd00:1::2");
        {
            let _e = env.test_ns.enter();
            assert_tx_gso_features_active(env.pair.host());
        }

        // Establish 4 real IPv4 & IPv6 TCP sessions BEFORE attaching TC PPPoE:
        // - two with default MSS (4000B burst -> oversize > 1492B GSO),
        // - two with TCP_MAXSEG=536 (1000B burst -> 2-segment GSO strictly < 1492B MTU).
        let (srv4, srv6, srv4_small, srv6_small) = {
            let _e = env.peer_ns.enter();
            let s4 = std::net::TcpListener::bind(("10.0.1.2", GSO_TCP_V4_PORT)).unwrap();
            let s6 = std::net::TcpListener::bind(("fd00:1::2", GSO_TCP_V6_PORT)).unwrap();
            let s4s = std::net::TcpListener::bind(("10.0.1.2", GSO_TCP_V4_SMALL_PORT)).unwrap();
            let s6s = std::net::TcpListener::bind(("fd00:1::2", GSO_TCP_V6_SMALL_PORT)).unwrap();
            let maxseg: libc::c_int = 536;
            for fd in [s4s.as_raw_fd(), s6s.as_raw_fd()] {
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::IPPROTO_TCP,
                        libc::TCP_MAXSEG,
                        &maxseg as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                assert_eq!(rc, 0, "{prefix}: setsockopt(TCP_MAXSEG=536) on listener");
            }
            (s4, s6, s4s, s6s)
        };
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let srv_handle = std::thread::spawn(move || {
            let (mut c4, _) = srv4.accept().unwrap();
            let (mut c6, _) = srv6.accept().unwrap();
            let (mut c4s, _) = srv4_small.accept().unwrap();
            let (mut c6s, _) = srv6_small.accept().unwrap();
            let mut b = [0u8; 2];
            for c in [&mut c4, &mut c6, &mut c4s, &mut c6s] {
                c.read_exact(&mut b).unwrap();
                c.write_all(b"OK").unwrap();
            }
            let _ = done_rx.recv();
            drop((c4, c6, c4s, c6s));
        });

        let (mut tcp4, mut tcp6, mut tcp4_small, mut tcp6_small) = {
            let _e = env.test_ns.enter();
            let mut c4 = std::net::TcpStream::connect(("10.0.1.2", GSO_TCP_V4_PORT)).unwrap();
            c4.set_nodelay(true).unwrap();
            let mut c6 = std::net::TcpStream::connect(("fd00:1::2", GSO_TCP_V6_PORT)).unwrap();
            c6.set_nodelay(true).unwrap();
            let mut c4s =
                std::net::TcpStream::connect(("10.0.1.2", GSO_TCP_V4_SMALL_PORT)).unwrap();
            c4s.set_nodelay(true).unwrap();
            let mut c6s =
                std::net::TcpStream::connect(("fd00:1::2", GSO_TCP_V6_SMALL_PORT)).unwrap();
            c6s.set_nodelay(true).unwrap();

            for (label, fd) in [("v4_small", c4s.as_raw_fd()), ("v6_small", c6s.as_raw_fd())] {
                let mut mss: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let rc = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::IPPROTO_TCP,
                        libc::TCP_MAXSEG,
                        &mut mss as *mut _ as *mut libc::c_void,
                        &mut len,
                    )
                };
                assert_eq!(rc, 0, "{prefix}: getsockopt(TCP_MAXSEG) {label}");
                assert!(
                    (128..=536).contains(&mss),
                    "{prefix}: expected negotiated MSS <= 536 for {label} below-MTU TCP GSO, got {mss}"
                );
            }

            let mut ack = [0u8; 2];
            for c in [&mut c4, &mut c6, &mut c4s, &mut c6s] {
                c.write_all(b"HI").unwrap();
                c.read_exact(&mut ack).unwrap();
                assert_eq!(&ack, b"OK");
            }
            (c4, c6, c4s, c6s)
        };
        settle(50);

        let pin_root = crate::tests::isolated_pin_root(prefix);
        let mut b = TcWanPppoeExitSkelBuilder::default();
        b.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut obj = MaybeUninit::uninit();
        let mut open = b.open(&mut obj).unwrap();
        let rodata = open.maps.rodata_data.as_deref_mut().unwrap();
        rodata.pppoe_tmpl = pppoe_tmpl(SESSION_ID);
        rodata.vlan_cfg.layers = vlan.layers();
        rodata.vlan_cfg.outer_tpid = vlan.outer_tpid_be();
        rodata.vlan_cfg.outer_tci = vlan.outer_tci_be();
        rodata.vlan_cfg.inner_tci = vlan.inner_tci_be();
        let skel = open.load().unwrap();

        let _attach = {
            let _e = env.test_ns.enter();
            TCAttach::attach_egress(&skel.progs.tc_wan_pppoe_exit_redirect, env.h_i as i32)
        };

        let peer_sock = {
            let _e = env.peer_ns.enter();
            open_peer_vlan_capture_socket(env.pair.peer_ifindex())
        };

        {
            let _e = env.test_ns.enter();

            // 1. Below-MTU multi-segment SKB_GSO_UDP_L4 (1000B / 500B => gso_segs=2,
            //    gso_size=500, total L3 1028B/1048B strictly < 1492B MTU). Unlike
            //    oversize 2500B superpackets, these cannot be masked by the MTU
            //    check: tc_pppoe_encap() drops them at the explicit GSO guard before
            //    bpf_skb_adjust_room(), whereas upstream ENCAP_L3_* leaks -ENOMEM
            //    here and flags=0 without the guard hits bpf_skb_adjust_room()=-ENOTSUPP.
            let small_gso_size: libc::c_int = 500;
            let small_multi = vec![0x41u8; 1000];
            let gso_v4_small = std::net::UdpSocket::bind("10.0.1.1:0").unwrap();
            let rc4s = unsafe {
                libc::setsockopt(
                    gso_v4_small.as_raw_fd(),
                    libc::SOL_UDP,
                    UDP_SEGMENT,
                    &small_gso_size as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc4s, 0, "{prefix}: setsockopt(UDP_SEGMENT=500) below-MTU IPv4");
            let n4s = gso_v4_small
                .send_to(&small_multi, ("10.0.1.2", GSO_UDP_V4_SMALL_PORT))
                .expect("TC_ACT_SHOT on below-MTU IPv4 UDP GSO must not leak -ENOMEM to send_to");
            assert_eq!(n4s, small_multi.len(), "{prefix}: below-MTU IPv4 UDP GSO send_to len");

            let gso_v6_small = std::net::UdpSocket::bind("[fd00:1::1]:0").unwrap();
            let rc6s = unsafe {
                libc::setsockopt(
                    gso_v6_small.as_raw_fd(),
                    libc::SOL_UDP,
                    UDP_SEGMENT,
                    &small_gso_size as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc6s, 0, "{prefix}: setsockopt(UDP_SEGMENT=500) below-MTU IPv6");
            let n6s = gso_v6_small
                .send_to(&small_multi, ("fd00:1::2", GSO_UDP_V6_SMALL_PORT))
                .expect("TC_ACT_SHOT on below-MTU IPv6 UDP GSO must not leak -ENOMEM to send_to");
            assert_eq!(n6s, small_multi.len(), "{prefix}: below-MTU IPv6 UDP GSO send_to len");

            // 2. Oversize multi-segment SKB_GSO_UDP_L4 (2500B / 1200B => gso_segs=3, gso_size=1200).
            let gso_size: libc::c_int = 1200;
            let multi_payload = vec![0x42u8; 2500];
            let gso_v4 = std::net::UdpSocket::bind("10.0.1.1:0").unwrap();
            let rc4 = unsafe {
                libc::setsockopt(
                    gso_v4.as_raw_fd(),
                    libc::SOL_UDP,
                    UDP_SEGMENT,
                    &gso_size as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc4, 0, "{prefix}: setsockopt(UDP_SEGMENT) IPv4");
            let n4 = gso_v4
                .send_to(&multi_payload, ("10.0.1.2", GSO_UDP_V4_PORT))
                .expect("TC_ACT_SHOT on IPv4 UDP GSO must not leak -ENOMEM to send_to");
            assert_eq!(n4, multi_payload.len(), "{prefix}: IPv4 UDP GSO send_to len");

            let gso_v6 = std::net::UdpSocket::bind("[fd00:1::1]:0").unwrap();
            let rc6 = unsafe {
                libc::setsockopt(
                    gso_v6.as_raw_fd(),
                    libc::SOL_UDP,
                    UDP_SEGMENT,
                    &gso_size as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc6, 0, "{prefix}: setsockopt(UDP_SEGMENT) IPv6");
            let n6 = gso_v6
                .send_to(&multi_payload, ("fd00:1::2", GSO_UDP_V6_PORT))
                .expect("TC_ACT_SHOT on IPv6 UDP GSO must not leak -ENOMEM to send_to");
            assert_eq!(n6, multi_payload.len(), "{prefix}: IPv6 UDP GSO send_to len");

            // 3. Real kernel SKB_GSO_TCPV4 & SKB_GSO_TCPV6 bursts (both below-MTU 1000B
            //    with TCP_MAXSEG=536 and oversize 4000B with default MSS), plus below-MTU
            //    PACKET_VNET_HDR TCPv4/TCPv6 GSO (1054B/1074B < 1506B) whose ENOBUFS vs
            //    ENOMEM return code proves TC_ACT_SHOT intercepted TCP GSO before
            //    bpf_skb_adjust_room(..., flags=0) (which returns 0 on TCP GSO).
            tcp4_small.write_all(&vec![0x57u8; 1000]).unwrap();
            tcp6_small.write_all(&vec![0x67u8; 1000]).unwrap();
            tcp4.write_all(&vec![0x55u8; 4000]).unwrap();
            tcp6.write_all(&vec![0x66u8; 4000]).unwrap();
            send_vnet_tcp_gso_expect_enobufs(
                env.pair.host(),
                false,
                GSO_TCP_V4_VNET_PORT,
                1000,
                500,
            );
            send_vnet_tcp_gso_expect_enobufs(
                env.pair.host(),
                true,
                GSO_TCP_V6_VNET_PORT,
                1000,
                500,
            );

            // 4. Oversize non-GSO IPv4 (DF, 1493B L3 > 1492B) & IPv6 (1493B L3 > 1492B).
            let over_v4 = std::net::UdpSocket::bind("10.0.1.1:0").unwrap();
            let pmtud_do: libc::c_int = libc::IP_PMTUDISC_DO;
            let rc_df = unsafe {
                libc::setsockopt(
                    over_v4.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    &pmtud_do as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc_df, 0, "{prefix}: setsockopt(IP_MTU_DISCOVER) IPv4");
            let n = over_v4.send_to(&vec![0xEEu8; 1465], ("10.0.1.2", OVER_V4_PORT)).unwrap();
            assert_eq!(n, 1465, "{prefix}: oversize IPv4 UDP send_to");

            let over_v6 = std::net::UdpSocket::bind("[fd00:1::1]:0").unwrap();
            let n = over_v6.send_to(&vec![0xEFu8; 1445], ("fd00:1::2", OVER_V6_PORT)).unwrap();
            assert_eq!(n, 1445, "{prefix}: oversize IPv6 UDP send_to");

            // 5. Positive control flows sent AFTER all dropped flows so observing all
            //    3 on the peer proves prior TX paths have flushed without a blind sleep.
            let plain_v4 = std::net::UdpSocket::bind("10.0.1.1:0").unwrap();
            let n = plain_v4.send_to(&[0x11u8; 64], ("10.0.1.2", PLAIN_V4_PORT)).unwrap();
            assert_eq!(n, 64, "{prefix}: plain IPv4 UDP send_to");

            let plain_v6 = std::net::UdpSocket::bind("[fd00:1::1]:0").unwrap();
            let n = plain_v6.send_to(&[0x22u8; 64], ("fd00:1::2", PLAIN_V6_PORT)).unwrap();
            assert_eq!(n, 64, "{prefix}: plain IPv6 UDP send_to");

            let single_gso_v4 = std::net::UdpSocket::bind("10.0.1.1:0").unwrap();
            let rc = unsafe {
                libc::setsockopt(
                    single_gso_v4.as_raw_fd(),
                    libc::SOL_UDP,
                    UDP_SEGMENT,
                    &gso_size as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc, 0, "{prefix}: setsockopt(UDP_SEGMENT) single-seg IPv4");
            let n = single_gso_v4
                .send_to(&[0x33u8; 1200], ("10.0.1.2", SINGLE_SEG_UDP_V4_PORT))
                .unwrap();
            assert_eq!(n, 1200, "{prefix}: single-seg UDP_SEGMENT IPv4 send_to");
        }

        let mut plain_v4_cnt = 0usize;
        let mut plain_v6_cnt = 0usize;
        let mut single_seg_v4_cnt = 0usize;
        let mut gso_udp_v4_small_cnt = 0usize;
        let mut gso_udp_v6_small_cnt = 0usize;
        let mut gso_udp_v4_cnt = 0usize;
        let mut gso_udp_v6_cnt = 0usize;
        let mut gso_tcp_v4_small_cnt = 0usize;
        let mut gso_tcp_v6_small_cnt = 0usize;
        let mut gso_tcp_v4_vnet_cnt = 0usize;
        let mut gso_tcp_v6_vnet_cnt = 0usize;
        let mut gso_tcp_v4_cnt = 0usize;
        let mut gso_tcp_v6_cnt = 0usize;
        let mut over_v4_cnt = 0usize;
        let mut over_v6_cnt = 0usize;

        let mut process_frames = |batch: Vec<Vec<u8>>| -> bool {
            for frame in &batch {
                // Default veth leaves TX checksum offload enabled (CHECKSUM_PARTIAL),
                // so full wire checksum verification is performed in the positive
                // test where tx-checksum-ip-generic is disabled.
                let dec = assert_and_decode_pppoe_wire_frame(
                    prefix,
                    frame,
                    expected_tags,
                    SESSION_ID,
                    1492,
                    false,
                );
                if dec.l3_proto == 17 {
                    assert!(dec.l4_slice.len() >= 8, "{prefix}: truncated UDP");
                    let dport = u16::from_be_bytes([dec.l4_slice[2], dec.l4_slice[3]]);
                    let udp_len = u16::from_be_bytes([dec.l4_slice[4], dec.l4_slice[5]]) as usize;
                    assert_eq!(udp_len, dec.l4_slice.len(), "{prefix}: UDP len mismatch");
                    let payload = &dec.l4_slice[8..];
                    match (dec.is_v6, dport) {
                        (false, PLAIN_V4_PORT) => {
                            assert_eq!(payload, &[0x11u8; 64]);
                            plain_v4_cnt += 1;
                        }
                        (true, PLAIN_V6_PORT) => {
                            assert_eq!(payload, &[0x22u8; 64]);
                            plain_v6_cnt += 1;
                        }
                        (false, SINGLE_SEG_UDP_V4_PORT) => {
                            assert_eq!(payload, &[0x33u8; 1200]);
                            single_seg_v4_cnt += 1;
                        }
                        (false, GSO_UDP_V4_SMALL_PORT) => gso_udp_v4_small_cnt += 1,
                        (true, GSO_UDP_V6_SMALL_PORT) => gso_udp_v6_small_cnt += 1,
                        (false, GSO_UDP_V4_PORT) => gso_udp_v4_cnt += 1,
                        (true, GSO_UDP_V6_PORT) => gso_udp_v6_cnt += 1,
                        (false, OVER_V4_PORT) => over_v4_cnt += 1,
                        (true, OVER_V6_PORT) => over_v6_cnt += 1,
                        _ => {}
                    }
                } else if dec.l3_proto == 6 && dec.l4_slice.len() >= 20 {
                    let dport = u16::from_be_bytes([dec.l4_slice[2], dec.l4_slice[3]]);
                    match (dec.is_v6, dport) {
                        (false, GSO_TCP_V4_SMALL_PORT) => gso_tcp_v4_small_cnt += 1,
                        (true, GSO_TCP_V6_SMALL_PORT) => gso_tcp_v6_small_cnt += 1,
                        (false, GSO_TCP_V4_VNET_PORT) => gso_tcp_v4_vnet_cnt += 1,
                        (true, GSO_TCP_V6_VNET_PORT) => gso_tcp_v6_vnet_cnt += 1,
                        (false, GSO_TCP_V4_PORT) => gso_tcp_v4_cnt += 1,
                        (true, GSO_TCP_V6_PORT) => gso_tcp_v6_cnt += 1,
                        _ => {}
                    }
                }
            }
            plain_v4_cnt >= 1 && plain_v6_cnt >= 1 && single_seg_v4_cnt >= 1
        };

        // Poll at 2ms until all 3 trailing positive control frames arrive (avoiding
        // fixed sleep sensitivity while completing well before the 200ms TCP RTO),
        // then perform one short 25ms drain for any straggler frames.
        let poll_start = std::time::Instant::now();
        while poll_start.elapsed() < Duration::from_secs(2) {
            let batch = {
                let _e = env.peer_ns.enter();
                drain_captured_wire_frames(peer_sock.as_raw_fd())
            };
            if process_frames(batch) {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        settle(25);
        let tail = {
            let _e = env.peer_ns.enter();
            drain_captured_wire_frames(peer_sock.as_raw_fd())
        };
        let _ = process_frames(tail);

        // Strict per-flow assertions (plain UDP can never mask GSO or oversize failures).
        assert_eq!(plain_v4_cnt, 1, "{prefix}: expected exactly 1 plain IPv4 UDP PPPoE frame");
        assert_eq!(plain_v6_cnt, 1, "{prefix}: expected exactly 1 plain IPv6 UDP PPPoE frame");
        assert_eq!(
            single_seg_v4_cnt, 1,
            "{prefix}: expected exactly 1 single-segment UDP_SEGMENT IPv4 PPPoE frame"
        );
        assert_eq!(
            gso_udp_v4_small_cnt, 0,
            "{prefix}: below-MTU unsegmented IPv4 UDP GSO must be dropped fail-closed"
        );
        assert_eq!(
            gso_udp_v6_small_cnt, 0,
            "{prefix}: below-MTU unsegmented IPv6 UDP GSO must be dropped fail-closed"
        );
        assert_eq!(
            gso_udp_v4_cnt, 0,
            "{prefix}: unsegmented IPv4 UDP GSO must be dropped fail-closed"
        );
        assert_eq!(
            gso_udp_v6_cnt, 0,
            "{prefix}: unsegmented IPv6 UDP GSO must be dropped fail-closed"
        );
        assert_eq!(
            gso_tcp_v4_small_cnt, 0,
            "{prefix}: below-MTU unsegmented IPv4 TCP GSO superpacket must be dropped fail-closed"
        );
        assert_eq!(
            gso_tcp_v6_small_cnt, 0,
            "{prefix}: below-MTU unsegmented IPv6 TCP GSO superpacket must be dropped fail-closed"
        );
        assert_eq!(
            gso_tcp_v4_vnet_cnt, 0,
            "{prefix}: below-MTU PACKET_VNET_HDR IPv4 TCP GSO must be dropped fail-closed"
        );
        assert_eq!(
            gso_tcp_v6_vnet_cnt, 0,
            "{prefix}: below-MTU PACKET_VNET_HDR IPv6 TCP GSO must be dropped fail-closed"
        );
        assert_eq!(
            gso_tcp_v4_cnt, 0,
            "{prefix}: unsegmented IPv4 TCP GSO superpacket must be dropped fail-closed"
        );
        assert_eq!(
            gso_tcp_v6_cnt, 0,
            "{prefix}: unsegmented IPv6 TCP GSO superpacket must be dropped fail-closed"
        );
        assert_eq!(over_v4_cnt, 0, "{prefix}: oversize 1493B IPv4 UDP must be dropped fail-closed");
        assert_eq!(over_v6_cnt, 0, "{prefix}: oversize 1493B IPv6 UDP must be dropped fail-closed");

        let _ = done_tx.send(());
        drop((tcp4, tcp6, tcp4_small, tcp6_small));
        srv_handle.join().unwrap();
        drop(peer_sock);
        drop(_attach);
        drop(skel);
    }
}

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_wan_pppoe_exit_vlan_qinq_presegmented_tcp_and_exact_mtu_wire_encap() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    use crate::chain::wan_ctrl::VlanEncap;

    const SESSION_ID: u16 = 0x2233;
    const EXACT_V4_PORT: u16 = 9101;
    const EXACT_V6_PORT: u16 = 9102;
    const TCP_V4_PORT: u16 = 18101;
    const TCP_V6_PORT: u16 = 18102;
    const STREAM_LEN: usize = 4000;

    struct VlanCase<'a> {
        prefix: &'a str,
        vlan: VlanEncap,
        expected_tags: &'a [(u16, u16)],
    }

    let cases = [
        VlanCase {
            prefix: "tcppv0",
            vlan: VlanEncap::None,
            expected_tags: &[],
        },
        VlanCase {
            prefix: "tcppv1",
            vlan: VlanEncap::Single { vid: 100, pcp: 3 },
            expected_tags: &[(0x8100, (3u16 << 13) | 100)],
        },
        VlanCase {
            prefix: "tcppv2",
            vlan: VlanEncap::QinQ {
                outer_tpid: 0x88a8,
                s_vid: 200,
                s_pcp: 2,
                c_vid: 100,
                c_pcp: 1,
            },
            expected_tags: &[(0x88a8, (2u16 << 13) | 200), (0x8100, (1u16 << 13) | 100)],
        },
    ];

    for VlanCase { prefix, vlan, expected_tags } in cases {
        let env = TcEnv::two_pairs(prefix);
        setup_veth_pair_ips_and_neigh(&env, "10.0.2.1", "10.0.2.2", "fd00:2::1", "fd00:2::2");

        // Configure per-route MTU 1492 (matching commit 9b9db7e9) and pre-TC
        // segmentation (TX GSO/TSO/USO off + gso_max_segs=1, plus TX csum offload
        // off so full L3/L4 wire checksums are verified on every received frame).
        {
            let _e = env.test_ns.enter();
            disable_tx_gso_and_csum_offload(env.pair.host());
            for args in [
                vec!["route", "replace", "10.0.2.2/32", "dev", env.pair.host(), "mtu", "1492"],
                vec![
                    "-6",
                    "route",
                    "replace",
                    "fd00:2::2/128",
                    "dev",
                    env.pair.host(),
                    "mtu",
                    "1492",
                ],
            ] {
                let out = Command::new("ip").args(&args).output().unwrap();
                assert!(
                    out.status.success(),
                    "{prefix}: ip {args:?} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }

        // Establish IPv4 & IPv6 TCP streams BEFORE attaching TC PPPoE.
        let (srv4, srv6) = {
            let _e = env.peer_ns.enter();
            let s4 = std::net::TcpListener::bind(("10.0.2.2", TCP_V4_PORT)).unwrap();
            let s6 = std::net::TcpListener::bind(("fd00:2::2", TCP_V6_PORT)).unwrap();
            (s4, s6)
        };
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let srv_handle = std::thread::spawn(move || {
            let (mut c4, _) = srv4.accept().unwrap();
            let (mut c6, _) = srv6.accept().unwrap();
            let mut b = [0u8; 2];
            c4.read_exact(&mut b).unwrap();
            c4.write_all(b"OK").unwrap();
            c6.read_exact(&mut b).unwrap();
            c6.write_all(b"OK").unwrap();
            let _ = done_rx.recv();
            drop((c4, c6));
        });

        let (mut tcp4, mut tcp6) = {
            let _e = env.test_ns.enter();
            let mut c4 = std::net::TcpStream::connect(("10.0.2.2", TCP_V4_PORT)).unwrap();
            c4.set_nodelay(true).unwrap();
            let mut c6 = std::net::TcpStream::connect(("fd00:2::2", TCP_V6_PORT)).unwrap();
            c6.set_nodelay(true).unwrap();
            let mut ack = [0u8; 2];
            c4.write_all(b"HI").unwrap();
            c4.read_exact(&mut ack).unwrap();
            assert_eq!(&ack, b"OK");
            c6.write_all(b"HI").unwrap();
            c6.read_exact(&mut ack).unwrap();
            assert_eq!(&ack, b"OK");
            (c4, c6)
        };
        settle(50);

        let pin_root = crate::tests::isolated_pin_root(prefix);
        let mut b = TcWanPppoeExitSkelBuilder::default();
        b.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut obj = MaybeUninit::uninit();
        let mut open = b.open(&mut obj).unwrap();
        let rodata = open.maps.rodata_data.as_deref_mut().unwrap();
        rodata.pppoe_tmpl = pppoe_tmpl(SESSION_ID);
        rodata.vlan_cfg.layers = vlan.layers();
        rodata.vlan_cfg.outer_tpid = vlan.outer_tpid_be();
        rodata.vlan_cfg.outer_tci = vlan.outer_tci_be();
        rodata.vlan_cfg.inner_tci = vlan.inner_tci_be();
        let skel = open.load().unwrap();

        let _attach = {
            let _e = env.test_ns.enter();
            TCAttach::attach_egress(&skel.progs.tc_wan_pppoe_exit_redirect, env.h_i as i32)
        };

        let peer_sock = {
            let _e = env.peer_ns.enter();
            open_peer_vlan_capture_socket(env.pair.peer_ifindex())
        };

        let expected_v4_udp = vec![0xA1u8; 1464];
        let expected_v6_udp = vec![0xB2u8; 1444];
        let expected_tcp_v4: Vec<u8> =
            (0..STREAM_LEN).map(|i| ((i * 7 + 1) & 0xff) as u8).collect();
        let expected_tcp_v6: Vec<u8> =
            (0..STREAM_LEN).map(|i| ((i * 13 + 3) & 0xff) as u8).collect();

        {
            let _e = env.test_ns.enter();

            // 1. Exact-MTU 1492B IPv4 UDP (1464B payload => 1514/1518/1522B wire frame)
            let exact_v4 = std::net::UdpSocket::bind("10.0.2.1:0").unwrap();
            let n = exact_v4.send_to(&expected_v4_udp, ("10.0.2.2", EXACT_V4_PORT)).unwrap();
            assert_eq!(n, expected_v4_udp.len(), "{prefix}: exact-MTU IPv4 UDP send_to");

            // 2. Exact-MTU 1492B IPv6 UDP (1444B payload => 1514/1518/1522B wire frame)
            let exact_v6 = std::net::UdpSocket::bind("[fd00:2::1]:0").unwrap();
            let n = exact_v6.send_to(&expected_v6_udp, ("fd00:2::2", EXACT_V6_PORT)).unwrap();
            assert_eq!(n, expected_v6_udp.len(), "{prefix}: exact-MTU IPv6 UDP send_to");

            // 3. Multi-segment IPv4 & IPv6 TCP streams (4000B each, pre-segmented by
            //    kernel TCP stack into >= 3 MTU-bounded frames before TC egress).
            tcp4.write_all(&expected_tcp_v4).unwrap();
            tcp6.write_all(&expected_tcp_v6).unwrap();

            // 4. Verify per-route MTU 1492 rejects oversize DF IPv4 UDP with EMSGSIZE
            //    at the kernel IP layer before TC egress.
            let over_v4 = std::net::UdpSocket::bind("10.0.2.1:0").unwrap();
            let pmtud_do: libc::c_int = libc::IP_PMTUDISC_DO;
            let rc_df = unsafe {
                libc::setsockopt(
                    over_v4.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    &pmtud_do as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc_df, 0, "{prefix}: setsockopt(IP_MTU_DISCOVER) IPv4");
            let err = over_v4
                .send_to(&vec![0xEEu8; 1465], ("10.0.2.2", 9998))
                .expect_err("route mtu 1492 with DF must fail oversize IPv4 UDP with EMSGSIZE");
            assert_eq!(
                err.raw_os_error(),
                Some(libc::EMSGSIZE),
                "{prefix}: expected EMSGSIZE from per-route MTU 1492, got {err:?}"
            );
        }

        let vlan_bytes = expected_tags.len() * 4;
        let mut exact_v4_cnt = 0usize;
        let mut exact_v6_cnt = 0usize;
        let mut tcp4_segs: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut tcp6_segs: Vec<(u32, Vec<u8>)> = Vec::new();

        let mut process_frames = |batch: Vec<Vec<u8>>| -> bool {
            for frame in &batch {
                let dec = assert_and_decode_pppoe_wire_frame(
                    prefix,
                    frame,
                    expected_tags,
                    SESSION_ID,
                    1492,
                    true,
                );
                if dec.l3_proto == 17 {
                    assert!(dec.l4_slice.len() >= 8);
                    let dport = u16::from_be_bytes([dec.l4_slice[2], dec.l4_slice[3]]);
                    let udp_len = u16::from_be_bytes([dec.l4_slice[4], dec.l4_slice[5]]) as usize;
                    assert_eq!(udp_len, dec.l4_slice.len());
                    let payload = &dec.l4_slice[8..];
                    if !dec.is_v6 && dport == EXACT_V4_PORT {
                        assert_eq!(frame.len(), 14 + vlan_bytes + 8 + 1492);
                        assert_eq!(payload, expected_v4_udp.as_slice());
                        exact_v4_cnt += 1;
                    } else if dec.is_v6 && dport == EXACT_V6_PORT {
                        assert_eq!(frame.len(), 14 + vlan_bytes + 8 + 1492);
                        assert_eq!(payload, expected_v6_udp.as_slice());
                        exact_v6_cnt += 1;
                    }
                } else if dec.l3_proto == 6 && dec.l4_slice.len() >= 20 {
                    let dport = u16::from_be_bytes([dec.l4_slice[2], dec.l4_slice[3]]);
                    let seq = u32::from_be_bytes([
                        dec.l4_slice[4],
                        dec.l4_slice[5],
                        dec.l4_slice[6],
                        dec.l4_slice[7],
                    ]);
                    let doff = ((dec.l4_slice[12] >> 4) as usize) * 4;
                    assert!(doff >= 20 && doff <= dec.l4_slice.len());
                    let payload = &dec.l4_slice[doff..];
                    if !payload.is_empty() {
                        if !dec.is_v6 && dport == TCP_V4_PORT {
                            tcp4_segs.push((seq, payload.to_vec()));
                        } else if dec.is_v6 && dport == TCP_V6_PORT {
                            tcp6_segs.push((seq, payload.to_vec()));
                        }
                    }
                }
            }
            exact_v4_cnt >= 1
                && exact_v6_cnt >= 1
                && covered_tcp_bytes(&tcp4_segs, STREAM_LEN) == STREAM_LEN
                && covered_tcp_bytes(&tcp6_segs, STREAM_LEN) == STREAM_LEN
        };

        // Poll until both exact-MTU UDP datagrams and all unique STREAM_LEN bytes
        // for both TCP streams arrive (up to 3s deadline), then drain briefly.
        let poll_start = std::time::Instant::now();
        while poll_start.elapsed() < Duration::from_secs(3) {
            let batch = {
                let _e = env.peer_ns.enter();
                drain_captured_wire_frames(peer_sock.as_raw_fd())
            };
            if process_frames(batch) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        settle(20);
        let tail = {
            let _e = env.peer_ns.enter();
            drain_captured_wire_frames(peer_sock.as_raw_fd())
        };
        let _ = process_frames(tail);

        assert_eq!(exact_v4_cnt, 1, "{prefix}: expected 1 exact-MTU IPv4 UDP frame");
        assert_eq!(exact_v6_cnt, 1, "{prefix}: expected 1 exact-MTU IPv6 UDP frame");

        // Reassemble with u32 wraparound handling and duplicate-segment consistency
        // checks across all observed segments.
        for (label, segs, expected) in
            [("IPv4 TCP", &tcp4_segs, &expected_tcp_v4), ("IPv6 TCP", &tcp6_segs, &expected_tcp_v6)]
        {
            let (distinct_segs, reassembled) =
                reassemble_tcp_stream(prefix, label, segs, expected.len());
            assert!(
                distinct_segs >= 3,
                "{prefix}: {label} expected >= 3 distinct segmented PPPoE wire frames, got {distinct_segs}"
            );
            assert_eq!(
                reassembled, *expected,
                "{prefix}: {label} reassembled wire payload mismatch"
            );
        }

        let _ = done_tx.send(());
        drop((tcp4, tcp6));
        srv_handle.join().unwrap();
        drop(peer_sock);
        drop(_attach);
        drop(skel);
    }
}
