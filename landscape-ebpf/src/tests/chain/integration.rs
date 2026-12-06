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
use crate::tests::helper::net::{
    NetNsGuard, TCAttach, VethPair, build_tcp_pkt, dummy_recv_count, dummy_recv_other, dummy_reset,
    send_raw_packet, settle, wait_for,
};
use crate::tests::test_xdp_dummy::TestXdpDummySkelBuilder;

use crate::skel::tc_lan_ingress_route::TcLanIngressRouteSkelBuilder;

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

fn lan_key_v4(dst: [u8; 4]) -> [u8; 8] {
    let mut k = [0u8; 8];
    k[0..4].copy_from_slice(&32u32.to_ne_bytes());
    k[4..8].copy_from_slice(&dst);
    k
}

// ── 1: tc_lan_ingress_route on a real veth redirects to the out pair ──

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_lan_ingress_redirect() {
    let env = TcEnv::two_pairs("tclin");
    let pin_root = crate::tests::isolated_pin_root("tc-lan-redir");

    let mut b = TcLanIngressRouteSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut obj = MaybeUninit::uninit();
    let skel = b.open(&mut obj).unwrap().load().unwrap();

    // LAN route → out-pair host veth (must differ from the ingress device)
    let mut lan_val = [0u8; 16];
    lan_val[8..12].copy_from_slice(&env.out_h_i.to_ne_bytes());
    skel.maps.rt4_lan_map.update(&lan_key_v4([10, 0, 0, 5]), &lan_val, MapFlags::ANY).unwrap();

    // counting dummy on the out-pair peer
    let mut db = TestXdpDummySkelBuilder::default();
    db.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut dobj = MaybeUninit::uninit();
    let dummy = db.open(&mut dobj).unwrap().load().unwrap();

    let _attach;
    let _dl;
    {
        let _e = env.test_ns.enter();
        _attach = TCAttach::attach_ingress(&skel.progs.tc_lan_ingress_route, env.h_i as i32);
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

    // the sender MAC/IP was learned (learn_src_ip_mac_v4_tc)
    let mut mac_key = [0u8; 4];
    mac_key.copy_from_slice(&[10, 0, 0, 1]);
    let learned = skel.maps.ip_mac_v4.lookup(&mac_key, MapFlags::ANY).unwrap();
    let raw = learned.expect("ip_mac_v4 should have learned the sender 10.0.0.1");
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

    // XDP lan_route pins the shared maps first; the TC program reuses them.
    let mut xb = XdpLanRouteSkelBuilder::default();
    xb.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut xobj = MaybeUninit::uninit();
    let xskel = xb.open(&mut xobj).unwrap().load().unwrap();

    let mut tb = TcLanIngressRouteSkelBuilder::default();
    tb.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut tobj = MaybeUninit::uninit();
    let mut topen = tb.open(&mut tobj).unwrap();
    topen.maps.rodata_data.as_deref_mut().unwrap().xdp_handoff_enabled = true;
    topen
        .maps
        .rt_cache_ctrl_map
        .reuse_fd(std::os::fd::AsFd::as_fd(&xskel.maps.rt_cache_ctrl_map))
        .unwrap();
    topen
        .maps
        .rt_cache_arena
        .reuse_fd(std::os::fd::AsFd::as_fd(&xskel.maps.rt_cache_arena))
        .unwrap();
    let tskel = topen.load().unwrap();

    // LAN route → out-pair host veth; xdp_redirect_able stays EMPTY so the
    // XDP program takes the TC-handoff path (writes XDP_HANDOFF_TC_REDIRECT_MAGIC).
    let mut lan_val = [0u8; 16];
    lan_val[8..12].copy_from_slice(&env.out_h_i.to_ne_bytes());
    xskel.maps.rt4_lan_map.update(&lan_key_v4([10, 0, 0, 5]), &lan_val, MapFlags::ANY).unwrap();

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
        _xl = xskel.progs.xdp_lan_route.attach_xdp(env.h_i as i32).unwrap();
        _attach = TCAttach::attach_ingress(&tskel.progs.tc_lan_ingress_route, env.h_i as i32);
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
        let _ = Command::new("ping").args(["-c", "1", "-W", "1", "10.0.0.2"]).output().unwrap();
    }
    wait_for("egress PPPoE encapsulated frame reached peer", Duration::from_secs(5), || {
        dummy_recv_other(&dummy.maps.dummy_recv_map) >= 1
    });
    assert_eq!(
        dummy_recv_count(&dummy.maps.dummy_recv_map, false),
        0,
        "encapsulated frame must not be counted as plain IPv4"
    );

    drop(dummy);
    drop(skel);
}

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_wan_pppoe_exit_udp_gso_never_leaks_raw_ip() {
    use std::os::fd::AsRawFd;

    let env = TcEnv::two_pairs("tcppg");
    {
        let _e = env.test_ns.enter();
        Command::new("ip")
            .args(["addr", "add", "10.0.1.1/24", "dev", env.pair.host()])
            .output()
            .unwrap();
        Command::new("ip")
            .args(["-6", "addr", "add", "fd00:1::1/64", "dev", env.pair.host(), "nodad"])
            .output()
            .unwrap();
        Command::new("ip")
            .args([
                "neigh",
                "replace",
                "10.0.1.2",
                "lladdr",
                "02:00:00:00:00:02",
                "dev",
                env.pair.host(),
            ])
            .output()
            .unwrap();
        Command::new("ip")
            .args([
                "-6",
                "neigh",
                "replace",
                "fd00:1::2",
                "lladdr",
                "02:00:00:00:00:02",
                "dev",
                env.pair.host(),
            ])
            .output()
            .unwrap();
    }
    let pin_root = crate::tests::isolated_pin_root("tc-pppoe-gso");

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

    dummy_reset(&dummy.maps.dummy_recv_map);
    {
        let _e = env.test_ns.enter();
        const UDP_SEGMENT: libc::c_int = 103;
        let gso_size: libc::c_int = 1200;
        let payload = vec![0x42u8; 2400];

        let sock4 = std::net::UdpSocket::bind("10.0.1.1:0").unwrap();
        let rc4 = unsafe {
            libc::setsockopt(
                sock4.as_raw_fd(),
                libc::SOL_UDP,
                UDP_SEGMENT,
                &gso_size as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc4, 0, "setsockopt(SOL_UDP, UDP_SEGMENT) IPv4");
        let _ = sock4.send_to(&payload, "10.0.1.2:9999");

        let sock6 = std::net::UdpSocket::bind("[fd00:1::1]:0").unwrap();
        let rc6 = unsafe {
            libc::setsockopt(
                sock6.as_raw_fd(),
                libc::SOL_UDP,
                UDP_SEGMENT,
                &gso_size as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc6, 0, "setsockopt(SOL_UDP, UDP_SEGMENT) IPv6");
        let _ = sock6.send_to(&payload, "[fd00:1::2]:9999");
    }

    settle(150);
    assert_eq!(
        dummy_recv_count(&dummy.maps.dummy_recv_map, false),
        0,
        "UDP GSO IPv4 must never leak as plain unencapsulated IPv4"
    );
    assert_eq!(
        dummy_recv_count(&dummy.maps.dummy_recv_map, true),
        0,
        "UDP GSO IPv6 must never leak as plain unencapsulated IPv6"
    );

    drop(dummy);
    drop(skel);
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

    let mut frames = Vec::new();
    let mut buf = [0u8; 4096];
    let mut ctrl = [0u8; 256];

    loop {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = ctrl.len();

        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                break;
            }
            panic!("recvmsg(AF_PACKET) failed: {err}");
        }
        let n = n as usize;
        if n < 14 {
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

#[test]
#[ignore = "requires root and veth pairs; run with --include-ignored"]
fn tc_wan_pppoe_exit_vlan_qinq_and_udp_gso_encap() {
    use std::os::fd::AsRawFd;

    use crate::chain::wan_ctrl::VlanEncap;

    const UDP_SEGMENT: libc::c_int = 103;
    const SESSION_ID: u16 = 0x2233;

    struct VlanCase<'a> {
        prefix: &'a str,
        vlan: VlanEncap,
        expected_tags: &'a [(u16, u16)],
    }

    let cases = [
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
        {
            let _e = env.test_ns.enter();
            Command::new("ip")
                .args(["addr", "add", "10.0.2.1/24", "dev", env.pair.host()])
                .output()
                .unwrap();
            Command::new("ip")
                .args(["-6", "addr", "add", "fd00:2::1/64", "dev", env.pair.host(), "nodad"])
                .output()
                .unwrap();
            Command::new("ip")
                .args([
                    "neigh",
                    "replace",
                    "10.0.2.2",
                    "lladdr",
                    "02:00:00:00:00:02",
                    "dev",
                    env.pair.host(),
                ])
                .output()
                .unwrap();
            Command::new("ip")
                .args([
                    "-6",
                    "neigh",
                    "replace",
                    "fd00:2::2",
                    "lladdr",
                    "02:00:00:00:00:02",
                    "dev",
                    env.pair.host(),
                ])
                .output()
                .unwrap();
        }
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

        let _attach;
        {
            let _e = env.test_ns.enter();
            _attach =
                TCAttach::attach_egress(&skel.progs.tc_wan_pppoe_exit_redirect, env.h_i as i32);
        }

        let peer_sock = {
            let _e = env.peer_ns.enter();
            open_peer_vlan_capture_socket(env.pair.peer_ifindex())
        };

        {
            let _e = env.test_ns.enter();

            // 1. Plain IPv4 & IPv6 UDP
            let plain_v4 = std::net::UdpSocket::bind("10.0.2.1:0").unwrap();
            plain_v4.send_to(&[0x11u8; 64], "10.0.2.2:9001").unwrap();
            let plain_v6 = std::net::UdpSocket::bind("[fd00:2::1]:0").unwrap();
            plain_v6.send_to(&[0x22u8; 64], "[fd00:2::2]:9002").unwrap();

            // 2. Real kernel SKB_GSO_UDP_L4 (UDP_SEGMENT) IPv4 & IPv6
            let gso_size: libc::c_int = 1200;
            let payload = vec![0x42u8; 2400];

            let gso_v4 = std::net::UdpSocket::bind("10.0.2.1:0").unwrap();
            let rc4 = unsafe {
                libc::setsockopt(
                    gso_v4.as_raw_fd(),
                    libc::SOL_UDP,
                    UDP_SEGMENT,
                    &gso_size as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc4, 0, "setsockopt(UDP_SEGMENT) IPv4");
            let _ = gso_v4.send_to(&payload, "10.0.2.2:9003");

            let gso_v6 = std::net::UdpSocket::bind("[fd00:2::1]:0").unwrap();
            let rc6 = unsafe {
                libc::setsockopt(
                    gso_v6.as_raw_fd(),
                    libc::SOL_UDP,
                    UDP_SEGMENT,
                    &gso_size as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc6, 0, "setsockopt(UDP_SEGMENT) IPv6");
            let _ = gso_v6.send_to(&payload, "[fd00:2::2]:9004");

            // 3. Oversize non-GSO IPv4 UDP (1493B L3 > 1492B PPPoE MTU, DF set so kernel
            //    does not fragment on the 1500B veth): must be dropped before VLAN push.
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
            assert_eq!(rc_df, 0, "setsockopt(IP_MTU_DISCOVER) IPv4");
            let _ = over_v4.send_to(&vec![0xEEu8; 1465], "10.0.2.2:9998");
        }

        settle(150);
        let frames = {
            let _e = env.peer_ns.enter();
            drain_captured_wire_frames(peer_sock.as_raw_fd())
        };

        let vlan_bytes = expected_tags.len() * 4;
        let mut tagged_pppoe_v4 = 0usize;
        let mut tagged_pppoe_v6 = 0usize;
        let mut oversize_leaked = 0usize;

        for frame in &frames {
            let top_ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            assert_ne!(top_ethertype, 0x0800, "{prefix}: raw unencapsulated IPv4 leaked on wire");
            assert_ne!(top_ethertype, 0x86DD, "{prefix}: raw unencapsulated IPv6 leaked on wire");

            assert!(
                frame.len() >= 14 + vlan_bytes + 8,
                "{prefix}: unexpected short unicast frame ({} bytes)",
                frame.len()
            );
            for (idx, &(exp_tpid, exp_tci)) in expected_tags.iter().enumerate() {
                let off = 12 + idx * 4;
                let tpid = u16::from_be_bytes([frame[off], frame[off + 1]]);
                let tci = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
                assert_eq!(tpid, exp_tpid, "{prefix}: VLAN layer {idx} TPID mismatch");
                assert_eq!(tci, exp_tci, "{prefix}: VLAN layer {idx} TCI mismatch");
            }

            let pppoe_eth_off = 12 + vlan_bytes;
            let inner_ethertype =
                u16::from_be_bytes([frame[pppoe_eth_off], frame[pppoe_eth_off + 1]]);
            assert_eq!(
                inner_ethertype, 0x8864,
                "{prefix}: VLAN-tagged frame must carry PPPoE session (0x8864), never raw IP"
            );
            assert_eq!(frame[pppoe_eth_off + 2], 0x11);
            assert_eq!(frame[pppoe_eth_off + 3], 0x00);
            assert_eq!(
                u16::from_be_bytes([frame[pppoe_eth_off + 4], frame[pppoe_eth_off + 5]]),
                SESSION_ID
            );
            let ppp_proto =
                u16::from_be_bytes([frame[pppoe_eth_off + 8], frame[pppoe_eth_off + 9]]);
            let l3_off = pppoe_eth_off + 10;
            if ppp_proto == 0x0021 {
                tagged_pppoe_v4 += 1;
                if frame.len() >= l3_off + 28 {
                    let ihl = ((frame[l3_off] & 0x0f) as usize) * 4;
                    if frame.len() >= l3_off + ihl + 4 {
                        let dport =
                            u16::from_be_bytes([frame[l3_off + ihl + 2], frame[l3_off + ihl + 3]]);
                        if dport == 9998 {
                            oversize_leaked += 1;
                        }
                    }
                }
            } else if ppp_proto == 0x0057 {
                tagged_pppoe_v6 += 1;
            }
        }

        assert_eq!(
            oversize_leaked, 0,
            "{prefix}: oversize 1493B IPv4 UDP must be dropped fail-closed before VLAN push"
        );
        assert!(
            tagged_pppoe_v4 >= 1,
            "{prefix}: expected >= 1 VLAN+PPPoE IPv4 frame on peer, got {tagged_pppoe_v4}"
        );
        assert!(
            tagged_pppoe_v6 >= 1,
            "{prefix}: expected >= 1 VLAN+PPPoE IPv6 frame on peer, got {tagged_pppoe_v6}"
        );

        drop(peer_sock);
        drop(skel);
    }
}
