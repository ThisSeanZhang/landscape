use std::mem::MaybeUninit;

use landscape_common::{
    domain::lan::route::dataplane::{LanMemberConfig, LanMemberContext},
    net::MacAddr,
};
use libbpf_rs::{
    MapHandle, ProgramInput,
    skel::{OpenSkel, SkelBuilder},
};
use zerocopy::IntoBytes;

use crate::chain::{tc_lan_member::load_tc_lan_member, tc_lan_route::TcLanMemberRoutes};
use crate::tests::{TestSkb, test_tc_lan_member::TestTcLanMemberSkelBuilder};

const NATIVE: MacAddr = MacAddr(2, 0, 0, 0, 0, 1);
const TAGGED: MacAddr = MacAddr(2, 0, 0, 0, 0, 2);

pub(super) fn native_member<'a>(
    obj: &'a mut MaybeUninit<libbpf_rs::OpenObject>,
    workers: &crate::skel::tc_lan_route::TcLanRouteSkel<'_>,
    svi_ifindex: u32,
) -> crate::skel::tc_lan_member::TcLanMemberSkel<'a> {
    // Destination of the common Ethernet packet fixtures.
    let config = LanMemberConfig {
        native: Some(LanMemberContext { svi_ifindex, lan_vid: 1, gateway_mac: TAGGED }),
        ..Default::default()
    };
    let routes = TcLanMemberRoutes::from_workers(workers).unwrap();
    load_tc_lan_member(obj, &config, &routes).unwrap()
}

pub(super) fn test_adapter<'a>(
    obj: &'a mut MaybeUninit<libbpf_rs::OpenObject>,
    tun: Option<&crate::skel::tc_lan_route::TcLanRouteSkel<'_>>,
) -> crate::tests::test_tc_lan_member::TestTcLanMemberSkel<'a> {
    use std::os::fd::AsFd;
    let mut open = TestTcLanMemberSkelBuilder::default().open(obj).unwrap();
    open.maps.rodata_data.as_deref_mut().unwrap().xdp_handoff_enabled = true;
    if let Some(workers) = tun {
        let routes = TcLanMemberRoutes::from_workers(workers).unwrap();
        open.maps.ls_lan_ingress_tails.reuse_fd(routes.tails.as_fd()).unwrap();
    }
    open.load().unwrap()
}

fn empty_routes() -> TcLanMemberRoutes {
    TcLanMemberRoutes {
        tails: crate::route_backbone::create_prog_array_map("ls_lan_ingress_tails", 2)
            .unwrap()
            .into(),
    }
}

fn frame(dst: MacAddr, tags: &[u16]) -> Vec<u8> {
    let mut bytes = dst.octets().to_vec();
    bytes.extend_from_slice(&[2, 0, 0, 0, 0, 9]);
    for tci in tags {
        bytes.extend_from_slice(&[0x81, 0]);
        bytes.extend_from_slice(&tci.to_be_bytes());
    }
    bytes.extend_from_slice(&[0x08, 0]);
    bytes.resize(64, 0);
    bytes
}

#[test]
fn member_loader_passes_unmatched_frames_and_drops_if_worker_missing() {
    let mut config = LanMemberConfig {
        native: Some(LanMemberContext { svi_ifindex: 21, lan_vid: 1, gateway_mac: NATIVE }),
        ..Default::default()
    };
    config.tagged[7] = Some(LanMemberContext {
        svi_ifindex: 90,
        lan_vid: 4094,
        gateway_mac: TAGGED,
    });
    let mut obj = MaybeUninit::uninit();
    let routes = empty_routes();
    let skel = load_tc_lan_member(&mut obj, &config, &routes).unwrap();
    let ro = skel.maps.rodata_data.unwrap();
    assert!(ro.has_tagged, "even a single occupied final slot needs tagged lookup");
    let loaded = &ro.member_config;
    assert_eq!(std::mem::size_of_val(loaded), 108);
    assert_eq!(loaded.native.svi_ifindex, 21);
    assert_eq!(loaded.native.gateway_mac, NATIVE.octets());
    assert_eq!(loaded.tagged[0].lan_vid, 0);
    assert_eq!(loaded.tagged[7].lan_vid, 4094);
    assert_eq!(loaded.tagged[7].gateway_mac, TAGGED.octets());
    for packet in [
        frame(TAGGED, &[]),
        frame(NATIVE, &[4094]),
        frame(TAGGED, &[8]),
        frame(TAGGED, &[4094, 10]),
    ] {
        let mut out = [0; 128];
        let result = skel
            .progs
            .tc_lan_member
            .test_run(ProgramInput {
                data_in: Some(&packet),
                data_out: Some(&mut out),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(result.return_value, 0);
        assert_eq!(&out[..packet.len()], &packet);
    }
    for packet in [frame(NATIVE, &[]), frame(TAGGED, &[4094])] {
        let result = skel
            .progs
            .tc_lan_member
            .test_run(ProgramInput { data_in: Some(&packet), ..Default::default() })
            .unwrap();
        assert_eq!(result.return_value, 2);
    }
}

#[test]
fn member_matches_native_inline_and_metadata_tags_by_gateway_mac() {
    check_tag_classification(true);
    check_tag_classification(false);
}

fn check_tag_classification(has_tagged: bool) {
    let mut obj = MaybeUninit::uninit();
    let mut open = TestTcLanMemberSkelBuilder::default().open(&mut obj).unwrap();
    let ro = open.maps.rodata_data.as_deref_mut().unwrap();
    ro.has_tagged = has_tagged;
    // Populate all slots even when disabled to prove that neither tag source
    // can select one through the native-only path.
    let config = &mut ro.member_config;
    config.native.lan_vid = 1;
    config.native.svi_ifindex = 21;
    config.native.gateway_mac = NATIVE.octets();
    for (i, slot) in config.tagged.iter_mut().enumerate() {
        slot.lan_vid = 10 + i as u16;
        slot.svi_ifindex = 30 + i as u32;
        slot.gateway_mac = TAGGED.octets();
    }
    let skel = open.load().unwrap();
    let classify = |frame: &[u8], mark: u32| {
        let mut ctx = TestSkb { mark, ..Default::default() };
        skel.progs
            .test_tc_lan_member
            .test_run(ProgramInput {
                data_in: Some(frame),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap()
            .return_value
    };
    assert_eq!(classify(&frame(NATIVE, &[]), 0), 21);
    assert_eq!(classify(&frame(NATIVE, &[0xa000]), 0), 21);
    assert_eq!(classify(&frame(NATIVE, &[]), 0xa000), 21);
    for vid in 10u16..=17 {
        let expected = if has_tagged { 20 + vid as u32 } else { 0 };
        assert_eq!(classify(&frame(TAGGED, &[0xa000 | vid]), 0), expected);
        assert_eq!(classify(&frame(TAGGED, &[]), vid as u32), expected);
    }
    assert_eq!(classify(&frame(NATIVE, &[10]), 0), 0);
    assert_eq!(classify(&frame(NATIVE, &[]), 10), 0);
    assert_eq!(classify(&frame(TAGGED, &[]), 0), 0);
    assert_eq!(classify(&frame(TAGGED, &[18]), 0), 0);
    assert_eq!(classify(&frame(TAGGED, &[10, 11]), 0), 0);
    assert_eq!(classify(&frame(TAGGED, &[11]), 10), 0);
    assert_eq!(classify(&frame(TAGGED, &[10])[..16], 0), 0);
}

#[test]
fn member_filter_replacement_and_drop_preserve_other_programs() {
    use crate::chain::tc_lan_member::TcLanMemberHandle;
    use libbpf_rs::{Program, TC_INGRESS, TcHook};
    use std::{os::fd::AsFd, process::Command};
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
    assert!(
        Command::new("ip")
            .args(["link", "add", "member0", "type", "dummy"])
            .status()
            .unwrap()
            .success()
    );
    let index = nix::net::if_::if_nametoindex("member0").unwrap();
    let config = LanMemberConfig {
        native: Some(LanMemberContext { svi_ifindex: 21, lan_vid: 1, gateway_mac: NATIVE }),
        ..Default::default()
    };
    let routes = empty_routes();
    let old = TcLanMemberHandle::install(index, &config, &routes).unwrap();
    assert!(old.is_attached());
    let mut changed = config;
    changed.native.as_mut().unwrap().svi_ifindex = 22;
    let new = TcLanMemberHandle::install(index, &changed, &routes).unwrap();
    assert!(!old.is_attached());
    drop(old);
    assert!(new.is_attached());

    let mut obj = MaybeUninit::uninit();
    let foreign = TestTcLanMemberSkelBuilder::default().open(&mut obj).unwrap().load().unwrap();
    let fd = foreign.progs.test_tc_lan_member.as_fd();
    let mut hook = TcHook::new(fd);
    hook.ifindex(index as i32)
        .attach_point(TC_INGRESS)
        .priority(65535)
        .handle(0x4c44)
        .replace(true);
    hook.attach().unwrap();
    let foreign_id = Program::id_from_fd(fd).unwrap();
    assert!(TcLanMemberHandle::install(index, &config, &routes).is_err());
    drop(new);
    assert_eq!(hook.query().unwrap(), foreign_id);
    hook.detach().unwrap();
    let active = TcLanMemberHandle::install(index, &config, &routes).unwrap();
    assert!(active.is_attached());
    drop(active);
    assert!(hook.query().is_err());
}

#[test]
fn member_routes_both_families_via_shared_workers() {
    check_tc_ingress(1);
}

#[test]
fn tc_direct_ingress_accepts_a_native_slot_without_a_vid() {
    check_tc_ingress(0);
}

fn check_tc_ingress(native_vid: u16) {
    use crate::{
        maps::route::{seed_flow_targets_v4, seed_flow_targets_v6},
        skel::tc_lan_route::TcLanRouteSkelBuilder,
        tests::{
            helper::map::*,
            isolated_pin_root,
            pkt::{simple_ipv4_tcp, simple_ipv6_tcp_syn},
        },
    };
    use landscape_common::route::{RouteTargetInfo, WanRouteTarget};
    use std::net::{Ipv4Addr, Ipv6Addr};

    let pin = isolated_pin_root("tc-member-workers");
    let mut builder = TcLanRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut object = MaybeUninit::uninit();
    let open = builder.open(&mut object).unwrap();
    let workers = open.load().unwrap();
    let maps = &workers.maps;
    create_route4_cache_inner_map(maps, LAN_CACHE);
    create_route6_cache_inner_map(maps, LAN_CACHE);
    let routes = TcLanMemberRoutes::from_workers(&workers).unwrap();
    let mut config = LanMemberConfig {
        native: Some(LanMemberContext {
            svi_ifindex: 21,
            lan_vid: native_vid,
            gateway_mac: NATIVE,
        }),
        ..Default::default()
    };
    let trunk = native_vid != 0;
    if trunk {
        config.tagged[0] =
            Some(LanMemberContext { svi_ifindex: 90, lan_vid: 10, gateway_mac: TAGGED });
    }
    let mut obj = MaybeUninit::uninit();
    let member = load_tc_lan_member(&mut obj, &config, &routes).unwrap();
    assert_eq!(member.maps.rodata_data.as_deref().unwrap().has_tagged, trunk);

    let run = |mut packet: Vec<u8>, tagged: bool, action: i32| {
        let mac = if tagged { TAGGED } else { NATIVE };
        packet[..6].copy_from_slice(&mac.octets());
        packet[11] = 9;
        let plain = packet.clone();
        if tagged {
            packet.splice(12..12, [0x81, 0, 0xa0, 10]);
        }
        let mut input = TestSkb { ifindex: 6, ..Default::default() };
        let mut output = TestSkb::default();
        let mut out = [0; 128];
        let result = member
            .progs
            .tc_lan_member
            .test_run(ProgramInput {
                data_in: Some(&packet),
                data_out: Some(&mut out),
                context_in: Some(input.as_mut_bytes()),
                context_out: Some(output.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(result.return_value as i32, action);
        if action == 7 {
            assert_eq!(result.data.unwrap(), plain);
        } else {
            assert_eq!(result.data.unwrap(), packet, "local and dropped frames keep the wire tag");
        }
        let cb = output.cb;
        assert_eq!(&cb[3..], &[0, 0]);
        if action == 7 {
            assert_eq!(cb[1] & 0xff, 14);
            assert_eq!(cb[0], 1);
            assert_eq!(cb[1] >> 16, 3);
        }
    };

    let src4 = Ipv4Addr::new(10, 0, 0, 9);
    let gw4 = Ipv4Addr::new(10, 0, 0, 1);
    let dst4 = Ipv4Addr::new(203, 0, 113, 42);
    let src6 = "fd00::9".parse().unwrap();
    let gw6 = "fd00::1".parse().unwrap();
    let dst6 = "2001:db8::42".parse().unwrap();
    insert_route4_lan_entry(&maps.rt4_lan_map, 24, gw4, gw4, 0, 21, true, NATIVE.octets());
    let v6_ingress = if trunk { config.tagged[0] } else { config.native }.unwrap();
    insert_route6_lan_entry(
        &maps.rt6_lan_map,
        64,
        gw6,
        gw6,
        0,
        v6_ingress.svi_ifindex,
        true,
        v6_ingress.gateway_mac.octets(),
    );

    // Local and same-subnet misses return to the bridge instead of redirecting
    // to a different LAN. The physical ingress ifindex is 6 in both cases.
    run(simple_ipv4_tcp(src4, gw4), false, -1);
    run(simple_ipv6_tcp_syn(src6, gw6), trunk, -1);
    run(simple_ipv4_tcp(src4, Ipv4Addr::new(10, 0, 0, 42)), false, -1);
    run(simple_ipv6_tcp_syn(src6, "fd00::42".parse().unwrap()), trunk, -1);
    let src_mac = [2, 0, 0, 0, 0, 9];
    assert_eq!(lookup_ip4_vmac(&maps.ip4_vmac, 21, src4), Some((src_mac, NATIVE.octets(), 6)));
    assert_eq!(
        lookup_ip6_vmac(&maps.ip6_vmac, v6_ingress.svi_ifindex, src6),
        Some((src_mac, v6_ingress.gateway_mac.octets(), 6))
    );

    // Missing targets drop without consuming VLAN headers.
    run(simple_ipv6_tcp_syn(src6, dst6), trunk, 2);
    let pinned = Ipv4Addr::new(203, 0, 113, 43);
    put_rt4_cache_l2_entry(
        maps,
        WAN_CACHE,
        src4,
        pinned,
        12345,
        443,
        6,
        crate::maps::Route4CacheValue {
            ifindex: 11,
            link_chain_id: 3,
            ..Default::default()
        },
    );
    run(simple_ipv4_tcp(src4, pinned), trunk, 7);

    let target = |addr| (WanRouteTarget::link(3, RouteTargetInfo::dummy(11, "wan", addr)), 1);
    seed_flow_targets_v4(&maps.rt4_flow_target_map, 0, &[target(Ipv4Addr::UNSPECIFIED.into())]);
    seed_flow_targets_v6(&maps.rt6_flow_target_map, 0, &[target(Ipv6Addr::UNSPECIFIED.into())]);
    run(simple_ipv4_tcp(src4, dst4), false, 7);
    run(simple_ipv6_tcp_syn(src6, dst6), trunk, 7);
    assert_eq!(lookup_rt4_cache_value(maps, LAN_CACHE, src4, dst4).unwrap().ifindex, 11);
    assert_eq!(lookup_rt6_cache_value(maps, LAN_CACHE, src6, dst6).unwrap().ifindex, 11);
    // A second packet must take the cache path even after target removal.
    seed_flow_targets_v4(&maps.rt4_flow_target_map, 0, &[]);
    seed_flow_targets_v6(&maps.rt6_flow_target_map, 0, &[]);
    run(simple_ipv4_tcp(src4, dst4), false, 7);
    run(simple_ipv6_tcp_syn(src6, dst6), trunk, 7);
}

#[test]
#[ignore = "requires CAP_NET_ADMIN, a private network namespace, ip and bridge"]
fn member_preserves_local_vlan_and_replaces_tags_for_lan_and_docker() {
    use crate::maps::route::seed_flow_targets_v4;
    use crate::tests::helper::map::{LAN_CACHE, create_route4_cache_inner_map};
    use crate::{
        chain::tc_lan_member::TcLanMemberHandle,
        skel::tc_lan_route::TcLanRouteSkelBuilder,
        tests::{
            helper::{
                map::{insert_ip4_vmac, insert_route4_lan_entry, lookup_ip4_vmac},
                net::send_raw_packet,
            },
            isolated_pin_root,
            pkt::simple_ipv4_udp,
        },
    };
    use landscape_common::route::{RouteTargetInfo, RouteTargetKind, WanRouteTarget};
    use nix::net::if_::if_nametoindex;
    use std::{
        net::{Ipv4Addr, UdpSocket},
        process::Command,
        time::Duration,
    };

    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
    for cmd in [
        "ip link add ld_sw address 02:00:00:00:00:02 type bridge vlan_filtering 1 vlan_default_pvid 0",
        "ip link add port type veth peer name client",
        "ip link set port master ld_sw",
        "bridge vlan add dev port vid 10",
        "bridge vlan add dev ld_sw vid 10 self",
        "ip link add link ld_sw name ld_sw.10 type vlan id 10",
        "ip addr add 10.0.0.1/24 dev ld_sw.10",
        "ip link set ld_sw up",
        "ip link set ld_sw.10 up",
        "ip link set port up",
        "ip link set client up",
        "ip link add access type veth peer name host address 02:00:00:00:00:03",
        "ip link set access master ld_sw",
        "bridge vlan add dev access vid 20 pvid untagged",
        "bridge vlan add dev ld_sw vid 20 self",
        "ip link add link ld_sw name ld_sw.20 type vlan id 20",
        "ip addr add 10.0.1.1/24 dev ld_sw.20",
        "ip link set ld_sw.20 up",
        "ip link set access up",
        "ip link set host up",
        "ip addr add 10.0.1.9/24 dev host",
        "ip link add docker type veth peer name container address 02:00:00:00:00:02",
        "ip link add link container name flow0 type vlan id 3072",
        "ip addr add 192.0.2.9/24 dev flow0",
        "ip link set docker up",
        "ip link set container up",
        "ip link set flow0 up",
    ] {
        let mut args = cmd.split_whitespace();
        let result = Command::new(args.next().unwrap()).args(args).output().unwrap();
        assert!(result.status.success(), "{cmd}: {}", String::from_utf8_lossy(&result.stderr));
    }
    let svi = if_nametoindex("ld_sw.10").unwrap();
    let src = Ipv4Addr::new(10, 0, 0, 9);
    let gw = Ipv4Addr::new(10, 0, 0, 1);
    let pin = isolated_pin_root("tc-member-dns");
    let mut builder = TcLanRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut object = MaybeUninit::uninit();
    let open = builder.open(&mut object).unwrap();
    let workers = open.load().unwrap();
    insert_route4_lan_entry(&workers.maps.rt4_lan_map, 24, gw, gw, 0, svi, true, TAGGED.octets());
    let dst = Ipv4Addr::new(10, 0, 1, 9);
    let gw20 = Ipv4Addr::new(10, 0, 1, 1);
    let svi20 = if_nametoindex("ld_sw.20").unwrap();
    insert_route4_lan_entry(
        &workers.maps.rt4_lan_map,
        24,
        gw20,
        gw20,
        0,
        svi20,
        true,
        TAGGED.octets(),
    );
    insert_ip4_vmac(&workers.maps.ip4_vmac, dst, MacAddr(2, 0, 0, 0, 0, 3), TAGGED, svi20);
    let docker = Ipv4Addr::new(192, 0, 2, 9);
    let mut target = RouteTargetInfo::dummy(
        if_nametoindex("docker").unwrap(),
        "docker",
        Ipv4Addr::UNSPECIFIED.into(),
    );
    target.kind = RouteTargetKind::ThirdPartyContainer;
    create_route4_cache_inner_map(&workers.maps, LAN_CACHE);
    let slots = MapHandle::try_from(&workers.maps.rt4_flow_target_map).unwrap();
    seed_flow_targets_v4(&slots, 0, &[(WanRouteTarget::link(0, target), 1)]);
    let neighbors = MapHandle::try_from(&workers.maps.ip4_vmac).unwrap();
    let routes = TcLanMemberRoutes::from_workers(&workers).unwrap();
    drop(workers);

    let mut config = LanMemberConfig::default();
    config.tagged[0] =
        Some(LanMemberContext { svi_ifindex: svi, lan_vid: 10, gateway_mac: TAGGED });
    let _filter =
        TcLanMemberHandle::install(if_nametoindex("port").unwrap(), &config, &routes).unwrap();
    // The installed filter must keep the shared program array alive.
    drop(routes);
    // The access port emits untagged frames. A leaked ingress VID would
    // leave a stacked VLAN header and the UDP socket on host would not match.
    // Only the Docker flow tag (0xc00) can reach flow0. Remove the target
    // after the first delivery to force the next packet through the cache.
    for (ip, dev) in [(gw, "ld_sw.10"), (dst, "host"), (docker, "flow0"), (docker, "flow0")] {
        let socket = UdpSocket::bind((ip, 53)).unwrap();
        socket2::SockRef::from(&socket).bind_device(Some(dev.as_bytes())).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut packet = simple_ipv4_udp(src, ip);
        packet.splice(12..12, [0x81, 0, 0xa0, 10]);
        send_raw_packet("client", &packet);
        let mut payload = [0; 4];
        let received = socket.recv_from(&mut payload).unwrap_or_else(|e| panic!("{dev}: {e}"));
        assert_eq!(received, (4, (src, 10000).into()));
        assert_eq!(payload, [0x11, 0x22, 0x33, 0x44]);
        if ip == docker {
            seed_flow_targets_v4(&slots, 0, &[]);
        }
    }
    assert_eq!(
        lookup_ip4_vmac(&neighbors, svi, src),
        Some((NATIVE.octets(), TAGGED.octets(), if_nametoindex("port").unwrap()))
    );
    use crate::maps::{Vmac4Key, VmacValue};
    use libbpf_rs::{MapCore, MapFlags};
    use zerocopy::FromBytes;
    let key = Vmac4Key { addr: src.to_bits().to_be(), ifindex: svi };
    let raw = neighbors.lookup(key.as_bytes(), MapFlags::ANY).unwrap().unwrap();
    let learned = VmacValue::read_from_bytes(&raw).unwrap();
    assert_eq!((learned.member_ifindex, learned.tagged), (if_nametoindex("port").unwrap(), 1));
    assert_ne!(learned.member_sec, 0);
}

#[test]
#[ignore = "requires a private network namespace, veth, XDP and TC"]
fn direct_member_exits_from_wan_and_other_lans() {
    use crate::{
        maps::{
            Route4LanInfo, Route4LanKey, Route6LanInfo, Route6LanKey, Vmac4Key, Vmac6Key, VmacValue,
        },
        skel::{
            tc_lan_route::TcLanRouteSkelBuilder,
            tc_wan_ingress_route::TcWanIngressRouteSkelBuilder,
            xdp_wan_route::XdpWanRouteSkelBuilder,
        },
        tests::{
            helper::net::{TCAttach, send_raw_packet},
            isolated_pin_root,
            pkt::{simple_ipv4_udp, simple_ipv6_udp},
        },
    };
    use libbpf_rs::{MapCore, MapFlags};
    use nix::net::if_::if_nametoindex;
    use std::{
        net::{Ipv4Addr, Ipv6Addr, UdpSocket},
        os::fd::{AsFd, AsRawFd},
        process::Command,
        time::Duration,
    };

    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
    // No SVI or bridge exists. Delivery requires the actual egress ifindex.
    for cmd in [
        "link add ingress type veth peer name source",
        "link add egress type veth peer name host address 02:00:00:00:00:09",
        "link add link host name host.20 type vlan id 20",
        "link set ingress up",
        "link set source up",
        "link set egress up",
        "link set host up",
        "link set host.20 up",
        "addr add 10.2.0.9/24 dev host",
        "route add 192.0.2.0/24 dev host",
        "-6 addr add 2001:db8:20::9/64 dev host.20 nodad",
    ] {
        assert!(
            Command::new("ip").args(cmd.split_whitespace()).status().unwrap().success(),
            "{cmd}"
        );
    }
    let ingress = if_nametoindex("ingress").unwrap();
    let egress = if_nametoindex("egress").unwrap();
    let dst4 = Ipv4Addr::new(10, 2, 0, 9);
    let dst6 = "2001:db8:20::9".parse::<Ipv6Addr>().unwrap();
    let hop = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let pin = isolated_pin_root("vmac-exit");
    let mut b = TcLanRouteSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = MaybeUninit::uninit();
    let lan = b.open(&mut obj).unwrap().load().unwrap();
    let maps = &lan.maps;
    let route4 = Route4LanInfo {
        vid: 30,
        ifindex: 130,
        has_mac: true,
        mac_addr: TAGGED.octets(),
        ..Default::default()
    };
    let route6 = Route6LanInfo {
        vid: 20,
        ifindex: 120,
        has_mac: true,
        mac_addr: TAGGED.octets(),
        route_type: 1,
        addr: hop.octets(),
        ..Default::default()
    };
    maps.rt4_lan_map
        .update(
            Route4LanKey { prefixlen: 24, addr: dst4.to_bits().to_be() }.as_bytes(),
            route4.as_bytes(),
            MapFlags::ANY,
        )
        .unwrap();
    maps.rt6_lan_map
        .update(
            Route6LanKey { prefixlen: 64, addr: dst6.octets() }.as_bytes(),
            route6.as_bytes(),
            MapFlags::ANY,
        )
        .unwrap();
    let client = VmacValue {
        mac: [2, 0, 0, 0, 0, 9],
        member_ifindex: egress,
        ..Default::default()
    };
    maps.ip4_vmac
        .update(
            Vmac4Key {
                addr: dst4.to_bits().to_be(),
                ifindex: route4.ifindex,
            }
            .as_bytes(),
            client.as_bytes(),
            MapFlags::ANY,
        )
        .unwrap();
    maps.ip6_vmac
        .update(
            Vmac6Key { addr: hop.octets(), ifindex: route6.ifindex }.as_bytes(),
            VmacValue { tagged: 1, ..client }.as_bytes(),
            MapFlags::ANY,
        )
        .unwrap();

    let send = |from_lan: bool| {
        let v4 = UdpSocket::bind((dst4, 53)).unwrap();
        let v6 = UdpSocket::bind((dst6, 53)).unwrap();
        for (sock, dev, mut frame) in [
            (&v4, "host", simple_ipv4_udp(Ipv4Addr::new(192, 0, 2, 1), dst4)),
            (&v6, "host.20", simple_ipv6_udp("2001:db8:10::1".parse().unwrap(), dst6)),
        ] {
            socket2::SockRef::from(sock).bind_device(Some(dev.as_bytes())).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            if from_lan {
                frame.splice(12..12, [0x81, 0, 0, 10]);
            }
            send_raw_packet("source", &frame);
            let mut data = [0; 4];
            sock.recv_from(&mut data).unwrap_or_else(|e| panic!("{dev}: {e}"));
            assert_eq!(data, [0x11, 0x22, 0x33, 0x44]);
        }
    };
    {
        let routes = TcLanMemberRoutes::from_workers(&lan).unwrap();
        let mut config = LanMemberConfig::default();
        config.tagged[0] =
            Some(LanMemberContext { svi_ifindex: 110, lan_vid: 10, gateway_mac: TAGGED });
        let _filter =
            crate::chain::tc_lan_member::TcLanMemberHandle::install(ingress, &config, &routes)
                .unwrap();
        send(true);
    }
    {
        let mut b = TcWanIngressRouteSkelBuilder::default();
        b.object_builder_mut().pin_root_path(&pin).unwrap();
        let mut obj = MaybeUninit::uninit();
        let mut open = b.open(&mut obj).unwrap();
        open.maps.ip4_vmac.reuse_fd(maps.ip4_vmac.as_fd()).unwrap();
        open.maps.ip6_vmac.reuse_fd(maps.ip6_vmac.as_fd()).unwrap();
        let wan = open.load().unwrap();
        let mut obj = MaybeUninit::uninit();
        let adapter = TestTcLanMemberSkelBuilder::default().open(&mut obj).unwrap().load().unwrap();
        adapter
            .maps
            .ls_lan_ingress_tails
            .update(
                &0u32.to_ne_bytes(),
                &wan.progs.tc_wan_ingress_route.as_fd().as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )
            .unwrap();
        let _filter = TCAttach::attach_ingress(&adapter.progs.test_wan_member_exit, ingress as i32);
        send(false);
    }
    {
        let mut b = XdpWanRouteSkelBuilder::default();
        b.object_builder_mut().pin_root_path(&pin).unwrap();
        let mut obj = MaybeUninit::uninit();
        let mut open = b.open(&mut obj).unwrap();
        open.maps.ip4_vmac.reuse_fd(maps.ip4_vmac.as_fd()).unwrap();
        open.maps.ip6_vmac.reuse_fd(maps.ip6_vmac.as_fd()).unwrap();
        let wan = open.load().unwrap();
        let mut obj = MaybeUninit::uninit();
        let adapter = test_adapter(&mut obj, None);
        let _filter = TCAttach::attach_ingress(&adapter.progs.test_wan_member_exit, ingress as i32);
        let _xdp = wan.progs.xdp_wan_route_ingress.attach_xdp(ingress as i32).unwrap();
        send(false);
    }
}
