use std::{mem::MaybeUninit, net::Ipv4Addr};

use landscape_common::route::{RouteTargetInfo, WanRouteTarget};

use libbpf_rs::{
    ProgramInput, ProgramMut,
    skel::{OpenSkel, SkelBuilder as _},
};

use crate::tests::{
    helper::map::{
        LAN_CACHE, create_route4_cache_inner_map, create_route6_cache_inner_map, local_addr,
        lookup_rt4_cache_value, lookup_rt6_cache_value, remote_addr,
    },
    isolated_pin_root,
    pkt::{simple_ipv4_tcp, simple_ipv6_tcp_syn},
    route::test_route::{TestRouteSkel, TestRouteSkelBuilder},
};

fn with_route_skel(name: &str, test: impl FnOnce(&TestRouteSkel<'_>)) {
    let mut builder = TestRouteSkelBuilder::default();
    let pin_root = isolated_pin_root(name);
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut object = MaybeUninit::uninit();
    let skel = builder.open(&mut object).unwrap().load().unwrap();
    test(&skel);
}

// Call the writer directly: a missing slot on first-packet lookup would never reach it.
fn run_cache_writer(prog: &ProgramMut<'_>, packet: &[u8]) {
    let result =
        prog.test_run(ProgramInput { data_in: Some(packet), ..Default::default() }).unwrap();
    assert_eq!(result.return_value, 0, "skipping a cache insert must return TC_ACT_OK");
}

#[test]
fn v4_set_cache_in_lan_skips_unresolved_slot() {
    with_route_skel("route-helper-v4-unresolved-slot", |skel| {
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let remote = Ipv4Addr::new(10, 0, 0, 20);
        let packet = simple_ipv4_tcp(local, remote);
        let maps = &skel.maps;
        create_route4_cache_inner_map(maps, LAN_CACHE);
        let check_no_entry = || {
            run_cache_writer(&skel.progs.test_route4_set_cache_in_lan, &packet);
            assert!(lookup_rt4_cache_value(maps, LAN_CACHE, local, remote).is_none());
        };
        check_no_entry(); // Slot disappeared before the cache write.
        let target = WanRouteTarget::link(
            0,
            RouteTargetInfo::dummy(0, "", std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        );
        crate::maps::route::seed_flow_targets_v4(&skel.maps.rt4_flow_target_map, 0, &[(target, 1)]);
        check_no_entry();
    });
}

#[test]
fn v6_set_cache_in_lan_skips_unresolved_slot() {
    with_route_skel("route-helper-v6-unresolved-slot", |skel| {
        let (local, remote) = (local_addr(), remote_addr());
        let packet = simple_ipv6_tcp_syn(local, remote);
        let maps = &skel.maps;
        create_route6_cache_inner_map(maps, LAN_CACHE);
        let check_no_entry = || {
            run_cache_writer(&skel.progs.test_route6_set_cache_in_lan, &packet);
            assert!(lookup_rt6_cache_value(maps, LAN_CACHE, local, remote).is_none());
        };
        check_no_entry();
        let target = WanRouteTarget::link(
            0,
            RouteTargetInfo::dummy(0, "", std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
        );
        crate::maps::route::seed_flow_targets_v6(&skel.maps.rt6_flow_target_map, 0, &[(target, 1)]);
        check_no_entry();
    });
}

#[test]
fn issue_252_dns_answer_selectively_invalidates_v4_and_v6_l1_l2_preserving_unrelated_and_wan_pin() {
    use std::net::{IpAddr, Ipv6Addr};
    use std::sync::Arc;

    use etherparse::PacketBuilder;
    use landscape_common::domain::flow::{
        DnsResultSink, FlowMarkInfo, config::FlowBalanceMode, trace::FlowVerdictRequest,
    };
    use zerocopy::IntoBytes;

    use crate::LandscapeMapPath;
    use crate::dns_result_sink::EbpfDnsResultSink;
    use crate::maps::route::{
        cache::{RouteCache, WAN_CACHE},
        seed_flow_targets_v4_with_mode, seed_flow_targets_v6_with_mode, trace_flow_verdict,
    };
    use crate::maps::{Route4CacheValue, Route6CacheValue};
    use crate::skel::tc_lan_ingress_route::{TcLanIngressRouteSkel, TcLanIngressRouteSkelBuilder};
    use crate::tests::{
        TestSkb,
        helper::map::{WAN_IFINDEX, seed_flow_match_mac},
    };

    const RET_SHOT: i32 = 2;
    const RET_REDIRECT: i32 = 7;
    const LOOPBACK_IFINDEX: u32 = 1;
    const WAN1_IFINDEX: u32 = 11;
    const WAN2_IFINDEX: u32 = 12;
    const WAN1_CHAIN: u16 = 101;
    const WAN2_CHAIN: u16 = 102;
    const MARK_REDIRECT_5: u32 = 0x0305;
    const MARK_DROP: u32 = 0x0200;
    const SRC_MAC_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0a];
    const SRC_MAC_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0b];
    const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

    let build_v4_tcp =
        |src_mac: [u8; 6], src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16| -> Vec<u8> {
            let builder = PacketBuilder::ethernet2(src_mac, DST_MAC)
                .ipv4(src.octets(), dst.octets(), 64)
                .tcp(sport, dport, 0x1020_3040, 4096);
            let payload = [0xaa_u8; 8];
            let mut pkt = Vec::with_capacity(builder.size(payload.len()));
            builder.write(&mut pkt, &payload).unwrap();
            pkt
        };
    let build_v6_tcp =
        |src_mac: [u8; 6], src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16| -> Vec<u8> {
            let builder = PacketBuilder::ethernet2(src_mac, DST_MAC)
                .ipv6(src.octets(), dst.octets(), 64)
                .tcp(sport, dport, 0x1020_3040, 4096);
            let payload = [0xaa_u8; 8];
            let mut pkt = Vec::with_capacity(builder.size(payload.len()));
            builder.write(&mut pkt, &payload).unwrap();
            pkt
        };
    let run_v4 = |skel: &TcLanIngressRouteSkel<'_>, pkt: &[u8]| -> (i32, u16) {
        let mut out = vec![0u8; pkt.len()];
        let mut ctx_in = TestSkb {
            ifindex: LOOPBACK_IFINDEX,
            ingress_ifindex: WAN_IFINDEX,
            ..Default::default()
        };
        let mut ctx_out = TestSkb::default();
        let ret = skel
            .progs
            .tc_route4_lan_ingress
            .test_run(ProgramInput {
                data_in: Some(pkt),
                data_out: Some(&mut out),
                context_in: Some(ctx_in.as_mut_bytes()),
                context_out: Some(ctx_out.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap()
            .return_value as i32;
        (ret, (ctx_out.cb[1] >> 16) as u16)
    };
    let run_v6 = |skel: &TcLanIngressRouteSkel<'_>, pkt: &[u8]| -> (i32, u16) {
        let mut out = vec![0u8; pkt.len()];
        let mut ctx_in = TestSkb {
            ifindex: LOOPBACK_IFINDEX,
            ingress_ifindex: WAN_IFINDEX,
            ..Default::default()
        };
        let mut ctx_out = TestSkb::default();
        let ret = skel
            .progs
            .tc_route6_lan_ingress
            .test_run(ProgramInput {
                data_in: Some(pkt),
                data_out: Some(&mut out),
                context_in: Some(ctx_in.as_mut_bytes()),
                context_out: Some(ctx_out.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap()
            .return_value as i32;
        (ret, (ctx_out.cb[1] >> 16) as u16)
    };

    let pin = isolated_pin_root("issue-252-dns-selective-inval");
    let paths = Arc::new(LandscapeMapPath::from_root(&pin));
    let route_cache = Arc::new(RouteCache::new().unwrap());

    let mut builder = TcLanIngressRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut obj).unwrap();
    route_cache
        .reuse_maps(&mut open_skel.maps.rt_cache_ctrl_map, &mut open_skel.maps.rt_cache_arena)
        .unwrap();
    let skel = open_skel.load().unwrap();

    // Flow 0 (DstIp -> L1) routes via WAN1; Flow 5 (FiveTuple -> L2) routes via WAN2;
    // Flow 6 (FiveTuple -> L2) routes via WAN1 so we can also exercise stale L2 invalidation.
    let mut wan1_v4 =
        RouteTargetInfo::dummy(WAN1_IFINDEX, "wan1", IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    wan1_v4.gateway_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    let mut wan2_v4 =
        RouteTargetInfo::dummy(WAN2_IFINDEX, "wan2", IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    wan2_v4.gateway_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));

    let mut wan1_v6 =
        RouteTargetInfo::dummy(WAN1_IFINDEX, "wan1", IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    wan1_v6.gateway_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1));
    let mut wan2_v6 =
        RouteTargetInfo::dummy(WAN2_IFINDEX, "wan2", IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    wan2_v6.gateway_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 2));

    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        0,
        FlowBalanceMode::DstIp,
        &[(WanRouteTarget::link(WAN1_CHAIN, wan1_v4.clone()), 1)],
    );
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &[(WanRouteTarget::link(WAN2_CHAIN, wan2_v4), 1)],
    );
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        6,
        FlowBalanceMode::FiveTuple,
        &[(WanRouteTarget::link(WAN1_CHAIN, wan1_v4), 1)],
    );

    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        0,
        FlowBalanceMode::DstIp,
        &[(WanRouteTarget::link(WAN1_CHAIN, wan1_v6.clone()), 1)],
    );
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &[(WanRouteTarget::link(WAN2_CHAIN, wan2_v6), 1)],
    );
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        6,
        FlowBalanceMode::FiveTuple,
        &[(WanRouteTarget::link(WAN1_CHAIN, wan1_v6), 1)],
    );

    // Client A stays on default Flow 0 (DstIp -> L1); Client B maps via MAC to Flow 6 (FiveTuple -> L2).
    let client_a_v4 = Ipv4Addr::new(192, 168, 1, 10);
    let client_b_v4 = Ipv4Addr::new(192, 168, 1, 20);
    let client_a_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10);
    let client_b_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x20);
    seed_flow_match_mac(&skel.maps.flow_match_map, SRC_MAC_B, 6);

    let fake_v4 = Ipv4Addr::new(198, 18, 1, 2);
    let keep_v4 = Ipv4Addr::new(198, 18, 1, 9);
    let fake_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0xfeed, 0, 0, 0, 0, 2);
    let keep_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0xfeed, 0, 0, 0, 0, 9);

    // 1. Pre-DNS packets seed stale default KeepGoing verdicts in BOTH L1 (Flow 0) and L2 (Flow 6),
    //    plus unrelated destination entries in L1 and L2.
    assert_eq!(
        run_v4(&skel, &build_v4_tcp(SRC_MAC_A, client_a_v4, fake_v4, 40001, 443)),
        (RET_REDIRECT, WAN1_CHAIN)
    );
    assert_eq!(
        run_v4(&skel, &build_v4_tcp(SRC_MAC_B, client_b_v4, fake_v4, 40002, 443)),
        (RET_REDIRECT, WAN1_CHAIN)
    );
    assert_eq!(
        run_v4(&skel, &build_v4_tcp(SRC_MAC_A, client_a_v4, keep_v4, 40003, 443)),
        (RET_REDIRECT, WAN1_CHAIN)
    );
    assert_eq!(
        run_v4(&skel, &build_v4_tcp(SRC_MAC_B, client_b_v4, keep_v4, 40004, 443)),
        (RET_REDIRECT, WAN1_CHAIN)
    );

    assert_eq!(
        run_v6(&skel, &build_v6_tcp(SRC_MAC_A, client_a_v6, fake_v6, 40001, 443)),
        (RET_REDIRECT, WAN1_CHAIN)
    );
    assert_eq!(
        run_v6(&skel, &build_v6_tcp(SRC_MAC_B, client_b_v6, fake_v6, 40002, 443)),
        (RET_REDIRECT, WAN1_CHAIN)
    );
    assert_eq!(
        run_v6(&skel, &build_v6_tcp(SRC_MAC_A, client_a_v6, keep_v6, 40003, 443)),
        (RET_REDIRECT, WAN1_CHAIN)
    );
    assert_eq!(
        run_v6(&skel, &build_v6_tcp(SRC_MAC_B, client_b_v6, keep_v6, 40004, 443)),
        (RET_REDIRECT, WAN1_CHAIN)
    );

    // Seed WAN_PIN entries on the exact same remote IPs (must NEVER be evicted).
    route_cache.put_v4_l2(
        WAN_CACHE,
        client_a_v4,
        fake_v4,
        8080,
        55000,
        6,
        Route4CacheValue {
            ifindex: WAN2_IFINDEX,
            link_chain_id: WAN2_CHAIN,
            ..Default::default()
        },
    );
    route_cache.put_v6_l2(
        WAN_CACHE,
        client_a_v6,
        fake_v6,
        8080,
        55000,
        6,
        Route6CacheValue {
            ifindex: WAN2_IFINDEX,
            link_chain_id: WAN2_CHAIN,
            ..Default::default()
        },
    );

    assert!(route_cache.lookup_v4(Some(LAN_CACHE), client_a_v4, fake_v4).is_some());
    assert!(
        route_cache.lookup_v4_l2(Some(LAN_CACHE), client_b_v4, fake_v4, 40002, 443, 6).is_some()
    );
    assert!(route_cache.lookup_v6(Some(LAN_CACHE), client_a_v6, fake_v6).is_some());
    assert!(
        route_cache.lookup_v6_l2(Some(LAN_CACHE), client_b_v6, fake_v6, 40002, 443, 6).is_some()
    );

    // 2. DNS answers arrive for Flow 0 and Flow 6 redirecting fake_v4 / fake_v6 to Flow 5 (WAN2).
    let sink = EbpfDnsResultSink::new(paths.clone(), route_cache.clone());
    let marks = vec![
        FlowMarkInfo {
            ip: IpAddr::V4(fake_v4),
            mark: MARK_REDIRECT_5,
            priority: 100,
            qos: 0,
        },
        FlowMarkInfo {
            ip: IpAddr::V6(fake_v6),
            mark: MARK_REDIRECT_5,
            priority: 100,
            qos: 0,
        },
    ];
    sink.record_dns_answer(0, marks.clone());
    sink.record_dns_answer(6, marks.clone());

    // Stale L1 & L2 LAN entries for fake_v4 / fake_v6 are gone immediately; trace is consistent.
    assert!(route_cache.lookup_v4(Some(LAN_CACHE), client_a_v4, fake_v4).is_none());
    assert!(
        route_cache.lookup_v4_l2(Some(LAN_CACHE), client_b_v4, fake_v4, 40002, 443, 6).is_none()
    );
    assert!(route_cache.lookup_v6(Some(LAN_CACHE), client_a_v6, fake_v6).is_none());
    assert!(
        route_cache.lookup_v6_l2(Some(LAN_CACHE), client_b_v6, fake_v6, 40002, 443, 6).is_none()
    );

    let trace = trace_flow_verdict(
        &paths,
        &route_cache,
        FlowVerdictRequest {
            flow_id: 0,
            src_ipv4: Some(client_a_v4),
            src_ipv6: Some(client_a_v6),
            dst_ips: vec![IpAddr::V4(fake_v4), IpAddr::V6(fake_v6)],
            l4_proto: None,
            src_port: None,
            dst_port: None,
        },
    );
    assert!(trace.verdicts.iter().all(|v| !v.has_cache && v.cache_consistent));

    // Unrelated L1/L2 entries and same-remote WAN_PIN entries MUST survive untouched.
    assert!(route_cache.lookup_v4(Some(LAN_CACHE), client_a_v4, keep_v4).is_some());
    assert!(
        route_cache.lookup_v4_l2(Some(LAN_CACHE), client_b_v4, keep_v4, 40004, 443, 6).is_some()
    );
    assert!(route_cache.lookup_v6(Some(LAN_CACHE), client_a_v6, keep_v6).is_some());
    assert!(
        route_cache.lookup_v6_l2(Some(LAN_CACHE), client_b_v6, keep_v6, 40004, 443, 6).is_some()
    );
    assert_eq!(
        route_cache
            .lookup_v4_l2(Some(WAN_CACHE), client_a_v4, fake_v4, 8080, 55000, 6)
            .unwrap()
            .ifindex,
        WAN2_IFINDEX
    );
    assert_eq!(
        route_cache
            .lookup_v6_l2(Some(WAN_CACHE), client_a_v6, fake_v6, 8080, 55000, 6)
            .unwrap()
            .ifindex,
        WAN2_IFINDEX
    );

    // 3. Retrying packets immediately observe the new Redirect(5) -> WAN2 verdict via BPF.
    assert_eq!(
        run_v4(&skel, &build_v4_tcp(SRC_MAC_A, client_a_v4, fake_v4, 40001, 443)),
        (RET_REDIRECT, WAN2_CHAIN)
    );
    assert_eq!(
        run_v4(&skel, &build_v4_tcp(SRC_MAC_B, client_b_v4, fake_v4, 40002, 443)),
        (RET_REDIRECT, WAN2_CHAIN)
    );
    assert_eq!(
        run_v6(&skel, &build_v6_tcp(SRC_MAC_A, client_a_v6, fake_v6, 40001, 443)),
        (RET_REDIRECT, WAN2_CHAIN)
    );
    assert_eq!(
        run_v6(&skel, &build_v6_tcp(SRC_MAC_B, client_b_v6, fake_v6, 40002, 443)),
        (RET_REDIRECT, WAN2_CHAIN)
    );

    // Flow 5 is FiveTuple, so the new verdicts were cached in L2 with MARK_REDIRECT_5.
    assert_eq!(
        route_cache
            .lookup_v4_l2(Some(LAN_CACHE), client_a_v4, fake_v4, 40001, 443, 6)
            .unwrap()
            .mark_value,
        MARK_REDIRECT_5
    );
    assert_eq!(
        route_cache
            .lookup_v6_l2(Some(LAN_CACHE), client_a_v6, fake_v6, 40001, 443, 6)
            .unwrap()
            .mark_value,
        MARK_REDIRECT_5
    );

    // 4. Re-recording identical marks is a no-op and preserves the newly cached L2 verdicts.
    sink.record_dns_answer(0, marks);
    assert!(
        route_cache.lookup_v4_l2(Some(LAN_CACHE), client_a_v4, fake_v4, 40001, 443, 6).is_some()
    );
    assert!(
        route_cache.lookup_v6_l2(Some(LAN_CACHE), client_a_v6, fake_v6, 40001, 443, 6).is_some()
    );

    // 5. Updating mark from Redirect(5) to Drop invalidates the L2 verdicts and immediately drops.
    sink.record_dns_answer(
        0,
        vec![
            FlowMarkInfo {
                ip: IpAddr::V4(fake_v4),
                mark: MARK_DROP,
                priority: 100,
                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V6(fake_v6),
                mark: MARK_DROP,
                priority: 100,
                qos: 0,
            },
        ],
    );
    assert_eq!(
        run_v4(&skel, &build_v4_tcp(SRC_MAC_A, client_a_v4, fake_v4, 40001, 443)).0,
        RET_SHOT
    );
    assert_eq!(
        run_v6(&skel, &build_v6_tcp(SRC_MAC_A, client_a_v6, fake_v6, 40001, 443)).0,
        RET_SHOT
    );
    // Unrelated entries and WAN_PIN still intact after mark mutation.
    assert!(route_cache.lookup_v4(Some(LAN_CACHE), client_a_v4, keep_v4).is_some());
    assert!(
        route_cache.lookup_v4_l2(Some(WAN_CACHE), client_a_v4, fake_v4, 8080, 55000, 6).is_some()
    );
    assert!(
        route_cache.lookup_v6_l2(Some(WAN_CACHE), client_a_v6, fake_v6, 8080, 55000, 6).is_some()
    );
}

#[test]
fn issue_252_refresh_dns_marks_invalidates_stale_lan_verdict_and_preserves_wan_pin() {
    use std::net::Ipv6Addr;
    use std::sync::Arc;

    use landscape_common::domain::flow::DnsResultSink;

    use crate::LandscapeMapPath;
    use crate::dns_result_sink::EbpfDnsResultSink;
    use crate::maps::route::cache::{RouteCache, WAN_CACHE};
    use crate::maps::{Route4CacheValue, Route6CacheValue};

    let pin = isolated_pin_root("issue-252-refresh-dns-marks");
    let paths = Arc::new(LandscapeMapPath::from_root(&pin));
    crate::maps::flow_dns::init_flow4_dns_map(&paths.flow4_dns_map).unwrap();
    crate::maps::flow_dns::init_flow6_dns_map(&paths.flow6_dns_map).unwrap();

    let route_cache = Arc::new(RouteCache::new().unwrap());
    let sink = EbpfDnsResultSink::new(paths, route_cache.clone());

    let src4 = Ipv4Addr::new(192, 168, 1, 10);
    let dst4 = Ipv4Addr::new(198, 18, 2, 2);
    let src6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10);
    let dst6 = Ipv6Addr::new(0x2001, 0xdb8, 0xfeed, 0, 0, 0, 0, 0x20);

    route_cache.put_v4(
        LAN_CACHE,
        src4,
        dst4,
        Route4CacheValue {
            ifindex: 11,
            mark_value: 0x0305,
            ..Default::default()
        },
    );
    route_cache.put_v4_l2(
        WAN_CACHE,
        src4,
        dst4,
        8080,
        55000,
        6,
        Route4CacheValue {
            ifindex: 12,
            link_chain_id: 7,
            ..Default::default()
        },
    );
    route_cache.put_v6_l2(
        LAN_CACHE,
        src6,
        dst6,
        40001,
        443,
        6,
        Route6CacheValue {
            ifindex: 11,
            mark_value: 0x0305,
            ..Default::default()
        },
    );
    route_cache.put_v6_l2(
        WAN_CACHE,
        src6,
        dst6,
        8080,
        55000,
        6,
        Route6CacheValue {
            ifindex: 12,
            link_chain_id: 8,
            ..Default::default()
        },
    );

    // Whole-map replacement drops marks without calling rebuild_route_cache explicitly.
    sink.refresh_dns_marks(0, Vec::new());

    assert!(route_cache.lookup_v4(Some(LAN_CACHE), src4, dst4).is_none());
    assert!(route_cache.lookup_v6_l2(Some(LAN_CACHE), src6, dst6, 40001, 443, 6).is_none());
    assert_eq!(
        route_cache.lookup_v4_l2(Some(WAN_CACHE), src4, dst4, 8080, 55000, 6).unwrap().ifindex,
        12
    );
    assert_eq!(
        route_cache.lookup_v6_l2(Some(WAN_CACHE), src6, dst6, 8080, 55000, 6).unwrap().ifindex,
        12
    );
}

#[test]
fn p1_316_02_stale_epoch_writeback_is_aborted_for_v4_and_v6() {
    use std::net::{IpAddr, Ipv6Addr};
    use std::sync::Arc;
    use zerocopy::IntoBytes;

    use crate::maps::route::cache::RouteCache;
    use crate::tests::TestSkb;

    let pin_root = isolated_pin_root("p1-316-02-stale-epoch");
    let route_cache = Arc::new(RouteCache::new().unwrap());
    let mut builder = TestRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
    let mut obj = MaybeUninit::uninit();
    let mut open = builder.open(&mut obj).unwrap();
    route_cache
        .reuse_maps(&mut open.maps.rt_cache_ctrl_map, &mut open.maps.rt_cache_arena)
        .unwrap();
    let skel = open.load().unwrap();

    let src4 = Ipv4Addr::new(192, 168, 1, 10);
    let dst4 = Ipv4Addr::new(10, 0, 0, 20);
    let (src6, dst6) = (local_addr(), remote_addr());
    let pkt4 = simple_ipv4_tcp(src4, dst4);
    let pkt6 = simple_ipv6_tcp_syn(src6, dst6);

    let t4 = WanRouteTarget::link(
        5,
        RouteTargetInfo::dummy(11, "wan1", IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    );
    let t6 = WanRouteTarget::link(
        5,
        RouteTargetInfo::dummy(11, "wan1", IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    );
    crate::maps::route::seed_flow_targets_v4(&skel.maps.rt4_flow_target_map, 0, &[(t4, 1)]);
    crate::maps::route::seed_flow_targets_v6(&skel.maps.rt6_flow_target_map, 0, &[(t6, 1)]);

    let run_checked = |prog: &ProgramMut<'_>, pkt: &[u8], lan_gen: u32, rule_seq: u32, qos: u32| {
        let mut ctx = TestSkb {
            priority: qos,
            cb: [lan_gen, rule_seq, 0, 0, 0],
            ..Default::default()
        };
        let res = prog
            .test_run(ProgramInput {
                data_in: Some(pkt),
                context_in: Some(ctx.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.return_value, 0);
    };

    // Snapshot epoch (active lan_gen = 1, rule_seq = 0), then bump lan_gen via full invalidation.
    let (gen0, seq0) = route_cache.lan_epoch_for_test();
    route_cache.invalidate_lan();

    // Stale writeback carrying Voice=4 from gen0 MUST be aborted!
    run_checked(&skel.progs.test_route4_set_cache_in_lan_checked, &pkt4, gen0, seq0, 4);
    run_checked(&skel.progs.test_route6_set_cache_in_lan_checked, &pkt6, gen0, seq0, 4);
    assert!(route_cache.lookup_v4(Some(LAN_CACHE), src4, dst4).is_none());
    assert!(route_cache.lookup_v6(Some(LAN_CACHE), src6, dst6).is_none());

    // Snapshot fresh epoch, then trigger selective DNS invalidation (bumps rule_seq ONLY!).
    let (gen1, seq1) = route_cache.lan_epoch_for_test();
    let _ = route_cache.invalidate_lan_for_remote_ips(&[IpAddr::V4(dst4), IpAddr::V6(dst6)]);
    let (gen2, seq2) = route_cache.lan_epoch_for_test();
    assert_eq!(gen1, gen2, "selective invalidation must preserve global lan_gen");
    assert_ne!(seq1, seq2, "selective invalidation must bump lan_rule_seq");

    // Stale writeback from (gen1, seq1) MUST ALSO be aborted even though lan_gen matched!
    run_checked(&skel.progs.test_route4_set_cache_in_lan_checked, &pkt4, gen1, seq1, 4);
    run_checked(&skel.progs.test_route6_set_cache_in_lan_checked, &pkt6, gen1, seq1, 4);
    assert!(route_cache.lookup_v4(Some(LAN_CACHE), src4, dst4).is_none());
    assert!(route_cache.lookup_v6(Some(LAN_CACHE), src6, dst6).is_none());

    // Matching (gen2, seq2) with new Bulk=1 writes cleanly!
    run_checked(&skel.progs.test_route4_set_cache_in_lan_checked, &pkt4, gen2, seq2, 1);
    run_checked(&skel.progs.test_route6_set_cache_in_lan_checked, &pkt6, gen2, seq2, 1);
    assert_eq!(route_cache.lookup_v4(Some(LAN_CACHE), src4, dst4).unwrap().qos, 1);
    assert_eq!(route_cache.lookup_v6(Some(LAN_CACHE), src6, dst6).unwrap().qos, 1);

    // Deterministic mid-scan interleaved writeback test (P1-316-02):
    // Snapshot (gen3, seq3) BEFORE selective invalidation begins, then execute
    // real BPF checked writebacks INSIDE the mid-scan hook (right after V4_L1
    // has ALREADY been scanned and cleared, before V4_L2/V6 finish). Because
    // `lan_rule_seq` is bumped BEFORE scanning any bucket, both interleaved
    // stale writebacks MUST abort instead of repopulating the scanned bucket!
    let (gen3, seq3) = route_cache.lan_epoch_for_test();
    let invalidated = route_cache.invalidate_lan_for_remote_ips_with_mid_scan_hook(
        &[IpAddr::V4(dst4), IpAddr::V6(dst6)],
        || {
            // V4_L1 has already been cleared; simulate a racing cold path that
            // evaluated old rules under (gen3, seq3) trying to write back QoS=4.
            assert!(route_cache.lookup_v4(Some(LAN_CACHE), src4, dst4).is_none());
            run_checked(&skel.progs.test_route4_set_cache_in_lan_checked, &pkt4, gen3, seq3, 4);
            run_checked(&skel.progs.test_route6_set_cache_in_lan_checked, &pkt6, gen3, seq3, 4);
        },
    );
    assert_eq!(invalidated, 2, "both pre-existing V4 and V6 entries must be cleared");
    assert!(
        route_cache.lookup_v4(Some(LAN_CACHE), src4, dst4).is_none(),
        "mid-scan stale V4 writeback into already-scanned bucket must be aborted"
    );
    assert!(
        route_cache.lookup_v6(Some(LAN_CACHE), src6, dst6).is_none(),
        "mid-scan stale V6 writeback must be aborted"
    );

    let (gen4, seq4) = route_cache.lan_epoch_for_test();
    assert_eq!(gen4, gen3);
    assert_eq!(seq4, seq3 + 1);
    run_checked(&skel.progs.test_route4_set_cache_in_lan_checked, &pkt4, gen4, seq4, 2);
    assert_eq!(route_cache.lookup_v4(Some(LAN_CACHE), src4, dst4).unwrap().qos, 2);
}
