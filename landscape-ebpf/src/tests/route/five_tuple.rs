//! End-to-end BPF tests for `FlowBalanceMode` (`DstIp` vs `FiveTuple`),
//! Arena `L2` 5-tuple route caching, unified `0xFF` `L2` mapping for portless
//! L3 protocols, `WAN_PIN` coexistence, and IPv4/IPv6 fragment port tracking
//! (`frag4_cache_lan` / `frag6_cache_lan`) across `tc_lan_route`,
//! `tc_wan_egress_route`, and `xdp_lan_route`.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use etherparse::{IpFragOffset, IpHeaders, IpNumber, Ipv4Extensions, Ipv4Header, PacketBuilder};
use landscape_common::{
    domain::flow::{
        config::FlowBalanceMode,
        ip_mark::{IpConfig, IpMarkInfo},
        mark::FlowMark,
    },
    route::{RouteTargetInfo, WanRouteTarget},
};
use libbpf_rs::{
    MapCore, ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::{
    maps::{
        Route4CacheValue, Route6CacheValue,
        flow_wanip::{create_inner_flow_match_map_v4, create_inner_flow_match_map_v6},
        route::{seed_flow_targets_v4_with_mode, seed_flow_targets_v6_with_mode},
    },
    skel::{
        tc_lan_route::{TcLanRouteSkel, TcLanRouteSkelBuilder},
        tc_wan_egress_route::{TcWanEgressRouteSkel, TcWanEgressRouteSkelBuilder},
        xdp_lan_route::XdpLanRouteSkelBuilder,
    },
    tests::{
        TestSkb,
        helper::map::{
            LAN_CACHE, WAN_CACHE, WAN_IFINDEX, create_route4_cache_inner_map,
            create_route6_cache_inner_map, lookup_rt4_cache_l2_value, lookup_rt4_cache_value,
            lookup_rt6_cache_l2_value, lookup_rt6_cache_value, put_rt4_cache_entry,
            put_rt4_cache_l2_entry, put_rt6_cache_entry, put_rt6_cache_l2_entry,
        },
        isolated_pin_root,
    },
};

const RET_SHOT: i32 = 2;
const RET_REDIRECT: i32 = 7;
const XDP_DROP: u32 = 1;
const XDP_PASS: u32 = 2;

const LOOPBACK_IFINDEX: u32 = 1;
const WAN1_IFINDEX: u32 = 11;
const WAN2_IFINDEX: u32 = 12;
const WAN1_CHAIN: u16 = 101;
const WAN2_CHAIN: u16 = 102;
const FLOW_REDIRECT_MARK: u32 = 0x0305; // action REDIRECT, flow_id 5
const FLOW_DROP_MARK: u32 = 0x0200; // action DROP

const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

const V4_SRC: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
const V4_DST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
const V6_SRC: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10);
const V6_DST: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x20);

#[repr(C)]
#[derive(IntoBytes, FromBytes, Immutable, Default)]
struct XdpMd {
    data: u32,
    data_end: u32,
    data_meta: u32,
    ingress_ifindex: u32,
    rx_queue_index: u32,
    egress_ifindex: u32,
}

// ── Packet Builders ──────────────────────────────────────────────────────────

fn ipv4_tcp_ports(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv4(src.octets(), dst.octets(), 64)
        .tcp(sport, dport, 0x1020_3040, 4096);
    let payload = [0xaa_u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn ipv6_tcp_ports(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv6(src.octets(), dst.octets(), 64)
        .tcp(sport, dport, 0x1020_3040, 4096);
    let payload = [0xaa_u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn ipv4_udp_frag_first(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ip_id: u16,
    sport: u16,
    dport: u16,
) -> Vec<u8> {
    let payload = [0x55_u8; 16]; // 8B UDP + 16B = 24B (3 * 8B fragment units)
    let mut ipv4 = Ipv4Header::new(0, 64, IpNumber::UDP, src.octets(), dst.octets()).unwrap();
    ipv4.identification = ip_id;
    ipv4.more_fragments = true;
    ipv4.fragment_offset = IpFragOffset::try_new(0).unwrap();

    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ip(IpHeaders::Ipv4(ipv4, Ipv4Extensions::default()))
        .udp(sport, dport);
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn ipv4_udp_frag_nonfirst(src: Ipv4Addr, dst: Ipv4Addr, ip_id: u16) -> Vec<u8> {
    let frag_payload = [0x77_u8; 16];
    let mut ipv4 = Ipv4Header::new(0, 64, IpNumber::UDP, src.octets(), dst.octets()).unwrap();
    ipv4.identification = ip_id;
    ipv4.more_fragments = false;
    ipv4.fragment_offset = IpFragOffset::try_new(3).unwrap(); // 24-byte offset, no L4 header
    ipv4.set_payload_len(frag_payload.len()).unwrap();
    ipv4.header_checksum = ipv4.calc_header_checksum();

    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ip(IpHeaders::Ipv4(ipv4, Ipv4Extensions::default()));
    let mut pkt = Vec::with_capacity(builder.size(frag_payload.len()));
    builder.write(&mut pkt, IpNumber::UDP, &frag_payload).unwrap();
    pkt
}

fn ipv6_udp_frag_first(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    frag_id: u32,
    sport: u16,
    dport: u16,
) -> Vec<u8> {
    let payload = [0x55_u8; 16];
    let udp_len = (8 + payload.len()) as u16;
    let ip6_payload_len = 8 + udp_len; // 8B frag hdr + UDP

    let mut pkt = Vec::with_capacity(14 + 40 + ip6_payload_len as usize);
    pkt.extend_from_slice(&DST_MAC);
    pkt.extend_from_slice(&SRC_MAC);
    pkt.extend_from_slice(&0x86dd_u16.to_be_bytes());
    // IPv6 header
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&ip6_payload_len.to_be_bytes());
    pkt.push(44); // Next Header = IPv6 Fragment
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    // Fragment header: nexthdr=UDP(17), reserved=0, off=0 | M=1, id=frag_id
    pkt.push(17);
    pkt.push(0);
    pkt.extend_from_slice(&0x0001_u16.to_be_bytes());
    pkt.extend_from_slice(&frag_id.to_be_bytes());
    // UDP header + payload
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0x1234_u16.to_be_bytes());
    pkt.extend_from_slice(&payload);
    pkt
}

fn ipv6_udp_frag_nonfirst(src: Ipv6Addr, dst: Ipv6Addr, frag_id: u32) -> Vec<u8> {
    let frag_payload = [0x77_u8; 16];
    let ip6_payload_len = (8 + frag_payload.len()) as u16;

    let mut pkt = Vec::with_capacity(14 + 40 + ip6_payload_len as usize);
    pkt.extend_from_slice(&DST_MAC);
    pkt.extend_from_slice(&SRC_MAC);
    pkt.extend_from_slice(&0x86dd_u16.to_be_bytes());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&ip6_payload_len.to_be_bytes());
    pkt.push(44); // Next Header = IPv6 Fragment
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    // Fragment header: nexthdr=UDP(17), reserved=0, off=3 (24B) | M=0
    pkt.push(17);
    pkt.push(0);
    pkt.extend_from_slice(&(3_u16 << 3).to_be_bytes());
    pkt.extend_from_slice(&frag_id.to_be_bytes());
    pkt.extend_from_slice(&frag_payload);
    pkt
}

fn ipv4_gre_pkt(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    ipv4_l3_proto_pkt(src, dst, IpNumber::GRE)
}

fn ipv4_l3_proto_pkt(src: Ipv4Addr, dst: Ipv4Addr, proto: IpNumber) -> Vec<u8> {
    let payload = [0u8; 16];
    let mut ipv4 = Ipv4Header::new(0, 64, proto, src.octets(), dst.octets()).unwrap();
    ipv4.set_payload_len(payload.len()).unwrap();
    ipv4.header_checksum = ipv4.calc_header_checksum();
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ip(IpHeaders::Ipv4(ipv4, Ipv4Extensions::default()));
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, proto, &payload).unwrap();
    pkt
}

fn ipv4_gre_frag_nonfirst(src: Ipv4Addr, dst: Ipv4Addr, ip_id: u16) -> Vec<u8> {
    let payload = [0x66_u8; 16];
    let mut ipv4 = Ipv4Header::new(0, 64, IpNumber::GRE, src.octets(), dst.octets()).unwrap();
    ipv4.identification = ip_id;
    ipv4.more_fragments = false;
    ipv4.fragment_offset = IpFragOffset::try_new(2).unwrap();
    ipv4.set_payload_len(payload.len()).unwrap();
    ipv4.header_checksum = ipv4.calc_header_checksum();
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ip(IpHeaders::Ipv4(ipv4, Ipv4Extensions::default()));
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, IpNumber::GRE, &payload).unwrap();
    pkt
}

fn ipv6_gre_pkt(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    ipv6_l3_proto_pkt(src, dst, 47)
}

fn ipv6_l3_proto_pkt(src: Ipv6Addr, dst: Ipv6Addr, nexthdr: u8) -> Vec<u8> {
    let payload = [0u8; 16];
    let mut pkt = Vec::with_capacity(14 + 40 + payload.len());
    pkt.extend_from_slice(&DST_MAC);
    pkt.extend_from_slice(&SRC_MAC);
    pkt.extend_from_slice(&0x86dd_u16.to_be_bytes());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt.push(nexthdr);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&payload);
    pkt
}

fn ipv6_gre_frag_nonfirst(src: Ipv6Addr, dst: Ipv6Addr, frag_id: u32) -> Vec<u8> {
    let payload = [0x66_u8; 16];
    let ip6_payload_len = (8 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(14 + 40 + ip6_payload_len as usize);
    pkt.extend_from_slice(&DST_MAC);
    pkt.extend_from_slice(&SRC_MAC);
    pkt.extend_from_slice(&0x86dd_u16.to_be_bytes());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&ip6_payload_len.to_be_bytes());
    pkt.push(44); // Fragment Header
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.push(47); // frag_next = GRE
    pkt.push(0);
    pkt.extend_from_slice(&(2_u16 << 3).to_be_bytes());
    pkt.extend_from_slice(&frag_id.to_be_bytes());
    pkt.extend_from_slice(&payload);
    pkt
}

// ── Seeding & Execution Helpers ──────────────────────────────────────────────

fn two_v4_targets() -> [(WanRouteTarget, u32); 2] {
    let mut info1 = RouteTargetInfo::dummy(WAN1_IFINDEX, "wan1", IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    info1.gateway_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    let mut info2 = RouteTargetInfo::dummy(WAN2_IFINDEX, "wan2", IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    info2.gateway_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
    [(WanRouteTarget::link(WAN1_CHAIN, info1), 1), (WanRouteTarget::link(WAN2_CHAIN, info2), 1)]
}

fn two_v6_targets() -> [(WanRouteTarget, u32); 2] {
    let mut info1 = RouteTargetInfo::dummy(WAN1_IFINDEX, "wan1", IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    info1.gateway_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1));
    let mut info2 = RouteTargetInfo::dummy(WAN2_IFINDEX, "wan2", IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    info2.gateway_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 2));
    [(WanRouteTarget::link(WAN1_CHAIN, info1), 1), (WanRouteTarget::link(WAN2_CHAIN, info2), 1)]
}

fn seed_v4_flow_rule<T: MapCore>(flow4_ip_map: &T, dst: Ipv4Addr, mark: u32) {
    let rules = vec![IpMarkInfo {
        mark: FlowMark::from(mark as u16),
        cidr: IpConfig { ip: IpAddr::V4(dst), prefix: 32 },
        priority: 100,
        qos: 0,
    }];
    create_inner_flow_match_map_v4(flow4_ip_map, 0, &rules).unwrap();
}

fn seed_v6_flow_rule<T: MapCore>(flow6_ip_map: &T, dst: Ipv6Addr, mark: u32) {
    let rules = vec![IpMarkInfo {
        mark: FlowMark::from(mark as u16),
        cidr: IpConfig { ip: IpAddr::V6(dst), prefix: 128 },
        priority: 100,
        qos: 0,
    }];
    create_inner_flow_match_map_v6(flow6_ip_map, 0, &rules).unwrap();
}

fn run_tc_lan_v4(skel: &TcLanRouteSkel<'_>, pkt: &[u8]) -> (i32, u16) {
    let mut out = vec![0u8; pkt.len()];
    let mut ctx_in = TestSkb::lan_worker(LOOPBACK_IFINDEX, WAN_IFINDEX);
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
}

fn run_tc_lan_v6(skel: &TcLanRouteSkel<'_>, pkt: &[u8]) -> (i32, u16) {
    let mut out = vec![0u8; pkt.len()];
    let mut ctx_in = TestSkb::lan_worker(LOOPBACK_IFINDEX, WAN_IFINDEX);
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
}

fn run_tc_wan_egress_v4(skel: &TcWanEgressRouteSkel<'_>, pkt: &[u8]) -> (i32, u16) {
    let mut out = vec![0u8; pkt.len()];
    let mut ctx_in = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 0,
        ..Default::default()
    };
    let mut ctx_out = TestSkb::default();
    let ret = skel
        .progs
        .tc_route4_wan_egress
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
}

fn run_tc_wan_egress_v6(skel: &TcWanEgressRouteSkel<'_>, pkt: &[u8]) -> (i32, u16) {
    let mut out = vec![0u8; pkt.len()];
    let mut ctx_in = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 0,
        ..Default::default()
    };
    let mut ctx_out = TestSkb::default();
    let ret = skel
        .progs
        .tc_route6_wan_egress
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
}

// ── 1. TC LAN Ingress: DstIp (L1) vs FiveTuple (L2) & Warm Pinning ──────────

#[test]
fn tc_lan_ingress_v4_dst_ip_vs_five_tuple_and_l2_pinning() {
    // Part A: DstIp mode -> all source ports hash daddr only and cache in L1.
    let pin_a = isolated_pin_root("ft-tc-lan4-dstip");
    let mut b_a = TcLanRouteSkelBuilder::default();
    b_a.object_builder_mut().pin_root_path(&pin_a).unwrap();
    let mut obj_a = std::mem::MaybeUninit::uninit();
    let skel_a = b_a.open(&mut obj_a).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel_a.maps, LAN_CACHE);

    seed_v4_flow_rule(&skel_a.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v4_with_mode(
        &skel_a.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::DstIp,
        &two_v4_targets(),
    );

    let mut dst_ip_chains = HashSet::new();
    for sport in 20000..20016 {
        let (ret, chain) = run_tc_lan_v4(&skel_a, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(ret, RET_REDIRECT);
        dst_ip_chains.insert(chain);
        assert!(
            lookup_rt4_cache_l2_value(&skel_a.maps, V4_SRC, V4_DST, sport, 443, 6).is_none(),
            "DstIp mode must never populate L2"
        );
    }
    assert_eq!(dst_ip_chains.len(), 1, "DstIp mode must pick one WAN for all ports to same daddr");
    assert!(
        lookup_rt4_cache_value(&skel_a.maps, LAN_CACHE, V4_SRC, V4_DST).is_some(),
        "DstIp mode must populate L1"
    );

    // Part B: FiveTuple mode -> distinct source ports spread across WAN1 & WAN2 and cache in L2.
    let pin_b = isolated_pin_root("ft-tc-lan4-5t");
    let mut b_b = TcLanRouteSkelBuilder::default();
    b_b.object_builder_mut().pin_root_path(&pin_b).unwrap();
    let mut obj_b = std::mem::MaybeUninit::uninit();
    let skel_b = b_b.open(&mut obj_b).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel_b.maps, LAN_CACHE);

    seed_v4_flow_rule(&skel_b.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v4_with_mode(
        &skel_b.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v4_targets(),
    );

    let mut chosen = Vec::new();
    let mut seen_chains = HashSet::new();
    for sport in 30000..30032 {
        let (ret, chain) = run_tc_lan_v4(&skel_b, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(ret, RET_REDIRECT);
        assert!(chain == WAN1_CHAIN || chain == WAN2_CHAIN);
        seen_chains.insert(chain);
        chosen.push((sport, chain));

        let l2 = lookup_rt4_cache_l2_value(&skel_b.maps, V4_SRC, V4_DST, sport, 443, 6)
            .expect("FiveTuple TCP flow must populate L2");
        assert_eq!(l2.link_chain_id, chain);
    }
    assert_eq!(seen_chains.len(), 2, "32 source ports must hit both equal-weight WAN targets");
    assert!(
        lookup_rt4_cache_value(&skel_b.maps, LAN_CACHE, V4_SRC, V4_DST).is_none(),
        "FiveTuple TCP flows must not pollute L1"
    );

    // Replace flow rule with DROP and empty target bank: warm 5-tuples stay pinned via L2!
    seed_v4_flow_rule(&skel_b.maps.flow4_ip_map, V4_DST, FLOW_DROP_MARK);
    seed_flow_targets_v4_with_mode(
        &skel_b.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &[],
    );
    for (sport, expected_chain) in chosen {
        let (ret, chain) = run_tc_lan_v4(&skel_b, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(ret, RET_REDIRECT);
        assert_eq!(chain, expected_chain, "warm L2 cache must keep each 5-tuple pinned");
    }
}

#[test]
fn tc_lan_ingress_v6_dst_ip_vs_five_tuple_and_l2_pinning() {
    let pin_a = isolated_pin_root("ft-tc-lan6-dstip");
    let mut b_a = TcLanRouteSkelBuilder::default();
    b_a.object_builder_mut().pin_root_path(&pin_a).unwrap();
    let mut obj_a = std::mem::MaybeUninit::uninit();
    let skel_a = b_a.open(&mut obj_a).unwrap().load().unwrap();
    create_route6_cache_inner_map(&skel_a.maps, LAN_CACHE);

    seed_v6_flow_rule(&skel_a.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &skel_a.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::DstIp,
        &two_v6_targets(),
    );

    let mut dst_ip_chains = HashSet::new();
    for sport in 20000..20016 {
        let (ret, chain) = run_tc_lan_v6(&skel_a, &ipv6_tcp_ports(V6_SRC, V6_DST, sport, 443));
        assert_eq!(ret, RET_REDIRECT);
        dst_ip_chains.insert(chain);
        assert!(lookup_rt6_cache_l2_value(&skel_a.maps, V6_SRC, V6_DST, sport, 443, 6).is_none());
    }
    assert_eq!(dst_ip_chains.len(), 1);
    assert!(lookup_rt6_cache_value(&skel_a.maps, LAN_CACHE, V6_SRC, V6_DST).is_some());

    let pin_b = isolated_pin_root("ft-tc-lan6-5t");
    let mut b_b = TcLanRouteSkelBuilder::default();
    b_b.object_builder_mut().pin_root_path(&pin_b).unwrap();
    let mut obj_b = std::mem::MaybeUninit::uninit();
    let skel_b = b_b.open(&mut obj_b).unwrap().load().unwrap();
    create_route6_cache_inner_map(&skel_b.maps, LAN_CACHE);

    seed_v6_flow_rule(&skel_b.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &skel_b.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v6_targets(),
    );

    let mut chosen = Vec::new();
    let mut seen_chains = HashSet::new();
    for sport in 31000..31032 {
        let (ret, chain) = run_tc_lan_v6(&skel_b, &ipv6_tcp_ports(V6_SRC, V6_DST, sport, 443));
        assert_eq!(ret, RET_REDIRECT);
        seen_chains.insert(chain);
        chosen.push((sport, chain));
        let l2 = lookup_rt6_cache_l2_value(&skel_b.maps, V6_SRC, V6_DST, sport, 443, 6)
            .expect("FiveTuple v6 TCP flow must populate L2");
        assert_eq!(l2.link_chain_id, chain);
    }
    assert_eq!(seen_chains.len(), 2, "32 v6 source ports must hit both equal-weight WAN targets");
    assert!(lookup_rt6_cache_value(&skel_b.maps, LAN_CACHE, V6_SRC, V6_DST).is_none());

    seed_v6_flow_rule(&skel_b.maps.flow6_ip_map, V6_DST, FLOW_DROP_MARK);
    seed_flow_targets_v6_with_mode(
        &skel_b.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &[],
    );
    for (sport, expected_chain) in chosen {
        let (ret, chain) = run_tc_lan_v6(&skel_b, &ipv6_tcp_ports(V6_SRC, V6_DST, sport, 443));
        assert_eq!(ret, RET_REDIRECT);
        assert_eq!(chain, expected_chain);
    }
}

// ── 2. TC LAN Ingress: IPv4 & IPv6 Fragment Tracking & Out-of-Order Drop ────

#[test]
fn tc_lan_ingress_v4_fragments_in_order_and_out_of_order() {
    let pin = isolated_pin_root("ft-tc-lan4-frag");
    let mut builder = TcLanRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let skel = builder.open(&mut obj).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel.maps, LAN_CACHE);

    seed_v4_flow_rule(&skel.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v4_targets(),
    );

    // Out-of-order non-first fragment before Fragment 1 -> DROP in FiveTuple mode.
    let (ooo_ret, _) = run_tc_lan_v4(&skel, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x9999));
    assert_eq!(ooo_ret, RET_SHOT, "out-of-order non-first fragment must drop in FiveTuple mode");

    // In-order Fragment 1 -> redirects, writes L2 AND stores ports in frag4_cache_lan.
    let (f1_ret, f1_chain) =
        run_tc_lan_v4(&skel, &ipv4_udp_frag_first(V4_SRC, V4_DST, 0x4242, 40001, 9000));
    assert_eq!(f1_ret, RET_REDIRECT);
    assert!(lookup_rt4_cache_l2_value(&skel.maps, V4_SRC, V4_DST, 40001, 9000, 17).is_some());

    // Clear target bank and set DROP rule so Fragment 2 can ONLY succeed if frag4_cache_lan
    // recovers (40001, 9000, UDP) and hits L2!
    seed_v4_flow_rule(&skel.maps.flow4_ip_map, V4_DST, FLOW_DROP_MARK);
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &[],
    );

    let (f2_ret, f2_chain) = run_tc_lan_v4(&skel, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x4242));
    assert_eq!(f2_ret, RET_REDIRECT, "in-order non-first fragment must recover ports & hit L2");
    assert_eq!(f2_chain, f1_chain);

    // In DstIp mode, an untracked non-first fragment still forwards via 2-tuple.
    seed_v4_flow_rule(&skel.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::DstIp,
        &two_v4_targets(),
    );
    let (dstip_ooo_ret, _) = run_tc_lan_v4(&skel, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x7777));
    assert_eq!(dstip_ooo_ret, RET_REDIRECT, "DstIp mode ignores missing fragment ports");
}

#[test]
fn tc_lan_tagged_v6_fragment_offsets_before_and_after_redirect() {
    use crate::chain::{tc_lan_member::load_tc_lan_member, tc_lan_route::TcLanMemberRoutes};
    use landscape_common::domain::lan::route::dataplane::{LanMemberConfig, LanMemberContext};
    let pin = isolated_pin_root("ft-tc-lan6-tagged-frag");
    let mut builder = TcLanRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let skel = builder.open(&mut obj).unwrap().load().unwrap();
    create_route6_cache_inner_map(&skel.maps, LAN_CACHE);
    let routes = TcLanMemberRoutes::from_workers(&skel).unwrap();
    let mut config = LanMemberConfig::default();
    config.tagged[0] = Some(LanMemberContext {
        svi_ifindex: 90,
        lan_vid: 10,
        gateway_mac: DST_MAC.into(),
    });
    let mut member_obj = std::mem::MaybeUninit::uninit();
    let member = load_tc_lan_member(&mut member_obj, &config, &routes).unwrap();
    let run = |mut frame: Vec<u8>| {
        frame.splice(12..12, [0x81, 0, 0, 10]);
        member
            .progs
            .tc_lan_member
            .test_run(ProgramInput { data_in: Some(&frame), ..Default::default() })
            .unwrap()
            .return_value as i32
    };
    seed_v6_flow_rule(&skel.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v6_targets(),
    );
    // The second first fragment takes the cache path with a fresh fragment ID.
    for id in [1, 2] {
        assert_eq!(run(ipv6_udp_frag_first(V6_SRC, V6_DST, id, 40002, 9000)), RET_REDIRECT);
        seed_flow_targets_v6_with_mode(
            &skel.maps.rt6_flow_target_map,
            5,
            FlowBalanceMode::FiveTuple,
            &[],
        );
        assert_eq!(run(ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, id)), RET_REDIRECT);
    }
}

#[test]
fn tc_lan_ingress_v6_fragments_in_order_and_out_of_order() {
    let pin = isolated_pin_root("ft-tc-lan6-frag");
    let mut builder = TcLanRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let skel = builder.open(&mut obj).unwrap().load().unwrap();
    create_route6_cache_inner_map(&skel.maps, LAN_CACHE);

    seed_v6_flow_rule(&skel.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v6_targets(),
    );

    let (ooo_ret, _) = run_tc_lan_v6(&skel, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0xdead_beef));
    assert_eq!(ooo_ret, RET_SHOT, "out-of-order v6 non-first fragment must drop in FiveTuple");

    let (f1_ret, f1_chain) =
        run_tc_lan_v6(&skel, &ipv6_udp_frag_first(V6_SRC, V6_DST, 0x1122_3344, 40002, 9000));
    assert_eq!(f1_ret, RET_REDIRECT);
    assert!(lookup_rt6_cache_l2_value(&skel.maps, V6_SRC, V6_DST, 40002, 9000, 17).is_some());

    seed_v6_flow_rule(&skel.maps.flow6_ip_map, V6_DST, FLOW_DROP_MARK);
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &[],
    );

    let (f2_ret, f2_chain) =
        run_tc_lan_v6(&skel, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0x1122_3344));
    assert_eq!(f2_ret, RET_REDIRECT, "in-order v6 non-first fragment must recover ports & hit L2");
    assert_eq!(f2_chain, f1_chain);

    seed_v6_flow_rule(&skel.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::DstIp,
        &two_v6_targets(),
    );
    let (dstip_ooo_ret, _) =
        run_tc_lan_v6(&skel, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0x5566_7788));
    assert_eq!(dstip_ooo_ret, RET_REDIRECT, "DstIp mode forwards untracked v6 fragments");
}

// ── 3. Portless L3 Unified 0xFF L2 Mapping & WAN_PIN Coexistence ────────────

#[test]
fn tc_lan_ingress_portless_protocols_map_to_0xff_in_l2_without_pinning_5tuple() {
    const ROUTE_L4_PROTO_PORTLESS: u8 = 0xff;

    let pin = isolated_pin_root("ft-tc-lan-gre");
    let mut builder = TcLanRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let skel = builder.open(&mut obj).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel.maps, LAN_CACHE);

    seed_v4_flow_rule(&skel.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v4_targets(),
    );
    seed_v6_flow_rule(&skel.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v6_targets(),
    );

    // GRE (47), ESP (50), and fragmented GRE all share (saddr, daddr, 0, 0, 0xFF) in L2
    // without touching L1!
    let (ret_gre4, chain_gre4) = run_tc_lan_v4(&skel, &ipv4_gre_pkt(V4_SRC, V4_DST));
    assert_eq!(ret_gre4, RET_REDIRECT);
    let (ret_esp4, chain_esp4) =
        run_tc_lan_v4(&skel, &ipv4_l3_proto_pkt(V4_SRC, V4_DST, IpNumber(50)));
    assert_eq!(ret_esp4, RET_REDIRECT);
    assert_eq!(chain_esp4, chain_gre4, "GRE & ESP on same IP pair share unified 0xFF WAN exit");
    let (ret_gref4, chain_gref4) =
        run_tc_lan_v4(&skel, &ipv4_gre_frag_nonfirst(V4_SRC, V4_DST, 0x2222));
    assert_eq!(ret_gref4, RET_REDIRECT);
    assert_eq!(chain_gref4, chain_gre4);

    assert!(
        lookup_rt4_cache_value(&skel.maps, LAN_CACHE, V4_SRC, V4_DST).is_none(),
        "portless protocols in FiveTuple mode must NEVER write to L1"
    );
    let l2_v4 =
        lookup_rt4_cache_l2_value(&skel.maps, V4_SRC, V4_DST, 0, 0, ROUTE_L4_PROTO_PORTLESS)
            .expect("portless IPv4 protocols must write (0, 0, 0xFF) into L2");
    assert_eq!(l2_v4.link_chain_id, chain_gre4);

    // Subsequent TCP 5-tuple flows between the EXACT SAME (V4_SRC, V4_DST) must NOT be pinned!
    let mut tcp4_chains = HashSet::new();
    for sport in 34000..34032 {
        let (r, c) = run_tc_lan_v4(&skel, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(r, RET_REDIRECT);
        tcp4_chains.insert(c);
    }
    assert_eq!(
        tcp4_chains.len(),
        2,
        "portless traffic must not pin subsequent TCP 5-tuple flows to one WAN"
    );

    // Exact IPv6 check: GRE (47) + ESP (50) + fragmented GRE + subsequent TCP 5-tuple spread.
    let (ret_gre6, chain_gre6) = run_tc_lan_v6(&skel, &ipv6_gre_pkt(V6_SRC, V6_DST));
    assert_eq!(ret_gre6, RET_REDIRECT);
    let (ret_esp6, chain_esp6) = run_tc_lan_v6(&skel, &ipv6_l3_proto_pkt(V6_SRC, V6_DST, 50));
    assert_eq!(ret_esp6, RET_REDIRECT);
    assert_eq!(chain_esp6, chain_gre6);
    let (ret_gref6, chain_gref6) =
        run_tc_lan_v6(&skel, &ipv6_gre_frag_nonfirst(V6_SRC, V6_DST, 0x3333_4444));
    assert_eq!(ret_gref6, RET_REDIRECT);
    assert_eq!(chain_gref6, chain_gre6);

    assert!(
        lookup_rt6_cache_value(&skel.maps, LAN_CACHE, V6_SRC, V6_DST).is_none(),
        "portless IPv6 protocols in FiveTuple mode must NEVER write to L1"
    );
    let l2_v6 =
        lookup_rt6_cache_l2_value(&skel.maps, V6_SRC, V6_DST, 0, 0, ROUTE_L4_PROTO_PORTLESS)
            .expect("portless IPv6 protocols must write (0, 0, 0xFF) into L2");
    assert_eq!(l2_v6.link_chain_id, chain_gre6);

    let mut tcp6_chains = HashSet::new();
    for sport in 35000..35032 {
        let (r, c) = run_tc_lan_v6(&skel, &ipv6_tcp_ports(V6_SRC, V6_DST, sport, 443));
        assert_eq!(r, RET_REDIRECT);
        tcp6_chains.insert(c);
    }
    assert_eq!(
        tcp6_chains.len(),
        2,
        "portless IPv6 traffic must not pin subsequent TCP 5-tuple flows to one WAN"
    );
}

#[test]
fn tc_lan_ingress_wan_pin_l2_steers_reply_without_pinning_other_5tuples() {
    let pin = isolated_pin_root("ft-tc-lan-wanpin");
    let mut builder = TcLanRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let skel = builder.open(&mut obj).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel.maps, LAN_CACHE);

    seed_v4_flow_rule(&skel.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v4_targets(),
    );
    seed_v6_flow_rule(&skel.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v6_targets(),
    );

    // 1. Even if DstIp L1 cache has a competing outbound entry (V4_SRC, V4_DST) -> WAN1_CHAIN,
    //    an L2 5-tuple WAN_PIN for (V4_SRC:8080 <-> V4_DST:60000, TCP) takes priority and
    //    steers that exact reply out WAN chain 144.
    put_rt4_cache_entry(
        &skel.maps,
        LAN_CACHE,
        V4_SRC,
        V4_DST,
        Route4CacheValue {
            ifindex: WAN1_IFINDEX,
            link_chain_id: WAN1_CHAIN,
            ..Default::default()
        },
    );
    put_rt4_cache_l2_entry(
        &skel.maps,
        WAN_CACHE,
        V4_SRC,
        V4_DST,
        8080,
        60000,
        6,
        Route4CacheValue {
            ifindex: 44,
            link_chain_id: 144,
            ..Default::default()
        },
    );
    let (ret4_pin, chain4_pin) = run_tc_lan_v4(&skel, &ipv4_tcp_ports(V4_SRC, V4_DST, 8080, 60000));
    assert_eq!(ret4_pin, RET_REDIRECT);
    assert_eq!(chain4_pin, 144, "L2 5-tuple WAN_PIN must take priority over L1 DstIp cache");

    // 2. Clear L1 DstIp entry: with L2 WAN_PIN still active on (8080, 60000), 32 brand-new
    //    outbound 5-tuple TCP connections to V4_DST:443 must NOT be pinned to chain 144!
    let pin2 = isolated_pin_root("ft-tc-lan-wanpin-nopollute");
    let mut builder2 = TcLanRouteSkelBuilder::default();
    builder2.object_builder_mut().pin_root_path(&pin2).unwrap();
    let mut obj2 = std::mem::MaybeUninit::uninit();
    let skel2 = builder2.open(&mut obj2).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel2.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel2.maps, LAN_CACHE);

    seed_v4_flow_rule(&skel2.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v4_with_mode(
        &skel2.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v4_targets(),
    );
    seed_v6_flow_rule(&skel2.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &skel2.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v6_targets(),
    );

    put_rt4_cache_l2_entry(
        &skel2.maps,
        WAN_CACHE,
        V4_SRC,
        V4_DST,
        8080,
        60000,
        6,
        Route4CacheValue {
            ifindex: 44,
            link_chain_id: 144,
            ..Default::default()
        },
    );
    put_rt6_cache_l2_entry(
        &skel2.maps,
        WAN_CACHE,
        V6_SRC,
        V6_DST,
        8080,
        60000,
        6,
        Route6CacheValue {
            ifindex: 44,
            link_chain_id: 144,
            ..Default::default()
        },
    );
    assert_eq!(
        run_tc_lan_v4(&skel2, &ipv4_tcp_ports(V4_SRC, V4_DST, 8080, 60000)),
        (RET_REDIRECT, 144)
    );
    assert_eq!(
        run_tc_lan_v6(&skel2, &ipv6_tcp_ports(V6_SRC, V6_DST, 8080, 60000)),
        (RET_REDIRECT, 144)
    );

    let mut new_v4_chains = HashSet::new();
    let mut new_v6_chains = HashSet::new();
    for sport in 50000..50032 {
        let (r4, c4) = run_tc_lan_v4(&skel2, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(r4, RET_REDIRECT);
        assert_ne!(c4, 144, "unrelated outbound 5-tuple must not be pinned by L2 WAN_PIN");
        new_v4_chains.insert(c4);

        let (r6, c6) = run_tc_lan_v6(&skel2, &ipv6_tcp_ports(V6_SRC, V6_DST, sport, 443));
        assert_eq!(r6, RET_REDIRECT);
        assert_ne!(c6, 144, "unrelated v6 outbound 5-tuple must not be pinned by L2 WAN_PIN");
        new_v6_chains.insert(c6);
    }
    assert_eq!(new_v4_chains.len(), 2, "new v4 5-tuple flows still balance across WAN1 & WAN2");
    assert_eq!(new_v6_chains.len(), 2, "new v6 5-tuple flows still balance across WAN1 & WAN2");

    // Also verify v6 L2 WAN_PIN priority over v6 DstIp L1 cache on `skel`.
    put_rt6_cache_entry(
        &skel.maps,
        LAN_CACHE,
        V6_SRC,
        V6_DST,
        Route6CacheValue {
            ifindex: WAN1_IFINDEX,
            link_chain_id: WAN1_CHAIN,
            ..Default::default()
        },
    );
    put_rt6_cache_l2_entry(
        &skel.maps,
        WAN_CACHE,
        V6_SRC,
        V6_DST,
        8080,
        60000,
        6,
        Route6CacheValue {
            ifindex: 44,
            link_chain_id: 144,
            ..Default::default()
        },
    );
    assert_eq!(
        run_tc_lan_v6(&skel, &ipv6_tcp_ports(V6_SRC, V6_DST, 8080, 60000)),
        (RET_REDIRECT, 144)
    );
}

// ── 4. TC WAN Egress: IPv4 & IPv6 FiveTuple + Fragment Cache ────────────────

#[test]
fn tc_wan_egress_v4_and_v6_five_tuple_and_fragments() {
    let pin = isolated_pin_root("ft-tc-wan-eg");
    let mut builder = TcWanEgressRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let skel = builder.open(&mut obj).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel.maps, LAN_CACHE);

    seed_v4_flow_rule(&skel.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v4_targets(),
    );
    seed_v6_flow_rule(&skel.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v6_targets(),
    );

    // Portless GRE on WAN egress maps to (0, 0, 0xFF) in L2 without writing L1 or pinning TCP.
    let (eg_gre4_ret, eg_gre4_chain) = run_tc_wan_egress_v4(&skel, &ipv4_gre_pkt(V4_SRC, V4_DST));
    assert_eq!(eg_gre4_ret, RET_REDIRECT);
    assert_eq!(
        lookup_rt4_cache_l2_value(&skel.maps, V4_SRC, V4_DST, 0, 0, 0xff).unwrap().link_chain_id,
        eg_gre4_chain
    );
    let (eg_gre6_ret, eg_gre6_chain) = run_tc_wan_egress_v6(&skel, &ipv6_gre_pkt(V6_SRC, V6_DST));
    assert_eq!(eg_gre6_ret, RET_REDIRECT);
    assert_eq!(
        lookup_rt6_cache_l2_value(&skel.maps, V6_SRC, V6_DST, 0, 0, 0xff).unwrap().link_chain_id,
        eg_gre6_chain
    );

    let mut v4_chains = HashSet::new();
    let mut v6_chains = HashSet::new();
    for sport in 32000..32032 {
        let (r4, c4) = run_tc_wan_egress_v4(&skel, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(r4, RET_REDIRECT);
        v4_chains.insert(c4);
        assert!(lookup_rt4_cache_l2_value(&skel.maps, V4_SRC, V4_DST, sport, 443, 6).is_some());

        let (r6, c6) = run_tc_wan_egress_v6(&skel, &ipv6_tcp_ports(V6_SRC, V6_DST, sport, 443));
        assert_eq!(r6, RET_REDIRECT);
        v6_chains.insert(c6);
        assert!(lookup_rt6_cache_l2_value(&skel.maps, V6_SRC, V6_DST, sport, 443, 6).is_some());
    }
    assert_eq!(v4_chains.len(), 2, "WAN egress v4 FiveTuple must balance across both WANs");
    assert_eq!(v6_chains.len(), 2, "WAN egress v6 FiveTuple must balance across both WANs");
    assert!(lookup_rt4_cache_value(&skel.maps, LAN_CACHE, V4_SRC, V4_DST).is_none());
    assert!(lookup_rt6_cache_value(&skel.maps, LAN_CACHE, V6_SRC, V6_DST).is_none());

    // Out-of-order fragments drop; in-order Fragment 1 -> Fragment 2 forwards via frag cache + L2.
    assert_eq!(
        run_tc_wan_egress_v4(&skel, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0xaaaa)).0,
        RET_SHOT
    );
    assert_eq!(
        run_tc_wan_egress_v6(&skel, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0xbbbb_cccc)).0,
        RET_SHOT
    );

    let (f1_v4_ret, f1_v4_chain) =
        run_tc_wan_egress_v4(&skel, &ipv4_udp_frag_first(V4_SRC, V4_DST, 0x5151, 41001, 9001));
    assert_eq!(f1_v4_ret, RET_REDIRECT);
    let (f1_v6_ret, f1_v6_chain) =
        run_tc_wan_egress_v6(&skel, &ipv6_udp_frag_first(V6_SRC, V6_DST, 0x6161_7171, 41002, 9001));
    assert_eq!(f1_v6_ret, RET_REDIRECT);

    // Clear target banks so Fragment 2 must hit L2 via recovered fragment ports.
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &[],
    );
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &[],
    );

    let (f2_v4_ret, f2_v4_chain) =
        run_tc_wan_egress_v4(&skel, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x5151));
    assert_eq!(f2_v4_ret, RET_REDIRECT);
    assert_eq!(f2_v4_chain, f1_v4_chain);

    let (f2_v6_ret, f2_v6_chain) =
        run_tc_wan_egress_v6(&skel, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0x6161_7171));
    assert_eq!(f2_v6_ret, RET_REDIRECT);
    assert_eq!(f2_v6_chain, f1_v6_chain);
}

// ── 5. XDP LAN Route: IPv4 & IPv6 FiveTuple + Fragment Cache ────────────────

#[test]
fn xdp_lan_route_v4_and_v6_five_tuple_and_fragments() {
    let share_pin = isolated_pin_root("ft-xdp-lan");
    let maps = crate::tests::init_shared_maps_for_test(&share_pin);

    let mut lr_b = XdpLanRouteSkelBuilder::default();
    lr_b.object_builder_mut().pin_root_path(&share_pin).unwrap();
    let mut lr_obj = std::mem::MaybeUninit::uninit();
    let mut lr_open = lr_b.open(&mut lr_obj).unwrap();
    maps.reuse_route_cache(&mut lr_open.maps.rt_cache_ctrl_map, &mut lr_open.maps.rt_cache_arena);
    let lr = lr_open.load().unwrap();

    seed_v4_flow_rule(&lr.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v4_with_mode(
        &maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v4_targets(),
    );
    seed_v6_flow_rule(&lr.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v6_targets(),
    );

    const XDP_HANDOFF_TC_REDIRECT_MAGIC: u32 = 0x4C445443;
    let run_xdp = |pkt: &[u8]| -> (u32, u16) {
        const META_SIZE: usize = 24; // sizeof(struct xdp_handoff_meta)
        let mut input = vec![0u8; META_SIZE + pkt.len()];
        input[META_SIZE..].copy_from_slice(pkt);
        let mut ctx = XdpMd {
            data: META_SIZE as u32,
            data_end: input.len() as u32,
            data_meta: 0,
            ingress_ifindex: 3,
            ..Default::default()
        };
        let mut ctx_out = XdpMd::default();
        let mut out = vec![0u8; input.len() + 64];
        let ret = lr
            .progs
            .lan_worker(pkt)
            .test_run(ProgramInput {
                data_in: Some(&input),
                data_out: Some(&mut out),
                context_in: Some(ctx.as_mut_bytes()),
                context_out: Some(ctx_out.as_mut_bytes()),
                ..Default::default()
            })
            .unwrap()
            .return_value;
        let chain = if ret == XDP_PASS && ctx_out.data >= META_SIZE as u32 {
            let magic = u32::from_ne_bytes(out[0..4].try_into().unwrap());
            assert_eq!(magic, XDP_HANDOFF_TC_REDIRECT_MAGIC);
            u16::from_ne_bytes(out[12..14].try_into().unwrap())
        } else {
            0
        };
        (ret, chain)
    };

    // Portless GRE over XDP maps to (0, 0, 0xFF) in L2 without writing L1 or pinning TCP below.
    let (xdp_gre4_ret, xdp_gre4_chain) = run_xdp(&ipv4_gre_pkt(V4_SRC, V4_DST));
    assert_eq!(xdp_gre4_ret, XDP_PASS);
    assert_eq!(
        lookup_rt4_cache_l2_value(&maps, V4_SRC, V4_DST, 0, 0, 0xff).unwrap().link_chain_id,
        xdp_gre4_chain
    );
    let (xdp_gre6_ret, xdp_gre6_chain) = run_xdp(&ipv6_gre_pkt(V6_SRC, V6_DST));
    assert_eq!(xdp_gre6_ret, XDP_PASS);
    assert_eq!(
        lookup_rt6_cache_l2_value(&maps, V6_SRC, V6_DST, 0, 0, 0xff).unwrap().link_chain_id,
        xdp_gre6_chain
    );

    let mut v4_chains = HashSet::new();
    let mut v6_chains = HashSet::new();
    for sport in 33000..33032 {
        let (r4, handoff_c4) = run_xdp(&ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(r4, XDP_PASS);
        let c4 = lookup_rt4_cache_l2_value(&maps, V4_SRC, V4_DST, sport, 443, 6)
            .expect("XDP v4 FiveTuple must populate L2")
            .link_chain_id;
        assert_eq!(handoff_c4, c4);
        v4_chains.insert(c4);

        let (r6, handoff_c6) = run_xdp(&ipv6_tcp_ports(V6_SRC, V6_DST, sport, 443));
        assert_eq!(r6, XDP_PASS);
        let c6 = lookup_rt6_cache_l2_value(&maps, V6_SRC, V6_DST, sport, 443, 6)
            .expect("XDP v6 FiveTuple must populate L2")
            .link_chain_id;
        assert_eq!(handoff_c6, c6);
        v6_chains.insert(c6);
    }
    assert_eq!(v4_chains.len(), 2, "XDP v4 FiveTuple must distribute across both WAN chains");
    assert_eq!(v6_chains.len(), 2, "XDP v6 FiveTuple must distribute across both WAN chains");
    assert!(lookup_rt4_cache_value(&maps, LAN_CACHE, V4_SRC, V4_DST).is_none());
    assert!(lookup_rt6_cache_value(&maps, LAN_CACHE, V6_SRC, V6_DST).is_none());

    // Out-of-order non-first fragments drop (XDP_DROP) in FiveTuple mode.
    assert_eq!(run_xdp(&ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0xcccc)).0, XDP_DROP);
    assert_eq!(run_xdp(&ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0xdddd_eeee)).0, XDP_DROP);

    // In-order Fragment 1 -> populates L2 & frag*_cache_lan; Fragment 2 -> recovers ports & hits L2!
    let (f1_r4, f1_c4) = run_xdp(&ipv4_udp_frag_first(V4_SRC, V4_DST, 0x8181, 42001, 9002));
    assert_eq!(f1_r4, XDP_PASS);
    let (f1_r6, f1_c6) = run_xdp(&ipv6_udp_frag_first(V6_SRC, V6_DST, 0x9191_a1a1, 42002, 9002));
    assert_eq!(f1_r6, XDP_PASS);

    seed_flow_targets_v4_with_mode(&maps.rt4_flow_target_map, 5, FlowBalanceMode::FiveTuple, &[]);
    seed_flow_targets_v6_with_mode(&maps.rt6_flow_target_map, 5, FlowBalanceMode::FiveTuple, &[]);

    let (f2_r4, f2_c4) = run_xdp(&ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x8181));
    assert_eq!(
        f2_r4, XDP_PASS,
        "XDP v4 Fragment 2 must recover ports from frag4_cache_lan and hit L2"
    );
    assert_eq!(f2_c4, f1_c4);

    let (f2_r6, f2_c6) = run_xdp(&ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0x9191_a1a1));
    assert_eq!(
        f2_r6, XDP_PASS,
        "XDP v6 Fragment 2 must recover ports from frag6_cache_lan and hit L2"
    );
    assert_eq!(f2_c6, f1_c6);
}

#[tokio::test]
async fn tc_lan_ingress_weight_swing_preserves_l2_pin_until_targets_change() {
    use landscape_common::route::dataplane::{
        FlowWanTargets, PublishOutcome, WanTargetBatch, WanTargetCandidate,
    };

    let pin = isolated_pin_root("ft-tc-lan-weight-pin");
    let paths = crate::LandscapeMapPath::from_root(&pin);
    let route_cache = crate::maps::route::cache::RouteCache::new().unwrap();
    let mut builder = TcLanRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut obj).unwrap();
    route_cache
        .reuse_maps(&mut open_skel.maps.rt_cache_ctrl_map, &mut open_skel.maps.rt_cache_arena)
        .unwrap();
    let skel = open_skel.load().unwrap();

    seed_v4_flow_rule(&skel.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);

    let targets = two_v4_targets();
    let make_batch = |w1: u32, w2: u32| {
        WanTargetBatch::new(
            vec![FlowWanTargets::with_mode(
                5,
                FlowBalanceMode::FiveTuple,
                vec![
                    WanTargetCandidate::from_target(&targets[0].0, w1),
                    WanTargetCandidate::from_target(&targets[1].0, w2),
                ],
            )],
            Vec::new(),
        )
    };

    // 1. Initial 1:1 publish reports TargetsChanged.
    let out_init =
        crate::maps::route::replace_wan_route_targets(&paths, &make_batch(1, 1)).await.unwrap();
    assert_eq!(out_init, PublishOutcome::TargetsChanged);

    let mut pinned_chains = Vec::with_capacity(32);
    let mut initial_set = HashSet::new();
    for sport in 36000..36032 {
        let (ret, chain) = run_tc_lan_v4(&skel, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(ret, RET_REDIRECT);
        initial_set.insert(chain);
        pinned_chains.push((sport, chain));
    }
    assert_eq!(initial_set.len(), 2, "1:1 weights must establish flows on both WAN1 and WAN2");

    // 2. Swing weights heavily to 1:1000 -> WeightsChanged (control plane skips lan_gen bump).
    let out_swing =
        crate::maps::route::replace_wan_route_targets(&paths, &make_batch(1, 1000)).await.unwrap();
    assert_eq!(out_swing, PublishOutcome::WeightsChanged);
    assert!(!out_swing.needs_cache_invalidation());

    // Every already-established L2 flow MUST stay pinned to its original WAN without resetting.
    for &(sport, orig_chain) in &pinned_chains {
        let (ret, chain) = run_tc_lan_v4(&skel, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(ret, RET_REDIRECT);
        assert_eq!(
            chain, orig_chain,
            "active 5-tuple sport={sport} must remain pinned across pure weight swing"
        );
    }

    // Meanwhile brand-new uncached 5-tuples immediately pick up the flipped 1:1000 zone.
    let mut wan2_new = 0usize;
    for sport in 37000..37032 {
        let (ret, chain) = run_tc_lan_v4(&skel, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(ret, RET_REDIRECT);
        if chain == WAN2_CHAIN {
            wan2_new += 1;
        }
    }
    assert!(wan2_new >= 28, "new flows must follow the new 1:1000 selector zone (got {wan2_new})");

    // 3. Drop WAN1 weight to 0 -> TargetsChanged -> control plane bumps lan_gen -> WAN1 flows fail over to WAN2.
    let out_drop =
        crate::maps::route::replace_wan_route_targets(&paths, &make_batch(0, 1)).await.unwrap();
    assert_eq!(out_drop, PublishOutcome::TargetsChanged);
    assert!(out_drop.needs_cache_invalidation());
    route_cache.invalidate_lan();

    for &(sport, _) in &pinned_chains {
        let (ret, chain) = run_tc_lan_v4(&skel, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(ret, RET_REDIRECT);
        assert_eq!(chain, WAN2_CHAIN, "after lan_gen bump, all flows must fail over to WAN2");
    }
}

#[test]
fn trace_flow_verdict_matches_dataplane_five_tuple_hash_lan_short_circuit_and_l2_cache() {
    use landscape_common::domain::flow::trace::{
        FlowVerdictRequest, LanRouteMatchKind, RouteCacheLayer,
    };
    use std::net::IpAddr;

    let pin = isolated_pin_root("ft-trace-full-pipeline");
    let paths = crate::LandscapeMapPath::from_root(&pin);
    let route_cache = crate::maps::route::cache::RouteCache::new().unwrap();
    let mut builder = TcLanRouteSkelBuilder::default();
    builder.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let mut open_skel = builder.open(&mut obj).unwrap();
    route_cache
        .reuse_maps(&mut open_skel.maps.rt_cache_ctrl_map, &mut open_skel.maps.rt_cache_arena)
        .unwrap();
    let skel = open_skel.load().unwrap();

    // Seed LAN /24 route (192.168.10.1/24 on ifindex 20) + Flow 5 FiveTuple rules.
    let lan_key = crate::maps::Route4LanKey {
        prefixlen: 24,
        addr: Ipv4Addr::new(192, 168, 10, 0).to_bits().to_be(),
    };
    let lan_val = crate::maps::Route4LanInfo {
        has_mac: true,
        mac_addr: [0x02, 0, 0, 0, 0, 1],
        route_type: 0, // ROUTE_TYPE_LAN
        ifindex: 20,
        addr: Ipv4Addr::new(192, 168, 10, 1).to_bits().to_be(),
        vid: 10,
        ..Default::default()
    };
    skel.maps
        .rt4_lan_map
        .update(lan_key.as_bytes(), lan_val.as_bytes(), libbpf_rs::MapFlags::ANY)
        .unwrap();

    seed_v4_flow_rule(&skel.maps.flow4_ip_map, V4_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v4_targets(),
    );
    seed_v6_flow_rule(&skel.maps.flow6_ip_map, V6_DST, FLOW_REDIRECT_MARK);
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::FiveTuple,
        &two_v6_targets(),
    );

    // 1. LAN / local short-circuit detection.
    let lan_res = crate::maps::route::trace_flow_verdict(
        &paths,
        &route_cache,
        FlowVerdictRequest {
            flow_id: 0,
            src_ipv4: Some(V4_SRC),
            src_ipv6: None,
            dst_ips: vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 10, 55)),
            ],
            l4_proto: None,
            src_port: None,
            dst_port: None,
        },
    );
    assert_eq!(lan_res.verdicts[0].lan_route.as_ref().unwrap().kind, LanRouteMatchKind::LocalHost);
    assert_eq!(lan_res.verdicts[1].lan_route.as_ref().unwrap().kind, LanRouteMatchKind::LanDirect);
    assert!(lan_res.verdicts[0].egress.is_none());

    // 2. Run 16 real TCP IPv4 + IPv6 flows through TC BPF and verify trace_flow_verdict's
    //    exact 5-tuple hash simulation & L2 cache lookup match the dataplane 100%.
    for sport in 44000..44016 {
        let (r4, bpf_chain4) = run_tc_lan_v4(&skel, &ipv4_tcp_ports(V4_SRC, V4_DST, sport, 443));
        assert_eq!(r4, RET_REDIRECT);
        let (r6, bpf_chain6) = run_tc_lan_v6(&skel, &ipv6_tcp_ports(V6_SRC, V6_DST, sport, 443));
        assert_eq!(r6, RET_REDIRECT);

        let exact = crate::maps::route::trace_flow_verdict(
            &paths,
            &route_cache,
            FlowVerdictRequest {
                flow_id: 0,
                src_ipv4: Some(V4_SRC),
                src_ipv6: Some(V6_SRC),
                dst_ips: vec![IpAddr::V4(V4_DST), IpAddr::V6(V6_DST)],
                l4_proto: Some(6),
                src_port: Some(sport),
                dst_port: Some(443),
            },
        );
        let v4_e = exact.verdicts[0].egress.as_ref().unwrap();
        assert_eq!(v4_e.target_flow_id, 5);
        assert_eq!(v4_e.balance_mode, FlowBalanceMode::FiveTuple);
        assert_eq!(v4_e.selected_target.as_ref().unwrap().link_chain_id, bpf_chain4);
        assert!(exact.verdicts[0].has_cache);
        assert!(exact.verdicts[0].cache_consistent);
        assert_eq!(exact.verdicts[0].cache.entries[0].layer, RouteCacheLayer::L2);
        assert_eq!(exact.verdicts[0].cache.entries[0].link_chain_id, bpf_chain4);

        let v6_e = exact.verdicts[1].egress.as_ref().unwrap();
        assert_eq!(v6_e.target_flow_id, 5);
        assert_eq!(v6_e.balance_mode, FlowBalanceMode::FiveTuple);
        assert_eq!(v6_e.selected_target.as_ref().unwrap().link_chain_id, bpf_chain6);
        assert!(exact.verdicts[1].has_cache);
        assert!(exact.verdicts[1].cache_consistent);
        assert_eq!(exact.verdicts[1].cache.entries[0].layer, RouteCacheLayer::L2);
        assert_eq!(exact.verdicts[1].cache.entries[0].link_chain_id, bpf_chain6);
    }

    // 3. IP-only query (l4_proto = None) aggregates all 16 active L2 entries without needing ports.
    let agg = crate::maps::route::trace_flow_verdict(
        &paths,
        &route_cache,
        FlowVerdictRequest {
            flow_id: 0,
            src_ipv4: Some(V4_SRC),
            src_ipv6: Some(V6_SRC),
            dst_ips: vec![IpAddr::V4(V4_DST), IpAddr::V6(V6_DST)],
            l4_proto: None,
            src_port: None,
            dst_port: None,
        },
    );
    assert!(agg.verdicts[0].has_cache);
    assert!(agg.verdicts[0].cache_consistent);
    assert_eq!(agg.verdicts[0].cache.total_entries, 16);
    assert!(agg.verdicts[0].egress.as_ref().unwrap().selected_target.is_none());
    assert_eq!(agg.verdicts[1].cache.total_entries, 16);
}
