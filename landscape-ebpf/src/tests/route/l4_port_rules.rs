//! End-to-end BPF tests for L4 protocol and destination port-range flow rules
//! (`flow_l4_rule_map`) adapted onto Arena `L2` caching
//! and eager L4/fragment extraction across `xdp_lan_route`,
//! `tc_lan_ingress_route`, and `tc_wan_egress_route`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use etherparse::{
    IcmpEchoHeader, Icmpv4Type, Icmpv6Type, IpFragOffset, IpHeaders, IpNumber, Ipv4Extensions,
    Ipv4Header, PacketBuilder,
};
use landscape_common::{
    domain::flow::{
        FlowMarkInfo,
        config::FlowBalanceMode,
        ip_mark::{IpConfig, IpMarkInfo, L4ProtoMatch, PortMarkInfo},
        mark::{FlowMark, FlowMarkAction},
        trace::{FlowVerdictRequest, FlowVerdictSource, RouteCacheLayer},
    },
    route::{RouteTargetInfo, WanRouteTarget},
};
use libbpf_rs::{
    MapCore, ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::{
    LandscapeMapPath,
    maps::{
        flow_dns::{create_flow_dns_inner_map_v4, create_flow_dns_inner_map_v6},
        flow_wanip::{
            create_inner_flow_match_map_v4, create_inner_flow_match_map_v6, set_dst_port_marks,
            set_flow_l4_rules_with_map,
        },
        route::{
            cache::RouteCache, seed_flow_targets_v4_with_mode, seed_flow_targets_v6_with_mode,
            trace_flow_verdict,
        },
    },
    skel::{
        tc_lan_ingress_route::{TcLanIngressRouteSkel, TcLanIngressRouteSkelBuilder},
        tc_wan_egress_route::{TcWanEgressRouteSkel, TcWanEgressRouteSkelBuilder},
        xdp_lan_route::{XdpLanRouteSkel, XdpLanRouteSkelBuilder},
    },
    tests::{
        TestSkb,
        helper::map::{
            LAN_CACHE, WAN_IFINDEX, create_route4_cache_inner_map, create_route6_cache_inner_map,
            lookup_rt4_cache_l2_value, lookup_rt4_cache_value, lookup_rt6_cache_l2_value,
            lookup_rt6_cache_value, seed_flow_match_mac,
        },
        init_shared_maps_for_test, isolated_pin_root,
    },
};

const RET_SHOT: i32 = 2;
const RET_REDIRECT: i32 = 7;
const XDP_DROP: u32 = 1;
const XDP_PASS: u32 = 2;
const XDP_HANDOFF_TC_REDIRECT_MAGIC: u32 = 0x4C44_5443;

const LOOPBACK_IFINDEX: u32 = 1;
const WAN1_IFINDEX: u32 = 11;
const WAN2_IFINDEX: u32 = 12;
const WAN3_IFINDEX: u32 = 13;
const WAN1_CHAIN: u16 = 101;
const WAN2_CHAIN: u16 = 102;
const WAN3_CHAIN: u16 = 103;

const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];

const V4_SRC: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 10);
const V4_DST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 44);
const V4_DST_B: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 45);
const V4_DST_C: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 46);
const V4_DST_D: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 47);

const V6_SRC: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10);
const V6_DST: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 4, 0, 0, 0, 0, 0x44);
const V6_DST_B: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 4, 0, 0, 0, 0, 0x45);
const V6_DST_C: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 4, 0, 0, 0, 0, 0x46);
const V6_DST_D: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 4, 0, 0, 0, 0, 0x47);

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

fn redirect_mark(flow_id: u8) -> FlowMark {
    FlowMark::new(FlowMarkAction::Redirect, flow_id, false)
}

fn drop_mark() -> FlowMark {
    FlowMark::new(FlowMarkAction::Drop, 0, false)
}

// ── Packet Builders ──────────────────────────────────────────────────────────

fn ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv4(src.octets(), dst.octets(), 64)
        .tcp(sport, dport, 0x1122_3344, 4096);
    let payload = [0xaa_u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv4(src.octets(), dst.octets(), 64)
        .udp(sport, dport);
    let payload = [0xbb_u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv6(src.octets(), dst.octets(), 64)
        .tcp(sport, dport, 0x1122_3344, 4096);
    let payload = [0xaa_u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv6(src.octets(), dst.octets(), 64)
        .udp(sport, dport);
    let payload = [0xbb_u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn ipv4_icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv4(src.octets(), dst.octets(), 64)
        .icmpv4(Icmpv4Type::EchoRequest(IcmpEchoHeader { id, seq }));
    let payload = [0xcc_u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn ipv6_icmpv6_echo(src: Ipv6Addr, dst: Ipv6Addr, id: u16, seq: u16) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv6(src.octets(), dst.octets(), 64)
        .icmpv6(Icmpv6Type::EchoRequest(IcmpEchoHeader { id, seq }));
    let payload = [0xcc_u8; 8];
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, &payload).unwrap();
    pkt
}

fn ipv4_gre(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let payload = [0u8; 16];
    let mut ipv4 = Ipv4Header::new(0, 64, IpNumber::GRE, src.octets(), dst.octets()).unwrap();
    ipv4.set_payload_len(payload.len()).unwrap();
    ipv4.header_checksum = ipv4.calc_header_checksum();
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ip(IpHeaders::Ipv4(ipv4, Ipv4Extensions::default()));
    let mut pkt = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut pkt, IpNumber::GRE, &payload).unwrap();
    pkt
}

fn ipv6_gre(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    let payload = [0u8; 16];
    let mut pkt = Vec::with_capacity(14 + 40 + payload.len());
    pkt.extend_from_slice(&DST_MAC);
    pkt.extend_from_slice(&SRC_MAC);
    pkt.extend_from_slice(&0x86dd_u16.to_be_bytes());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt.push(47); // GRE
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&payload);
    pkt
}

fn ipv4_udp_frag_first(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ip_id: u16,
    sport: u16,
    dport: u16,
) -> Vec<u8> {
    let payload = [0x55_u8; 16];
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
    ipv4.fragment_offset = IpFragOffset::try_new(3).unwrap();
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
    let ip6_payload_len = 8 + udp_len;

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
    pkt.push(17); // UDP
    pkt.push(0);
    pkt.extend_from_slice(&0x0001_u16.to_be_bytes());
    pkt.extend_from_slice(&frag_id.to_be_bytes());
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
    pkt.push(44);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.push(17);
    pkt.push(0);
    pkt.extend_from_slice(&(3_u16 << 3).to_be_bytes());
    pkt.extend_from_slice(&frag_id.to_be_bytes());
    pkt.extend_from_slice(&frag_payload);
    pkt
}

// ── Target Seeding & Execution Helpers ───────────────────────────────────────

fn single_v4_target(ifindex: u32, chain: u16, gw_last: u8) -> [(WanRouteTarget, u32); 1] {
    let mut info = RouteTargetInfo::dummy(ifindex, "wan", IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    info.gateway_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, gw_last));
    [(WanRouteTarget::link(chain, info), 1)]
}

fn single_v6_target(ifindex: u32, chain: u16, gw_last: u16) -> [(WanRouteTarget, u32); 1] {
    let mut info = RouteTargetInfo::dummy(ifindex, "wan", IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    info.gateway_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, gw_last));
    [(WanRouteTarget::link(chain, info), 1)]
}

fn seed_three_dst_ip_flows_v4<T: MapCore>(target_map: &T) {
    seed_flow_targets_v4_with_mode(
        target_map,
        0,
        FlowBalanceMode::DstIp,
        &single_v4_target(WAN1_IFINDEX, WAN1_CHAIN, 1),
    );
    seed_flow_targets_v4_with_mode(
        target_map,
        5,
        FlowBalanceMode::DstIp,
        &single_v4_target(WAN2_IFINDEX, WAN2_CHAIN, 2),
    );
    seed_flow_targets_v4_with_mode(
        target_map,
        6,
        FlowBalanceMode::DstIp,
        &single_v4_target(WAN3_IFINDEX, WAN3_CHAIN, 3),
    );
}

fn seed_three_dst_ip_flows_v6<T: MapCore>(target_map: &T) {
    seed_flow_targets_v6_with_mode(
        target_map,
        0,
        FlowBalanceMode::DstIp,
        &single_v6_target(WAN1_IFINDEX, WAN1_CHAIN, 1),
    );
    seed_flow_targets_v6_with_mode(
        target_map,
        5,
        FlowBalanceMode::DstIp,
        &single_v6_target(WAN2_IFINDEX, WAN2_CHAIN, 2),
    );
    seed_flow_targets_v6_with_mode(
        target_map,
        6,
        FlowBalanceMode::DstIp,
        &single_v6_target(WAN3_IFINDEX, WAN3_CHAIN, 3),
    );
}

fn run_xdp(lr: &XdpLanRouteSkel<'_>, pkt: &[u8]) -> (u32, u16) {
    const META_SIZE: usize = 24;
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
        .xdp_lan_route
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
}

fn run_tc_lan_v4(skel: &TcLanIngressRouteSkel<'_>, pkt: &[u8]) -> (i32, u16, u32) {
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
    (ret, (ctx_out.cb[1] >> 16) as u16, ctx_out.mark)
}

fn run_tc_lan_v6(skel: &TcLanIngressRouteSkel<'_>, pkt: &[u8]) -> (i32, u16, u32) {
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
    (ret, (ctx_out.cb[1] >> 16) as u16, ctx_out.mark)
}

fn run_tc_wan_egress_v4(skel: &TcWanEgressRouteSkel<'_>, pkt: &[u8]) -> (i32, u16, u32) {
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
    (ret, (ctx_out.cb[1] >> 16) as u16, ctx_out.mark)
}

fn run_tc_wan_egress_v6(skel: &TcWanEgressRouteSkel<'_>, pkt: &[u8]) -> (i32, u16, u32) {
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
    (ret, (ctx_out.cb[1] >> 16) as u16, ctx_out.mark)
}

// ── 1. XDP LAN IPv4 & IPv6 L4 Port Rules (Tcp, Udp, Any) ─────────────────────

#[test]
fn xdp_lan_v4_and_v6_l4_port_rules_populate_l2_without_l1_pollution() {
    let share_pin = isolated_pin_root("l4-xdp-lan");
    let maps = init_shared_maps_for_test(&share_pin);

    let mut lr_b = XdpLanRouteSkelBuilder::default();
    lr_b.object_builder_mut().pin_root_path(&share_pin).unwrap();
    let mut lr_obj = std::mem::MaybeUninit::uninit();
    let mut lr_open = lr_b.open(&mut lr_obj).unwrap();
    maps.reuse_route_cache(&mut lr_open.maps.rt_cache_ctrl_map, &mut lr_open.maps.rt_cache_arena);
    let lr = lr_open.load().unwrap();

    seed_three_dst_ip_flows_v4(&maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&maps.rt6_flow_target_map);

    let port_rules = vec![
        PortMarkInfo {
            mark: redirect_mark(5),
            protocol: L4ProtoMatch::Tcp,
            start_port: 443,
            end_port: 443,
            priority: 50,
            qos: 0,
        },
        PortMarkInfo {
            mark: redirect_mark(6),
            protocol: L4ProtoMatch::Udp,
            start_port: 8443,
            end_port: 8443,
            priority: 60,
            qos: 0,
        },
        PortMarkInfo {
            mark: redirect_mark(5),
            protocol: L4ProtoMatch::Any,
            start_port: 9000,
            end_port: 9002,
            priority: 70,
            qos: 0,
        },
    ];
    set_flow_l4_rules_with_map(&maps.flow_l4_rule_map, 0, &port_rules).unwrap();

    // Non-matching TCP :80 runs first on the same (saddr, daddr): must populate L2 only, never L1.
    assert_eq!(run_xdp(&lr, &ipv4_tcp(V4_SRC, V4_DST, 20001, 80)), (XDP_PASS, WAN1_CHAIN));
    assert_eq!(
        lookup_rt4_cache_l2_value(&maps, V4_SRC, V4_DST, 20001, 80, 6).unwrap().link_chain_id,
        WAN1_CHAIN
    );
    assert!(lookup_rt4_cache_value(&maps, LAN_CACHE, V4_SRC, V4_DST).is_none());

    assert_eq!(run_xdp(&lr, &ipv6_tcp(V6_SRC, V6_DST, 20001, 80)), (XDP_PASS, WAN1_CHAIN));
    assert_eq!(
        lookup_rt6_cache_l2_value(&maps, V6_SRC, V6_DST, 20001, 80, 6).unwrap().link_chain_id,
        WAN1_CHAIN
    );
    assert!(lookup_rt6_cache_value(&maps, LAN_CACHE, V6_SRC, V6_DST).is_none());

    // Matching TCP :443 redirects to Flow 5 (WAN2_CHAIN) even after :80 populated L2.
    assert_eq!(run_xdp(&lr, &ipv4_tcp(V4_SRC, V4_DST, 20002, 443)), (XDP_PASS, WAN2_CHAIN));
    let l2_v4_443 = lookup_rt4_cache_l2_value(&maps, V4_SRC, V4_DST, 20002, 443, 6).unwrap();
    assert_eq!(l2_v4_443.link_chain_id, WAN2_CHAIN);
    assert_eq!(l2_v4_443.mark_value, u32::from(redirect_mark(5)));
    assert!(lookup_rt4_cache_value(&maps, LAN_CACHE, V4_SRC, V4_DST).is_none());

    assert_eq!(run_xdp(&lr, &ipv6_tcp(V6_SRC, V6_DST, 20002, 443)), (XDP_PASS, WAN2_CHAIN));
    let l2_v6_443 = lookup_rt6_cache_l2_value(&maps, V6_SRC, V6_DST, 20002, 443, 6).unwrap();
    assert_eq!(l2_v6_443.link_chain_id, WAN2_CHAIN);
    assert_eq!(l2_v6_443.mark_value, u32::from(redirect_mark(5)));
    assert!(lookup_rt6_cache_value(&maps, LAN_CACHE, V6_SRC, V6_DST).is_none());

    // UDP :443 does not match Tcp-only rule; UDP :8443 matches Flow 6 (WAN3_CHAIN).
    assert_eq!(run_xdp(&lr, &ipv4_udp(V4_SRC, V4_DST, 20003, 443)), (XDP_PASS, WAN1_CHAIN));
    assert_eq!(run_xdp(&lr, &ipv4_udp(V4_SRC, V4_DST, 20004, 8443)), (XDP_PASS, WAN3_CHAIN));
    assert_eq!(run_xdp(&lr, &ipv6_udp(V6_SRC, V6_DST, 20003, 443)), (XDP_PASS, WAN1_CHAIN));
    assert_eq!(run_xdp(&lr, &ipv6_udp(V6_SRC, V6_DST, 20004, 8443)), (XDP_PASS, WAN3_CHAIN));

    // Any 9000..=9002 matches both TCP and UDP within inclusive bounds.
    assert_eq!(run_xdp(&lr, &ipv4_tcp(V4_SRC, V4_DST, 20005, 9000)), (XDP_PASS, WAN2_CHAIN));
    assert_eq!(run_xdp(&lr, &ipv4_udp(V4_SRC, V4_DST, 20006, 9002)), (XDP_PASS, WAN2_CHAIN));
    assert_eq!(run_xdp(&lr, &ipv6_tcp(V6_SRC, V6_DST, 20005, 9001)), (XDP_PASS, WAN2_CHAIN));
    assert_eq!(run_xdp(&lr, &ipv6_udp(V6_SRC, V6_DST, 20006, 9002)), (XDP_PASS, WAN2_CHAIN));

    assert!(lookup_rt4_cache_value(&maps, LAN_CACHE, V4_SRC, V4_DST).is_none());
    assert!(lookup_rt6_cache_value(&maps, LAN_CACHE, V6_SRC, V6_DST).is_none());

    // Clear L4 rules and verify warm Arena L2 hit still pins TCP :443 to WAN2_CHAIN.
    set_flow_l4_rules_with_map(&maps.flow_l4_rule_map, 0, &[]).unwrap();
    assert_eq!(run_xdp(&lr, &ipv4_tcp(V4_SRC, V4_DST, 20002, 443)), (XDP_PASS, WAN2_CHAIN));
    assert_eq!(run_xdp(&lr, &ipv6_tcp(V6_SRC, V6_DST, 20002, 443)), (XDP_PASS, WAN2_CHAIN));

    // New uncached connections after clearing L4 rules must observe `count == 0`,
    // skip L4 matching, and populate Arena L1 under default Flow 0 (WAN1_CHAIN).
    assert_eq!(run_xdp(&lr, &ipv4_tcp(V4_SRC, V4_DST_B, 20099, 443)), (XDP_PASS, WAN1_CHAIN));
    assert_eq!(
        lookup_rt4_cache_value(&maps, LAN_CACHE, V4_SRC, V4_DST_B).unwrap().link_chain_id,
        WAN1_CHAIN
    );
    assert_eq!(run_xdp(&lr, &ipv6_tcp(V6_SRC, V6_DST_B, 20099, 443)), (XDP_PASS, WAN1_CHAIN));
    assert_eq!(
        lookup_rt6_cache_value(&maps, LAN_CACHE, V6_SRC, V6_DST_B).unwrap().link_chain_id,
        WAN1_CHAIN
    );
}

// ── 2. TC LAN Ingress & TC WAN Egress (Local Host Traffic) ───────────────────

#[test]
fn tc_lan_ingress_and_tc_wan_egress_v4_and_v6_l4_port_rules() {
    let port_rules = vec![
        PortMarkInfo {
            mark: redirect_mark(5),
            protocol: L4ProtoMatch::Tcp,
            start_port: 443,
            end_port: 443,
            priority: 50,
            qos: 0,
        },
        PortMarkInfo {
            mark: redirect_mark(6),
            protocol: L4ProtoMatch::Udp,
            start_port: 5353,
            end_port: 5353,
            priority: 60,
            qos: 0,
        },
    ];

    // Part A: TC LAN Ingress (v4 + v6)
    let pin_lan = isolated_pin_root("l4-tc-lan");
    let mut b_lan = TcLanIngressRouteSkelBuilder::default();
    b_lan.object_builder_mut().pin_root_path(&pin_lan).unwrap();
    let mut obj_lan = std::mem::MaybeUninit::uninit();
    let skel_lan = b_lan.open(&mut obj_lan).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel_lan.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel_lan.maps, LAN_CACHE);
    seed_three_dst_ip_flows_v4(&skel_lan.maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&skel_lan.maps.rt6_flow_target_map);
    set_flow_l4_rules_with_map(&skel_lan.maps.flow_l4_rule_map, 0, &port_rules).unwrap();

    assert_eq!(run_tc_lan_v4(&skel_lan, &ipv4_tcp(V4_SRC, V4_DST, 21001, 80)).1, WAN1_CHAIN);
    assert_eq!(run_tc_lan_v4(&skel_lan, &ipv4_tcp(V4_SRC, V4_DST, 21002, 443)).1, WAN2_CHAIN);
    assert_eq!(run_tc_lan_v4(&skel_lan, &ipv4_udp(V4_SRC, V4_DST, 21003, 5353)).1, WAN3_CHAIN);
    assert!(lookup_rt4_cache_l2_value(&skel_lan.maps, V4_SRC, V4_DST, 21002, 443, 6).is_some());
    assert!(lookup_rt4_cache_l2_value(&skel_lan.maps, V4_SRC, V4_DST, 21001, 80, 6).is_some());
    assert!(lookup_rt4_cache_value(&skel_lan.maps, LAN_CACHE, V4_SRC, V4_DST).is_none());

    assert_eq!(run_tc_lan_v6(&skel_lan, &ipv6_tcp(V6_SRC, V6_DST, 21001, 80)).1, WAN1_CHAIN);
    assert_eq!(run_tc_lan_v6(&skel_lan, &ipv6_tcp(V6_SRC, V6_DST, 21002, 443)).1, WAN2_CHAIN);
    assert_eq!(run_tc_lan_v6(&skel_lan, &ipv6_udp(V6_SRC, V6_DST, 21003, 5353)).1, WAN3_CHAIN);
    assert!(lookup_rt6_cache_l2_value(&skel_lan.maps, V6_SRC, V6_DST, 21002, 443, 6).is_some());
    assert!(lookup_rt6_cache_l2_value(&skel_lan.maps, V6_SRC, V6_DST, 21001, 80, 6).is_some());
    assert!(lookup_rt6_cache_value(&skel_lan.maps, LAN_CACHE, V6_SRC, V6_DST).is_none());

    // Part B: TC WAN Egress local host traffic (ingress_ifindex == 0, v4 + v6)
    let pin_eg = isolated_pin_root("l4-tc-wan-eg");
    let mut b_eg = TcWanEgressRouteSkelBuilder::default();
    b_eg.object_builder_mut().pin_root_path(&pin_eg).unwrap();
    let mut obj_eg = std::mem::MaybeUninit::uninit();
    let skel_eg = b_eg.open(&mut obj_eg).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel_eg.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel_eg.maps, LAN_CACHE);
    seed_three_dst_ip_flows_v4(&skel_eg.maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&skel_eg.maps.rt6_flow_target_map);
    set_flow_l4_rules_with_map(&skel_eg.maps.flow_l4_rule_map, 0, &port_rules).unwrap();

    let (r4_80, c4_80, _) = run_tc_wan_egress_v4(&skel_eg, &ipv4_tcp(V4_SRC, V4_DST, 22001, 80));
    let (r4_443, c4_443, _) = run_tc_wan_egress_v4(&skel_eg, &ipv4_tcp(V4_SRC, V4_DST, 22002, 443));
    let (r4_udp, c4_udp, _) =
        run_tc_wan_egress_v4(&skel_eg, &ipv4_udp(V4_SRC, V4_DST, 22003, 5353));
    assert_eq!((r4_80, c4_80), (RET_REDIRECT, WAN1_CHAIN));
    assert_eq!((r4_443, c4_443), (RET_REDIRECT, WAN2_CHAIN));
    assert_eq!((r4_udp, c4_udp), (RET_REDIRECT, WAN3_CHAIN));
    assert!(lookup_rt4_cache_l2_value(&skel_eg.maps, V4_SRC, V4_DST, 22002, 443, 6).is_some());
    assert!(lookup_rt4_cache_value(&skel_eg.maps, LAN_CACHE, V4_SRC, V4_DST).is_none());

    let (r6_80, c6_80, _) = run_tc_wan_egress_v6(&skel_eg, &ipv6_tcp(V6_SRC, V6_DST, 22001, 80));
    let (r6_443, c6_443, _) = run_tc_wan_egress_v6(&skel_eg, &ipv6_tcp(V6_SRC, V6_DST, 22002, 443));
    let (r6_udp, c6_udp, _) =
        run_tc_wan_egress_v6(&skel_eg, &ipv6_udp(V6_SRC, V6_DST, 22003, 5353));
    assert_eq!((r6_80, c6_80), (RET_REDIRECT, WAN1_CHAIN));
    assert_eq!((r6_443, c6_443), (RET_REDIRECT, WAN2_CHAIN));
    assert_eq!((r6_udp, c6_udp), (RET_REDIRECT, WAN3_CHAIN));
    assert!(lookup_rt6_cache_l2_value(&skel_eg.maps, V6_SRC, V6_DST, 22002, 443, 6).is_some());
    assert!(lookup_rt6_cache_value(&skel_eg.maps, LAN_CACHE, V6_SRC, V6_DST).is_none());
}

// ── 3. Priority Interplay: IP Rules & DNS Rules vs L4 Port Rules ─────────────

#[test]
fn priority_interplay_with_ip_and_dns_rules_v4_and_v6() {
    let pin = isolated_pin_root("l4-prio-interplay");
    let mut b = TcLanIngressRouteSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let skel = b.open(&mut obj).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel.maps, LAN_CACHE);
    seed_three_dst_ip_flows_v4(&skel.maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&skel.maps.rt6_flow_target_map);

    // L4 rule on flow 0: TCP :443 -> Flow 5 (WAN2_CHAIN) at priority 50.
    set_flow_l4_rules_with_map(
        &skel.maps.flow_l4_rule_map,
        0,
        &[PortMarkInfo {
            mark: redirect_mark(5),
            protocol: L4ProtoMatch::Tcp,
            start_port: 443,
            end_port: 443,
            priority: 50,
            qos: 0,
        }],
    )
    .unwrap();

    // IP rules:
    // - V4_DST / V6_DST: high-priority IP rule (prio 10 < 50 -> Flow 6 / WAN3_CHAIN)
    // - V4_DST_B / V6_DST_B: low-priority IP rule (prio 100 > 50 -> Flow 6 / WAN3_CHAIN)
    create_inner_flow_match_map_v4(
        &skel.maps.flow4_ip_map,
        0,
        &[
            IpMarkInfo {
                mark: redirect_mark(6),
                cidr: IpConfig { ip: IpAddr::V4(V4_DST), prefix: 32 },
                priority: 10,
                qos: 0,
            },
            IpMarkInfo {
                mark: redirect_mark(6),
                cidr: IpConfig { ip: IpAddr::V4(V4_DST_B), prefix: 32 },
                priority: 100,
                qos: 0,
            },
        ],
    )
    .unwrap();
    create_inner_flow_match_map_v6(
        &skel.maps.flow6_ip_map,
        0,
        &[
            IpMarkInfo {
                mark: redirect_mark(6),
                cidr: IpConfig { ip: IpAddr::V6(V6_DST), prefix: 128 },
                priority: 10,
                qos: 0,
            },
            IpMarkInfo {
                mark: redirect_mark(6),
                cidr: IpConfig { ip: IpAddr::V6(V6_DST_B), prefix: 128 },
                priority: 100,
                qos: 0,
            },
        ],
    )
    .unwrap();

    // DNS rules:
    // - V4_DST_C / V6_DST_C: tie priority 50 (L4 <= DNS overrides on :443)
    // - V4_DST_D / V6_DST_D: higher priority 30 < 50 (DNS wins unconditionally -> Arena L1!)
    create_flow_dns_inner_map_v4(
        &skel.maps.flow4_dns_map,
        0,
        &[
            FlowMarkInfo {
                ip: IpAddr::V4(V4_DST_C),
                mark: u32::from(redirect_mark(6)),
                priority: 50,
                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V4(V4_DST_D),
                mark: u32::from(redirect_mark(6)),
                priority: 30,
                qos: 0,
            },
        ],
    );
    create_flow_dns_inner_map_v6(
        &skel.maps.flow6_dns_map,
        0,
        &[
            FlowMarkInfo {
                ip: IpAddr::V6(V6_DST_C),
                mark: u32::from(redirect_mark(6)),
                priority: 50,
                qos: 0,
            },
            FlowMarkInfo {
                ip: IpAddr::V6(V6_DST_D),
                mark: u32::from(redirect_mark(6)),
                priority: 30,
                qos: 0,
            },
        ],
    );

    // 1. High-priority IP rule (10 < 50): beats L4 AND writes Arena L1 (force_l2 == false).
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_tcp(V4_SRC, V4_DST, 23001, 443)).1, WAN3_CHAIN);
    assert!(lookup_rt4_cache_value(&skel.maps, LAN_CACHE, V4_SRC, V4_DST).is_some());
    assert!(lookup_rt4_cache_l2_value(&skel.maps, V4_SRC, V4_DST, 23001, 443, 6).is_none());

    assert_eq!(run_tc_lan_v6(&skel, &ipv6_tcp(V6_SRC, V6_DST, 23001, 443)).1, WAN3_CHAIN);
    assert!(lookup_rt6_cache_value(&skel.maps, LAN_CACHE, V6_SRC, V6_DST).is_some());
    assert!(lookup_rt6_cache_l2_value(&skel.maps, V6_SRC, V6_DST, 23001, 443, 6).is_none());

    // 2. Low-priority IP rule (100 > 50): :443 overridden by L4 (WAN2_CHAIN in L2); :80 keeps IP
    //    rule (WAN3_CHAIN in L2); L1 stays empty.
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_tcp(V4_SRC, V4_DST_B, 23002, 443)).1, WAN2_CHAIN);
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_tcp(V4_SRC, V4_DST_B, 23003, 80)).1, WAN3_CHAIN);
    assert!(lookup_rt4_cache_l2_value(&skel.maps, V4_SRC, V4_DST_B, 23002, 443, 6).is_some());
    assert!(lookup_rt4_cache_l2_value(&skel.maps, V4_SRC, V4_DST_B, 23003, 80, 6).is_some());
    assert!(lookup_rt4_cache_value(&skel.maps, LAN_CACHE, V4_SRC, V4_DST_B).is_none());

    assert_eq!(run_tc_lan_v6(&skel, &ipv6_tcp(V6_SRC, V6_DST_B, 23002, 443)).1, WAN2_CHAIN);
    assert_eq!(run_tc_lan_v6(&skel, &ipv6_tcp(V6_SRC, V6_DST_B, 23003, 80)).1, WAN3_CHAIN);
    assert!(lookup_rt6_cache_l2_value(&skel.maps, V6_SRC, V6_DST_B, 23002, 443, 6).is_some());
    assert!(lookup_rt6_cache_l2_value(&skel.maps, V6_SRC, V6_DST_B, 23003, 80, 6).is_some());
    assert!(lookup_rt6_cache_value(&skel.maps, LAN_CACHE, V6_SRC, V6_DST_B).is_none());

    // 3. DNS tie-break (prio 50 == 50): L4 overrides on :443, DNS preserved on :80, both in L2.
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_tcp(V4_SRC, V4_DST_C, 23004, 443)).1, WAN2_CHAIN);
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_tcp(V4_SRC, V4_DST_C, 23005, 80)).1, WAN3_CHAIN);
    assert!(lookup_rt4_cache_value(&skel.maps, LAN_CACHE, V4_SRC, V4_DST_C).is_none());

    assert_eq!(run_tc_lan_v6(&skel, &ipv6_tcp(V6_SRC, V6_DST_C, 23004, 443)).1, WAN2_CHAIN);
    assert_eq!(run_tc_lan_v6(&skel, &ipv6_tcp(V6_SRC, V6_DST_C, 23005, 80)).1, WAN3_CHAIN);
    assert!(lookup_rt6_cache_value(&skel.maps, LAN_CACHE, V6_SRC, V6_DST_C).is_none());

    // 4. Higher-priority DNS rule (30 < 50): preserves DNS AND writes Arena L1 (force_l2 == false).
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_tcp(V4_SRC, V4_DST_D, 23006, 443)).1, WAN3_CHAIN);
    assert!(lookup_rt4_cache_value(&skel.maps, LAN_CACHE, V4_SRC, V4_DST_D).is_some());
    assert!(lookup_rt4_cache_l2_value(&skel.maps, V4_SRC, V4_DST_D, 23006, 443, 6).is_none());

    assert_eq!(run_tc_lan_v6(&skel, &ipv6_tcp(V6_SRC, V6_DST_D, 23006, 443)).1, WAN3_CHAIN);
    assert!(lookup_rt6_cache_value(&skel.maps, LAN_CACHE, V6_SRC, V6_DST_D).is_some());
    assert!(lookup_rt6_cache_l2_value(&skel.maps, V6_SRC, V6_DST_D, 23006, 443, 6).is_none());
}

// ── 4. Protocol Safety: ICMP echo.id == 443 & Portless GRE ───────────────────

#[test]
fn protocol_safety_icmp_echo_id_443_and_portless_gre_never_match_any_port_rule() {
    let any_443_rule = vec![PortMarkInfo {
        mark: redirect_mark(5),
        protocol: L4ProtoMatch::Any,
        start_port: 443,
        end_port: 443,
        priority: 50,
        qos: 0,
    }];

    // TC LAN Ingress (v4 + v6)
    let pin_tc = isolated_pin_root("l4-proto-safety-tc");
    let mut b_tc = TcLanIngressRouteSkelBuilder::default();
    b_tc.object_builder_mut().pin_root_path(&pin_tc).unwrap();
    let mut obj_tc = std::mem::MaybeUninit::uninit();
    let skel_tc = b_tc.open(&mut obj_tc).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel_tc.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel_tc.maps, LAN_CACHE);
    seed_three_dst_ip_flows_v4(&skel_tc.maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&skel_tc.maps.rt6_flow_target_map);
    set_flow_l4_rules_with_map(&skel_tc.maps.flow_l4_rule_map, 0, &any_443_rule).unwrap();

    // ICMPv4 Echo with id == 443: must NOT match Port(Any, 443..=443), caches in L2 under proto=1.
    assert_eq!(run_tc_lan_v4(&skel_tc, &ipv4_icmp_echo(V4_SRC, V4_DST, 443, 1)).1, WAN1_CHAIN);
    let icmp4_l2 = lookup_rt4_cache_l2_value(&skel_tc.maps, V4_SRC, V4_DST, 443, 443, 1)
        .expect("ICMPv4 echo must populate Arena L2 under (id, id, 1)");
    assert_eq!(icmp4_l2.link_chain_id, WAN1_CHAIN);
    assert!(lookup_rt4_cache_value(&skel_tc.maps, LAN_CACHE, V4_SRC, V4_DST).is_none());

    // Portless GRE v4: must NOT match, caches in L2 under (0, 0, 0xff), L1 empty.
    assert_eq!(run_tc_lan_v4(&skel_tc, &ipv4_gre(V4_SRC, V4_DST)).1, WAN1_CHAIN);
    let gre4_l2 = lookup_rt4_cache_l2_value(&skel_tc.maps, V4_SRC, V4_DST, 0, 0, 0xff)
        .expect("portless GRE v4 must populate Arena L2 under (0, 0, 0xff)");
    assert_eq!(gre4_l2.link_chain_id, WAN1_CHAIN);
    assert!(lookup_rt4_cache_value(&skel_tc.maps, LAN_CACHE, V4_SRC, V4_DST).is_none());

    // TCP :443 on the same (saddr, daddr) still matches Port(Any, 443..=443).
    assert_eq!(run_tc_lan_v4(&skel_tc, &ipv4_tcp(V4_SRC, V4_DST, 24001, 443)).1, WAN2_CHAIN);

    // ICMPv6 Echo with id == 443 & GRE v6: identical protocol safety.
    assert_eq!(run_tc_lan_v6(&skel_tc, &ipv6_icmpv6_echo(V6_SRC, V6_DST, 443, 1)).1, WAN1_CHAIN);
    let icmp6_l2 = lookup_rt6_cache_l2_value(&skel_tc.maps, V6_SRC, V6_DST, 443, 443, 58)
        .expect("ICMPv6 echo must populate Arena L2 under (id, id, 58)");
    assert_eq!(icmp6_l2.link_chain_id, WAN1_CHAIN);
    assert_eq!(run_tc_lan_v6(&skel_tc, &ipv6_gre(V6_SRC, V6_DST)).1, WAN1_CHAIN);
    assert!(lookup_rt6_cache_l2_value(&skel_tc.maps, V6_SRC, V6_DST, 0, 0, 0xff).is_some());
    assert!(lookup_rt6_cache_value(&skel_tc.maps, LAN_CACHE, V6_SRC, V6_DST).is_none());
    assert_eq!(run_tc_lan_v6(&skel_tc, &ipv6_tcp(V6_SRC, V6_DST, 24001, 443)).1, WAN2_CHAIN);

    // XDP LAN Route twin
    let pin_xdp = isolated_pin_root("l4-proto-safety-xdp");
    let maps = init_shared_maps_for_test(&pin_xdp);
    let mut b_xdp = XdpLanRouteSkelBuilder::default();
    b_xdp.object_builder_mut().pin_root_path(&pin_xdp).unwrap();
    let mut obj_xdp = std::mem::MaybeUninit::uninit();
    let mut open_xdp = b_xdp.open(&mut obj_xdp).unwrap();
    maps.reuse_route_cache(&mut open_xdp.maps.rt_cache_ctrl_map, &mut open_xdp.maps.rt_cache_arena);
    let lr = open_xdp.load().unwrap();
    seed_three_dst_ip_flows_v4(&maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&maps.rt6_flow_target_map);
    set_flow_l4_rules_with_map(&maps.flow_l4_rule_map, 0, &any_443_rule).unwrap();

    assert_eq!(run_xdp(&lr, &ipv4_icmp_echo(V4_SRC, V4_DST, 443, 2)), (XDP_PASS, WAN1_CHAIN));
    assert_eq!(
        lookup_rt4_cache_l2_value(&maps, V4_SRC, V4_DST, 443, 443, 1).unwrap().link_chain_id,
        WAN1_CHAIN
    );
    assert!(lookup_rt4_cache_value(&maps, LAN_CACHE, V4_SRC, V4_DST).is_none());
    assert_eq!(run_xdp(&lr, &ipv6_icmpv6_echo(V6_SRC, V6_DST, 443, 2)), (XDP_PASS, WAN1_CHAIN));
    assert_eq!(
        lookup_rt6_cache_l2_value(&maps, V6_SRC, V6_DST, 443, 443, 58).unwrap().link_chain_id,
        WAN1_CHAIN
    );
    assert!(lookup_rt6_cache_value(&maps, LAN_CACHE, V6_SRC, V6_DST).is_none());
}

// ── 5. FLOW_DROP & Fragmentation Security (ROUTE_FRAG_MISS Fail-Closed) ─────

#[test]
fn flow_drop_and_fragment_fail_closed_security_tc_and_xdp() {
    let rules = vec![
        PortMarkInfo {
            mark: drop_mark(),
            protocol: L4ProtoMatch::Udp,
            start_port: 443,
            end_port: 443,
            priority: 40,
            qos: 0,
        },
        PortMarkInfo {
            mark: redirect_mark(5),
            protocol: L4ProtoMatch::Udp,
            start_port: 9001,
            end_port: 9001,
            priority: 50,
            qos: 0,
        },
    ];

    // Part A: TC LAN Ingress (v4 + v6)
    let pin_tc = isolated_pin_root("l4-drop-frag-tc");
    let mut b_tc = TcLanIngressRouteSkelBuilder::default();
    b_tc.object_builder_mut().pin_root_path(&pin_tc).unwrap();
    let mut obj_tc = std::mem::MaybeUninit::uninit();
    let skel_tc = b_tc.open(&mut obj_tc).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel_tc.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel_tc.maps, LAN_CACHE);
    seed_three_dst_ip_flows_v4(&skel_tc.maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&skel_tc.maps.rt6_flow_target_map);
    set_flow_l4_rules_with_map(&skel_tc.maps.flow_l4_rule_map, 0, &rules).unwrap();

    // TCP :443 routes via Flow 0 and caches in Arena L2 (L1 stays empty).
    assert_eq!(run_tc_lan_v4(&skel_tc, &ipv4_tcp(V4_SRC, V4_DST, 25001, 443)).1, WAN1_CHAIN);
    assert!(lookup_rt4_cache_l2_value(&skel_tc.maps, V4_SRC, V4_DST, 25001, 443, 6).is_some());
    assert!(lookup_rt4_cache_value(&skel_tc.maps, LAN_CACHE, V4_SRC, V4_DST).is_none());

    // Unfragmented UDP :443 drops cleanly without caching.
    assert_eq!(run_tc_lan_v4(&skel_tc, &ipv4_udp(V4_SRC, V4_DST, 25002, 443)).0, RET_SHOT);
    assert!(lookup_rt4_cache_l2_value(&skel_tc.maps, V4_SRC, V4_DST, 25002, 443, 17).is_none());
    assert_eq!(run_tc_lan_v6(&skel_tc, &ipv6_tcp(V6_SRC, V6_DST, 25001, 443)).1, WAN1_CHAIN);
    assert_eq!(run_tc_lan_v6(&skel_tc, &ipv6_udp(V6_SRC, V6_DST, 25002, 443)).0, RET_SHOT);
    assert!(lookup_rt6_cache_l2_value(&skel_tc.maps, V6_SRC, V6_DST, 25002, 443, 17).is_none());

    // Untracked non-first fragment hits ROUTE_FRAG_MISS -> fail-closed drop.
    assert_eq!(
        run_tc_lan_v4(&skel_tc, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x1111)).0,
        RET_SHOT
    );
    assert_eq!(
        run_tc_lan_v6(&skel_tc, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0x1111_2222)).0,
        RET_SHOT
    );

    // Fragmented UDP :443 matching FLOW_DROP: fragment 1 drops without populating frag cache,
    // so fragment 2 also hits ROUTE_FRAG_MISS and drops!
    assert_eq!(
        run_tc_lan_v4(&skel_tc, &ipv4_udp_frag_first(V4_SRC, V4_DST, 0x2222, 25010, 443)).0,
        RET_SHOT
    );
    assert_eq!(
        run_tc_lan_v4(&skel_tc, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x2222)).0,
        RET_SHOT
    );
    assert_eq!(
        run_tc_lan_v6(&skel_tc, &ipv6_udp_frag_first(V6_SRC, V6_DST, 0x2222_3333, 25010, 443)).0,
        RET_SHOT
    );
    assert_eq!(
        run_tc_lan_v6(&skel_tc, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0x2222_3333)).0,
        RET_SHOT
    );

    // Fragmented UDP :9001 matching Redirect(Flow 5): fragment 1 and fragment 2 both route to WAN2.
    let (f1_r4, f1_c4, _) =
        run_tc_lan_v4(&skel_tc, &ipv4_udp_frag_first(V4_SRC, V4_DST, 0x3333, 25020, 9001));
    assert_eq!((f1_r4, f1_c4), (RET_REDIRECT, WAN2_CHAIN));
    let (f1_r6, f1_c6, _) =
        run_tc_lan_v6(&skel_tc, &ipv6_udp_frag_first(V6_SRC, V6_DST, 0x3333_4444, 25021, 9001));
    assert_eq!((f1_r6, f1_c6), (RET_REDIRECT, WAN2_CHAIN));

    // Clear Flow 5 targets so fragment 2 proves port recovery + Arena L2 cache hit.
    seed_flow_targets_v4_with_mode(
        &skel_tc.maps.rt4_flow_target_map,
        5,
        FlowBalanceMode::DstIp,
        &[],
    );
    seed_flow_targets_v6_with_mode(
        &skel_tc.maps.rt6_flow_target_map,
        5,
        FlowBalanceMode::DstIp,
        &[],
    );
    assert_eq!(
        run_tc_lan_v4(&skel_tc, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x3333)).1,
        WAN2_CHAIN
    );
    assert_eq!(
        run_tc_lan_v6(&skel_tc, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0x3333_4444)).1,
        WAN2_CHAIN
    );

    // Part B: XDP LAN Route twin (v4 + v6)
    let pin_xdp = isolated_pin_root("l4-drop-frag-xdp");
    let maps = init_shared_maps_for_test(&pin_xdp);
    let mut b_xdp = XdpLanRouteSkelBuilder::default();
    b_xdp.object_builder_mut().pin_root_path(&pin_xdp).unwrap();
    let mut obj_xdp = std::mem::MaybeUninit::uninit();
    let mut open_xdp = b_xdp.open(&mut obj_xdp).unwrap();
    maps.reuse_route_cache(&mut open_xdp.maps.rt_cache_ctrl_map, &mut open_xdp.maps.rt_cache_arena);
    let lr = open_xdp.load().unwrap();
    seed_three_dst_ip_flows_v4(&maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&maps.rt6_flow_target_map);
    set_flow_l4_rules_with_map(&maps.flow_l4_rule_map, 0, &rules).unwrap();

    assert_eq!(run_xdp(&lr, &ipv4_tcp(V4_SRC, V4_DST, 26001, 443)), (XDP_PASS, WAN1_CHAIN));
    assert_eq!(run_xdp(&lr, &ipv4_udp(V4_SRC, V4_DST, 26002, 443)).0, XDP_DROP);
    assert_eq!(run_xdp(&lr, &ipv4_udp_frag_first(V4_SRC, V4_DST, 0x4444, 26010, 443)).0, XDP_DROP);
    assert_eq!(run_xdp(&lr, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x4444)).0, XDP_DROP);
    assert_eq!(run_xdp(&lr, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x5555)).0, XDP_DROP);

    assert_eq!(
        run_xdp(&lr, &ipv4_udp_frag_first(V4_SRC, V4_DST, 0x6666, 26020, 9001)),
        (XDP_PASS, WAN2_CHAIN)
    );
    assert_eq!(
        run_xdp(&lr, &ipv6_udp_frag_first(V6_SRC, V6_DST, 0x6666_7777, 26021, 9001)),
        (XDP_PASS, WAN2_CHAIN)
    );
    seed_flow_targets_v4_with_mode(&maps.rt4_flow_target_map, 5, FlowBalanceMode::DstIp, &[]);
    seed_flow_targets_v6_with_mode(&maps.rt6_flow_target_map, 5, FlowBalanceMode::DstIp, &[]);
    assert_eq!(
        run_xdp(&lr, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x6666)),
        (XDP_PASS, WAN2_CHAIN)
    );
    assert_eq!(
        run_xdp(&lr, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0x6666_7777)),
        (XDP_PASS, WAN2_CHAIN)
    );
    assert_eq!(
        run_xdp(&lr, &ipv6_udp_frag_first(V6_SRC, V6_DST, 0x7777_8888, 26030, 443)).0,
        XDP_DROP
    );
    assert_eq!(run_xdp(&lr, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0x7777_8888)).0, XDP_DROP);
}

// ── 6. RouteCache::invalidate_lan() & trace_flow_verdict Consistency ─────────

#[test]
fn invalidate_lan_and_trace_flow_verdict_l4_consistency() {
    let pin = isolated_pin_root("l4-trace-inval");
    let paths = LandscapeMapPath::from_root(&pin);
    let route_cache = RouteCache::new().unwrap();

    let mut b = TcLanIngressRouteSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let mut open_skel = b.open(&mut obj).unwrap();
    route_cache
        .reuse_maps(&mut open_skel.maps.rt_cache_ctrl_map, &mut open_skel.maps.rt_cache_arena)
        .unwrap();
    let skel = open_skel.load().unwrap();

    seed_three_dst_ip_flows_v4(&skel.maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&skel.maps.rt6_flow_target_map);

    set_dst_port_marks(
        &paths,
        0,
        vec![PortMarkInfo {
            mark: redirect_mark(5),
            protocol: L4ProtoMatch::Tcp,
            start_port: 443,
            end_port: 443,
            priority: 50,
            qos: 0,
        }],
    );

    // Run real TCP :443 (matches L4 rule -> Flow 5) and TCP :80 (default -> Flow 0), both DstIp.
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_tcp(V4_SRC, V4_DST, 12345, 443)).1, WAN2_CHAIN);
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_tcp(V4_SRC, V4_DST, 12346, 80)).1, WAN1_CHAIN);
    assert_eq!(run_tc_lan_v6(&skel, &ipv6_tcp(V6_SRC, V6_DST, 12345, 443)).1, WAN2_CHAIN);
    assert_eq!(run_tc_lan_v6(&skel, &ipv6_tcp(V6_SRC, V6_DST, 12346, 80)).1, WAN1_CHAIN);

    // trace_flow_verdict on TCP :443 resolves L4 rule & marks Arena L2 consistent on DstIp flow.
    let res_443 = trace_flow_verdict(
        &paths,
        &route_cache,
        FlowVerdictRequest {
            flow_id: 0,
            src_ipv4: Some(V4_SRC),
            src_ipv6: Some(V6_SRC),
            dst_ips: vec![IpAddr::V4(V4_DST), IpAddr::V6(V6_DST)],
            l4_proto: Some(6),
            src_port: Some(12345),
            dst_port: Some(443),
        },
    );
    for (idx, verdict) in res_443.verdicts.iter().enumerate() {
        assert_eq!(verdict.effective_rule_source, FlowVerdictSource::IpRule, "idx={idx}");
        assert_eq!(verdict.effective_mark, redirect_mark(5), "idx={idx}");
        let egress = verdict.egress.as_ref().expect("egress must be present");
        assert_eq!(egress.target_flow_id, 5, "idx={idx}");
        assert_eq!(egress.balance_mode, FlowBalanceMode::DstIp, "idx={idx}");
        assert!(verdict.has_cache, "idx={idx}");
        assert!(verdict.cache_consistent, "DstIp + L4 force_l2 L2 entry must be consistent");
        assert_eq!(verdict.cache.entries[0].layer, RouteCacheLayer::L2, "idx={idx}");
        assert_eq!(verdict.cache.entries[0].link_chain_id, WAN2_CHAIN, "idx={idx}");
    }

    // trace_flow_verdict on non-matching TCP :80 also reports Arena L2 consistent on DstIp flow.
    let res_80 = trace_flow_verdict(
        &paths,
        &route_cache,
        FlowVerdictRequest {
            flow_id: 0,
            src_ipv4: Some(V4_SRC),
            src_ipv6: Some(V6_SRC),
            dst_ips: vec![IpAddr::V4(V4_DST), IpAddr::V6(V6_DST)],
            l4_proto: Some(6),
            src_port: Some(12346),
            dst_port: Some(80),
        },
    );
    for (idx, verdict) in res_80.verdicts.iter().enumerate() {
        assert_eq!(verdict.effective_rule_source, FlowVerdictSource::Default, "idx={idx}");
        let egress = verdict.egress.as_ref().expect("egress must be present");
        assert_eq!(egress.target_flow_id, 0, "idx={idx}");
        assert_eq!(egress.balance_mode, FlowBalanceMode::DstIp, "idx={idx}");
        assert!(verdict.has_cache, "idx={idx}");
        assert!(verdict.cache_consistent, "non-matching port L2 entry must be consistent");
        assert_eq!(verdict.cache.entries[0].layer, RouteCacheLayer::L2, "idx={idx}");
        assert_eq!(verdict.cache.entries[0].link_chain_id, WAN1_CHAIN, "idx={idx}");
    }

    // No-port aggregate query (`l4_proto: None`, WebUI default) scans both L2 entries (:443 & :80)
    // and evaluates each 5-tuple against the L4 ruleset: both MUST report consistent == true.
    let res_noport = trace_flow_verdict(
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
    for (idx, verdict) in res_noport.verdicts.iter().enumerate() {
        assert!(verdict.has_cache, "idx={idx}");
        assert_eq!(verdict.cache.total_entries, 2, "idx={idx}");
        assert!(
            verdict.cache_consistent,
            "no-port L2 scan must evaluate each 5-tuple against L4 rules (idx={idx})"
        );
    }

    // Even when a lower-priority CIDR rule drops (prio 100) while Port(Tcp, 443) allows (prio 50),
    // no-port L2 scan keeps :443 consistent and flags any now-dropped :80 entry as inconsistent.
    create_inner_flow_match_map_v4(
        &skel.maps.flow4_ip_map,
        0,
        &[IpMarkInfo {
            mark: drop_mark(),
            cidr: IpConfig { ip: IpAddr::V4(V4_DST), prefix: 32 },
            priority: 100,
            qos: 0,
        }],
    )
    .unwrap();
    let res_cidr_drop = trace_flow_verdict(
        &paths,
        &route_cache,
        FlowVerdictRequest {
            flow_id: 0,
            src_ipv4: Some(V4_SRC),
            src_ipv6: None,
            dst_ips: vec![IpAddr::V4(V4_DST)],
            l4_proto: None,
            src_port: None,
            dst_port: None,
        },
    );
    let e443 = res_cidr_drop.verdicts[0]
        .cache
        .entries
        .iter()
        .find(|e| e.dst_port == Some(443))
        .expect("L2 :443 entry present");
    let e80 = res_cidr_drop.verdicts[0]
        .cache
        .entries
        .iter()
        .find(|e| e.dst_port == Some(80))
        .expect("L2 :80 entry present");
    assert!(e443.consistent, ":443 is allowed by higher-priority L4 rule");
    assert!(!e80.consistent, ":80 now resolves to CIDR Drop and must be flagged inconsistent");
    create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, 0, &[]).unwrap();

    // Higher-priority DNS rule (prio 30 < L4 prio 50) wins overall while preserving `ip_rule_match`
    // as the matching L4 port rule (prio 50).
    create_flow_dns_inner_map_v4(
        &skel.maps.flow4_dns_map,
        0,
        &[FlowMarkInfo {
            ip: IpAddr::V4(V4_DST_B),
            mark: u32::from(redirect_mark(6)),
            priority: 30,
            qos: 0,
        }],
    );
    let res_dns_wins = trace_flow_verdict(
        &paths,
        &route_cache,
        FlowVerdictRequest {
            flow_id: 0,
            src_ipv4: Some(V4_SRC),
            src_ipv6: None,
            dst_ips: vec![IpAddr::V4(V4_DST_B)],
            l4_proto: Some(6),
            src_port: Some(12345),
            dst_port: Some(443),
        },
    );
    assert_eq!(res_dns_wins.verdicts[0].effective_rule_source, FlowVerdictSource::DnsRule);
    assert_eq!(res_dns_wins.verdicts[0].effective_mark, redirect_mark(6));
    assert_eq!(
        res_dns_wins.verdicts[0].ip_rule_match.as_ref().map(|m| (m.mark, m.priority)),
        Some((redirect_mark(5), 50))
    );

    // O(1) invalidate_lan() immediately evicts both L2 entries.
    route_cache.invalidate_lan();
    assert!(route_cache.lookup_v4_l2(Some(LAN_CACHE), V4_SRC, V4_DST, 12345, 443, 6).is_none());
    assert!(route_cache.lookup_v4_l2(Some(LAN_CACHE), V4_SRC, V4_DST, 12346, 80, 6).is_none());
    assert!(route_cache.lookup_v6_l2(Some(LAN_CACHE), V6_SRC, V6_DST, 12345, 443, 6).is_none());
    assert!(route_cache.lookup_v6_l2(Some(LAN_CACHE), V6_SRC, V6_DST, 12346, 80, 6).is_none());

    let res_after = trace_flow_verdict(
        &paths,
        &route_cache,
        FlowVerdictRequest {
            flow_id: 0,
            src_ipv4: Some(V4_SRC),
            src_ipv6: Some(V6_SRC),
            dst_ips: vec![IpAddr::V4(V4_DST), IpAddr::V6(V6_DST)],
            l4_proto: Some(6),
            src_port: Some(12345),
            dst_port: Some(443),
        },
    );
    assert!(!res_after.verdicts[0].has_cache);
    assert!(!res_after.verdicts[1].has_cache);

    // Update TCP :443 rule to DROP -> next packet immediately drops.
    set_dst_port_marks(
        &paths,
        0,
        vec![PortMarkInfo {
            mark: drop_mark(),
            protocol: L4ProtoMatch::Tcp,
            start_port: 443,
            end_port: 443,
            priority: 50,
            qos: 0,
        }],
    );
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_tcp(V4_SRC, V4_DST, 12345, 443)).0, RET_SHOT);
    assert_eq!(run_tc_lan_v6(&skel, &ipv6_tcp(V6_SRC, V6_DST, 12345, 443)).0, RET_SHOT);
}

// ── 7. Quoted ICMPv4 FragNeeded & ICMPv6 PacketTooBig Port Reversal ──────────

fn ipv4_icmp_frag_needed_quoting_tcp(
    outer_src: Ipv4Addr,
    outer_dst: Ipv4Addr,
    quoted_src_port: u16,
    quoted_dst_port: u16,
) -> Vec<u8> {
    let mut inner_ip =
        Ipv4Header::new(8, 64, IpNumber::TCP, outer_dst.octets(), outer_src.octets()).unwrap();
    inner_ip.header_checksum = inner_ip.calc_header_checksum();
    let mut icmp_payload = Vec::with_capacity(28);
    inner_ip.write(&mut icmp_payload).unwrap();
    icmp_payload.extend_from_slice(&quoted_src_port.to_be_bytes());
    icmp_payload.extend_from_slice(&quoted_dst_port.to_be_bytes());
    icmp_payload.extend_from_slice(&0x1234_5678u32.to_be_bytes());

    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv4(outer_src.octets(), outer_dst.octets(), 64)
        .icmpv4(Icmpv4Type::DestinationUnreachable(
            etherparse::icmpv4::DestUnreachableHeader::FragmentationNeeded { next_hop_mtu: 1280 },
        ));
    let mut pkt = Vec::with_capacity(builder.size(icmp_payload.len()));
    builder.write(&mut pkt, &icmp_payload).unwrap();
    pkt
}

fn ipv6_icmpv6_pkt_too_big_quoting_tcp(
    outer_src: Ipv6Addr,
    outer_dst: Ipv6Addr,
    quoted_src_port: u16,
    quoted_dst_port: u16,
) -> Vec<u8> {
    let mut icmp_payload = Vec::with_capacity(48);
    // Inner IPv6 header (40B): remote (outer_dst) -> local (outer_src), nexthdr=TCP(6)
    icmp_payload.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    icmp_payload.extend_from_slice(&20u16.to_be_bytes());
    icmp_payload.push(6); // TCP
    icmp_payload.push(64);
    icmp_payload.extend_from_slice(&outer_dst.octets());
    icmp_payload.extend_from_slice(&outer_src.octets());
    // First 8B of inner TCP header
    icmp_payload.extend_from_slice(&quoted_src_port.to_be_bytes());
    icmp_payload.extend_from_slice(&quoted_dst_port.to_be_bytes());
    icmp_payload.extend_from_slice(&0x1234_5678u32.to_be_bytes());

    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv6(outer_src.octets(), outer_dst.octets(), 64)
        .icmpv6(Icmpv6Type::PacketTooBig { mtu: 1280 });
    let mut pkt = Vec::with_capacity(builder.size(icmp_payload.len()));
    builder.write(&mut pkt, &icmp_payload).unwrap();
    pkt
}

#[test]
fn icmp_error_quoted_tcp_ports_match_l4_rule_and_preserve_l2_isolation() {
    let tcp_443_rule = vec![PortMarkInfo {
        mark: redirect_mark(5),
        protocol: L4ProtoMatch::Tcp,
        start_port: 443,
        end_port: 443,
        priority: 50,
        qos: 0,
    }];

    // TC LAN Ingress (v4 + v6)
    let pin_tc = isolated_pin_root("l4-icmp-quoted-tc");
    let mut b_tc = TcLanIngressRouteSkelBuilder::default();
    b_tc.object_builder_mut().pin_root_path(&pin_tc).unwrap();
    let mut obj_tc = std::mem::MaybeUninit::uninit();
    let skel_tc = b_tc.open(&mut obj_tc).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel_tc.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel_tc.maps, LAN_CACHE);
    seed_three_dst_ip_flows_v4(&skel_tc.maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&skel_tc.maps.rt6_flow_target_map);
    set_flow_l4_rules_with_map(&skel_tc.maps.flow_l4_rule_map, 0, &tcp_443_rule).unwrap();

    // Quoted inbound packet S:443 -> C:50000 reverses to outbound (sport=50000, dport=443, TCP)
    // and hits Port(Tcp, 443..=443) -> Flow 5 (WAN2_CHAIN) in Arena L2.
    let err4 = ipv4_icmp_frag_needed_quoting_tcp(V4_SRC, V4_DST, 443, 50000);
    assert_eq!(run_tc_lan_v4(&skel_tc, &err4).1, WAN2_CHAIN);
    assert_eq!(
        lookup_rt4_cache_l2_value(&skel_tc.maps, V4_SRC, V4_DST, 50000, 443, 6)
            .unwrap()
            .link_chain_id,
        WAN2_CHAIN
    );
    assert!(lookup_rt4_cache_value(&skel_tc.maps, LAN_CACHE, V4_SRC, V4_DST).is_none());

    let err6 = ipv6_icmpv6_pkt_too_big_quoting_tcp(V6_SRC, V6_DST, 443, 50000);
    assert_eq!(run_tc_lan_v6(&skel_tc, &err6).1, WAN2_CHAIN);
    assert_eq!(
        lookup_rt6_cache_l2_value(&skel_tc.maps, V6_SRC, V6_DST, 50000, 443, 6)
            .unwrap()
            .link_chain_id,
        WAN2_CHAIN
    );
    assert!(lookup_rt6_cache_value(&skel_tc.maps, LAN_CACHE, V6_SRC, V6_DST).is_none());

    // XDP LAN Route twin
    let pin_xdp = isolated_pin_root("l4-icmp-quoted-xdp");
    let maps = init_shared_maps_for_test(&pin_xdp);
    let mut b_xdp = XdpLanRouteSkelBuilder::default();
    b_xdp.object_builder_mut().pin_root_path(&pin_xdp).unwrap();
    let mut obj_xdp = std::mem::MaybeUninit::uninit();
    let mut open_xdp = b_xdp.open(&mut obj_xdp).unwrap();
    maps.reuse_route_cache(&mut open_xdp.maps.rt_cache_ctrl_map, &mut open_xdp.maps.rt_cache_arena);
    let lr = open_xdp.load().unwrap();
    seed_three_dst_ip_flows_v4(&maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&maps.rt6_flow_target_map);
    set_flow_l4_rules_with_map(&maps.flow_l4_rule_map, 0, &tcp_443_rule).unwrap();

    assert_eq!(run_xdp(&lr, &err4), (XDP_PASS, WAN2_CHAIN));
    assert_eq!(run_xdp(&lr, &err6), (XDP_PASS, WAN2_CHAIN));
    assert!(lookup_rt4_cache_value(&maps, LAN_CACHE, V4_SRC, V4_DST).is_none());
    assert!(lookup_rt6_cache_value(&maps, LAN_CACHE, V6_SRC, V6_DST).is_none());
}

// ── 8. Non-Default src_flow_id, 32nd Slot Boundary & High-Prio IP Frag Pass ─

#[test]
fn non_default_src_flow_32nd_slot_and_high_prio_ip_allows_frag_miss() {
    use landscape_common::domain::flow::ip_mark::FLOW_L4_MAX_RULES_PER_FLOW;

    let pin = isolated_pin_root("l4-slot32-srcflow");
    let mut b = TcLanIngressRouteSkelBuilder::default();
    b.object_builder_mut().pin_root_path(&pin).unwrap();
    let mut obj = std::mem::MaybeUninit::uninit();
    let skel = b.open(&mut obj).unwrap().load().unwrap();
    create_route4_cache_inner_map(&skel.maps, LAN_CACHE);
    create_route6_cache_inner_map(&skel.maps, LAN_CACHE);
    seed_three_dst_ip_flows_v4(&skel.maps.rt4_flow_target_map);
    seed_three_dst_ip_flows_v6(&skel.maps.rt6_flow_target_map);
    // Also seed target for non-default flow 3 (WAN1_CHAIN).
    seed_flow_targets_v4_with_mode(
        &skel.maps.rt4_flow_target_map,
        3,
        FlowBalanceMode::DstIp,
        &single_v4_target(WAN1_IFINDEX, WAN1_CHAIN, 1),
    );
    seed_flow_targets_v6_with_mode(
        &skel.maps.rt6_flow_target_map,
        3,
        FlowBalanceMode::DstIp,
        &single_v6_target(WAN1_IFINDEX, WAN1_CHAIN, 1),
    );

    // Classify SRC_MAC into non-default src_flow_id = 3.
    seed_flow_match_mac(&skel.maps.flow_match_map, SRC_MAC, 3);

    // Seed 32 distinct L4 rules on flow 3 (entries[0..32]); the 32nd slot (`entries[31]`)
    // matches TCP :60031 at priority 81 -> Redirect(Flow 5 / WAN2_CHAIN).
    let mut rules_32 = Vec::with_capacity(FLOW_L4_MAX_RULES_PER_FLOW);
    for i in 0..FLOW_L4_MAX_RULES_PER_FLOW {
        let port = 60000 + i as u16;
        let mark =
            if i + 1 == FLOW_L4_MAX_RULES_PER_FLOW { redirect_mark(5) } else { redirect_mark(6) };
        rules_32.push(PortMarkInfo {
            mark,
            protocol: L4ProtoMatch::Tcp,
            start_port: port,
            end_port: port,
            priority: 50 + i as u16,
            qos: 0,
        });
    }
    set_flow_l4_rules_with_map(&skel.maps.flow_l4_rule_map, 3, &rules_32).unwrap();

    // High-priority IP rule (prio 10 < entries[0].priority=50) on V4_DST_B / V6_DST_B -> Flow 6.
    create_inner_flow_match_map_v4(
        &skel.maps.flow4_ip_map,
        3,
        &[IpMarkInfo {
            mark: redirect_mark(6),
            cidr: IpConfig { ip: IpAddr::V4(V4_DST_B), prefix: 32 },
            priority: 10,
            qos: 0,
        }],
    )
    .unwrap();
    create_inner_flow_match_map_v6(
        &skel.maps.flow6_ip_map,
        3,
        &[IpMarkInfo {
            mark: redirect_mark(6),
            cidr: IpConfig { ip: IpAddr::V6(V6_DST_B), prefix: 128 },
            priority: 10,
            qos: 0,
        }],
    )
    .unwrap();

    // 1. 32nd slot (`entries[31]`, TCP :60031) on non-default src_flow_id = 3 matches Flow 5.
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_tcp(V4_SRC, V4_DST, 27001, 60031)).1, WAN2_CHAIN);
    assert_eq!(
        lookup_rt4_cache_l2_value(&skel.maps, V4_SRC, V4_DST, 27001, 60031, 6)
            .unwrap()
            .link_chain_id,
        WAN2_CHAIN
    );
    assert!(lookup_rt4_cache_value(&skel.maps, LAN_CACHE, V4_SRC, V4_DST).is_none());

    assert_eq!(run_tc_lan_v6(&skel, &ipv6_tcp(V6_SRC, V6_DST, 27001, 60031)).1, WAN2_CHAIN);
    assert_eq!(
        lookup_rt6_cache_l2_value(&skel.maps, V6_SRC, V6_DST, 27001, 60031, 6)
            .unwrap()
            .link_chain_id,
        WAN2_CHAIN
    );
    assert!(lookup_rt6_cache_value(&skel.maps, LAN_CACHE, V6_SRC, V6_DST).is_none());

    // 2. High-priority IP rule (prio 10 < 50) on DstIp Flow 6 allows untracked ROUTE_FRAG_MISS
    //    non-first fragment (preserving upstream DstIp behavior), while V4_DST / V6_DST without
    //    that high-priority IP rule drops fail-closed.
    assert_eq!(
        run_tc_lan_v4(&skel, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST_B, 0x9999)).1,
        WAN3_CHAIN
    );
    assert_eq!(
        run_tc_lan_v6(&skel, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST_B, 0x9999_aaaa)).1,
        WAN3_CHAIN
    );
    assert_eq!(run_tc_lan_v4(&skel, &ipv4_udp_frag_nonfirst(V4_SRC, V4_DST, 0x8888)).0, RET_SHOT);
    assert_eq!(
        run_tc_lan_v6(&skel, &ipv6_udp_frag_nonfirst(V6_SRC, V6_DST, 0x8888_bbbb)).0,
        RET_SHOT
    );
}
