//! Per-rule CAKE QoS (tin) classification through the v4 LAN-ingress route
//! worker: `route4_flow_verdict` precedence (IP vs DNS vs L4), `QOS_UNSET`
//! inheritance, the `skb->priority` tin encoding, and cache-hit replay.
//!
//! The tin minor written into `skb->priority` is the semantic class
//! (Bulk=1, BestEffort=2, Video=3, Voice=4). The WAN egress exit later folds
//! it with the link's cake handle: `skb->priority = ((0x100+chain)<<16)|minor`,
//! matching `net/sched/sch_cake.c:cake_select_tin()` (`TC_H_MAJ(prio) ==
//! sch->handle` and the minor indexes `tin_order`, which for `diffserv4` is
//! `bulk_order = {1,0,2,3}` — so minor 1=Bulk, 2=BestEffort, 3=Video, 4=Voice).

use std::{
    net::{IpAddr, Ipv4Addr},
    str::FromStr,
};

use landscape_common::{
    domain::flow::{
        FlowMarkInfo, QOS_UNSET,
        ip_mark::{IpConfig, IpMarkInfo, L4ProtoMatch, PortMarkInfo},
        mark::{FlowMark, FlowMarkAction},
    },
    route::{RouteTargetInfo, WanRouteTarget},
};
use libbpf_rs::{
    ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::IntoBytes;

use crate::{
    maps::{
        flow_dns::create_flow_dns_inner_map_v4,
        flow_wanip::{create_inner_flow_match_map_v4, set_flow_l4_rules_with_map},
        route::seed_flow_targets_v4,
    },
    tests::{
        TestSkb,
        helper::map::{
            LAN_CACHE, TARGET_IFINDEX, WAN_IFINDEX, create_route4_cache_inner_map, normal_mark,
        },
        isolated_pin_root,
        pkt::simple_ipv4_tcp,
    },
};

use crate::skel::tc_lan_ingress_route::TcLanIngressRouteSkel;

const RET_REDIRECT: i32 = 7;
const LOOPBACK_IFINDEX: u32 = 1;

/// action REDIRECT, flow id 5.
const FLOW_REDIRECT_MARK: u32 = 0x0305;

const BULK: u8 = 1;
const BEST_EFFORT: u8 = 2;
const VIDEO: u8 = 3;
const VOICE: u8 = 4;

fn client() -> Ipv4Addr {
    Ipv4Addr::from_str("192.168.1.10").unwrap()
}
fn remote() -> Ipv4Addr {
    Ipv4Addr::from_str("10.0.0.20").unwrap()
}
fn wan_gateway() -> Ipv4Addr {
    Ipv4Addr::from_str("100.64.0.2").unwrap()
}

fn lan_ctx() -> TestSkb {
    TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: WAN_IFINDEX,
        ..Default::default()
    }
}

macro_rules! load_skel {
    ($pin:expr, $skel:ident) => {
        let pin_root = isolated_pin_root($pin);
        let mut builder =
            crate::skel::tc_lan_ingress_route::TcLanIngressRouteSkelBuilder::default();
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = std::mem::MaybeUninit::uninit();
        let $skel = builder.open(&mut open_object).unwrap().load().unwrap();
        create_route4_cache_inner_map(&$skel.maps, LAN_CACHE);
    };
}

/// Run the v4 LAN-ingress worker once; return (verdict, mark, skb->priority).
fn run(skel: &TcLanIngressRouteSkel<'_>, pkt: &[u8], ctx: &mut TestSkb) -> (i32, u32, u32) {
    let mut out = vec![0_u8; pkt.len()];
    let mut ctx_out = TestSkb::default();
    let ret = skel
        .progs
        .tc_route4_lan_ingress
        .test_run(ProgramInput {
            data_in: Some(pkt),
            data_out: Some(&mut out),
            context_in: Some(ctx.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            ..Default::default()
        })
        .expect("run tc_route4_lan_ingress")
        .return_value as i32;
    (ret, ctx_out.mark, ctx_out.priority)
}

/// The CAKE tin our datapath encoded into the low nibble of `skb->priority`.
fn tin(priority: u32) -> u8 {
    (priority & 0xF) as u8
}

fn ip_rules(qos: u8) -> Vec<IpMarkInfo> {
    vec![IpMarkInfo {
        mark: FlowMark::from(FLOW_REDIRECT_MARK as u16),
        cidr: IpConfig { ip: IpAddr::V4(remote()), prefix: 32 },
        priority: 100,
        qos,
    }]
}

fn dns_rules(qos: u8, priority: u16) -> Vec<FlowMarkInfo> {
    vec![FlowMarkInfo {
        ip: IpAddr::V4(remote()),
        mark: FLOW_REDIRECT_MARK,
        priority,
        qos,
    }]
}

fn l4_rules(qos: u8) -> Vec<PortMarkInfo> {
    vec![PortMarkInfo {
        mark: FlowMark::from(FLOW_REDIRECT_MARK as u16),
        protocol: L4ProtoMatch::Tcp,
        start_port: 443,
        end_port: 443,
        priority: 50,
        qos,
    }]
}

/// Fill every slot of `flow_id` with a single WAN target so REDIRECT succeeds.
fn seed_target(skel: &TcLanIngressRouteSkel<'_>, flow_id: u32) {
    let mut info =
        RouteTargetInfo::dummy(TARGET_IFINDEX, "test-wan", IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    info.gateway_ip = IpAddr::V4(wan_gateway());
    let targets = [(WanRouteTarget::link(0, info), 1)];
    seed_flow_targets_v4(&skel.maps.rt4_flow_target_map, flow_id, &targets);
}

// ---------------------------------------------------------------------------
// IP vs DNS precedence
// ---------------------------------------------------------------------------

#[test]
fn dns_equal_priority_overrides_ip_qos() {
    // The DNS comparison is `dns.priority <= priority`, so an equal-priority
    // DNS rule wins the verdict *and* its qos: Voice, not the IP rule's Video.
    load_skel!("qos-dns-tie", skel);
    create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, 0, &ip_rules(VIDEO)).unwrap();
    create_flow_dns_inner_map_v4(&skel.maps.flow4_dns_map, 0, &dns_rules(VOICE, 100));
    seed_target(&skel, 5);

    let pkt = simple_ipv4_tcp(client(), remote());
    let (ret, mark, priority) = run(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(tin(priority), VOICE, "equal-priority DNS rule must supply its qos");
}

#[test]
fn higher_priority_dns_loses_and_ip_qos_is_kept() {
    // A DNS rule with a *higher* (larger) priority number loses; the IP rule's
    // Video class must survive.
    load_skel!("qos-dns-loses", skel);
    create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, 0, &ip_rules(VIDEO)).unwrap();
    create_flow_dns_inner_map_v4(&skel.maps.flow4_dns_map, 0, &dns_rules(VOICE, 200));
    seed_target(&skel, 5);

    let pkt = simple_ipv4_tcp(client(), remote());
    let (ret, _mark, priority) = run(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(tin(priority), VIDEO, "losing DNS rule must not clobber the IP qos");
}

// ---------------------------------------------------------------------------
// L4 override / inheritance
// ---------------------------------------------------------------------------

#[test]
fn l4_rule_with_qos_overrides_ip_qos() {
    load_skel!("qos-l4-override", skel);
    create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, 0, &ip_rules(VIDEO)).unwrap();
    set_flow_l4_rules_with_map(&skel.maps.flow_l4_rule_map, 0, &l4_rules(BULK)).unwrap();
    seed_target(&skel, 5);

    // simple_ipv4_tcp uses dst port 443, matching the L4 rule.
    let pkt = simple_ipv4_tcp(client(), remote());
    let (ret, _mark, priority) = run(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(tin(priority), BULK, "a port rule that sets qos must override IP/DNS");
}

#[test]
fn l4_rule_qos_unset_inherits_ip_qos() {
    // `QOS_UNSET` must not override: the L4 rule inherits the IP rule's Video.
    load_skel!("qos-l4-inherit", skel);
    create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, 0, &ip_rules(VIDEO)).unwrap();
    set_flow_l4_rules_with_map(&skel.maps.flow_l4_rule_map, 0, &l4_rules(QOS_UNSET)).unwrap();
    seed_target(&skel, 5);

    let pkt = simple_ipv4_tcp(client(), remote());
    let (ret, _mark, priority) = run(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(tin(priority), VIDEO, "QOS_UNSET L4 rule must inherit the inherited qos");
}

// ---------------------------------------------------------------------------
// Unset / unclassified and DNS-only inheritance
// ---------------------------------------------------------------------------

#[test]
fn dns_qos_is_inherited_when_ip_unset() {
    load_skel!("qos-ip-unset", skel);
    create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, 0, &ip_rules(QOS_UNSET)).unwrap();
    create_flow_dns_inner_map_v4(&skel.maps.flow4_dns_map, 0, &dns_rules(VOICE, 100));
    seed_target(&skel, 5);

    let pkt = simple_ipv4_tcp(client(), remote());
    let (ret, _mark, priority) = run(&skel, &pkt, &mut lan_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(tin(priority), VOICE, "unset IP rule must let DNS supply the qos");
}

#[test]
fn all_rules_unset_encodes_unclassified() {
    // Nothing selects a class: the datapath must normalise skb->priority to 0
    // so a recycled skb cannot leak a stale tin into the exit fold.
    load_skel!("qos-unclassified", skel);
    create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, 0, &ip_rules(QOS_UNSET)).unwrap();
    seed_target(&skel, 5);

    let pkt = simple_ipv4_tcp(client(), remote());
    let mut ctx = TestSkb { priority: 0xdead_beef, ..lan_ctx() };
    let (ret, mark, priority) = run(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(tin(priority), 0, "unclassified traffic must carry tin 0");
    assert_eq!(priority, 0, "tc_apply_qos_priority normalises unclassified to 0");
}

// ---------------------------------------------------------------------------
// Cache-hit replay
// ---------------------------------------------------------------------------

#[test]
fn cache_hit_replays_cached_qos_into_priority() {
    // First packet: slow path classifies (Video) and writes the LAN cache with
    // the tin packed into flags. Second identical packet: the cache fast path
    // must re-apply that tin to skb->priority without re-running the verdict.
    load_skel!("qos-cache-replay", skel);
    create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, 0, &ip_rules(VIDEO)).unwrap();
    seed_target(&skel, 5);

    let pkt = simple_ipv4_tcp(client(), remote());

    let (ret1, _mark1, priority1) = run(&skel, &pkt, &mut lan_ctx());
    assert_eq!(ret1, RET_REDIRECT);
    assert_eq!(tin(priority1), VIDEO, "slow path encodes the classified tin");

    // Poison the classification: with the IP rule gone a slow path would fall
    // back to the default flow (no target) and fail. Only the cache fast path
    // can still redirect — and it must replay the cached Video tin from flags.
    create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, 0, &[]).unwrap();

    let (ret2, mark2, priority2) = run(&skel, &pkt, &mut lan_ctx());
    assert_eq!(ret2, RET_REDIRECT, "second packet must take the cache fast path");
    assert_eq!(mark2, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(tin(priority2), VIDEO, "cache hit must replay the cached tin");
}
