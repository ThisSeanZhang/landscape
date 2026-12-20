//! v6 baseline for the `tc_route6_wan_egress` worker. Mirrors
//! `tc_wan_egress.rs`; v6 specifics are called out inline.

use std::{
    net::{IpAddr, Ipv6Addr},
    os::fd::{AsFd, AsRawFd},
    str::FromStr,
};

use landscape_common::{
    domain::flow::{
        FlowMarkInfo,
        ip_mark::{IpConfig, IpMarkInfo},
        mark::{FlowMark, FlowMarkAction, MarkType, SocketMark},
    },
    net::MacAddr,
    route::{RouteTargetInfo, WanRouteTarget},
};
use libbpf_rs::{
    MapCore, MapFlags, ProgramInput,
    skel::{OpenSkel, SkelBuilder as _},
};
use zerocopy::IntoBytes;

use crate::{
    maps::{
        Route6CacheValue, flow_dns::create_flow_dns_inner_map_v6,
        flow_wanip::create_inner_flow_match_map_v6, route::seed_flow_targets_v6,
    },
    tests::{
        TestSkb,
        helper::map::{
            LAN_CACHE, LAN_ROUTE_TYPE, ROUTE_TYPE_NEXTHOP, TARGET_IFINDEX, WAN_CACHE,
            WAN_ROUTE_TYPE, create_route6_cache_inner_map, gateway_addr, insert_ip6_vmac,
            insert_route6_lan_entry, local_addr, lookup_rt6_cache_l2_typed, lookup_rt6_cache_value,
            normal_mark, put_rt6_cache_l2_entry, remote_addr,
        },
        isolated_pin_root,
        pkt::simple_ipv6_tcp_syn,
    },
};

use crate::skel::tc_wan_egress_route::TcWanEgressRouteSkel;

const RET_OK: i32 = 0;
const RET_UNSPEC: i32 = -1;
const RET_SHOT: i32 = 2;
const RET_REDIRECT: i32 = 7;

const FLOW_REDIRECT_MARK: u32 = 0x0305; // action REDIRECT, flow id 5
const FLOW_DIRECT_MARK: u32 = 0x0100; // action DIRECT

/// skb->ifindex under PROG_TEST_RUN when ctx.ifindex <= 1 (loopback dev).
const LOOPBACK_IFINDEX: u32 = 1;

fn egress_ctx() -> TestSkb {
    // locally generated: no ingress ifindex, no mark
    TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 0,
        ..Default::default()
    }
}

macro_rules! load_skel {
    ($pin:expr, $skel:ident) => {
        let pin_root = isolated_pin_root($pin);
        let mut builder = crate::skel::tc_wan_egress_route::TcWanEgressRouteSkelBuilder::default();
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = std::mem::MaybeUninit::uninit();
        let $skel = builder.open(&mut open_object).unwrap().load().unwrap();
        create_route6_cache_inner_map(&$skel.maps, LAN_CACHE);
    };
    ($pin:expr, $skel:ident, $l3_offset:expr) => {
        let pin_root = isolated_pin_root($pin);
        let mut builder = crate::skel::tc_wan_egress_route::TcWanEgressRouteSkelBuilder::default();
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = std::mem::MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        open_skel.maps.rodata_data.as_deref_mut().unwrap().current_l3_offset = $l3_offset;
        let $skel = open_skel.load().unwrap();
        create_route6_cache_inner_map(&$skel.maps, LAN_CACHE);
    };
}

fn run_wan6_egress(
    skel: &TcWanEgressRouteSkel<'_>,
    pkt: &[u8],
    ctx: &mut TestSkb,
) -> (i32, Vec<u8>, u32, u32, u32) {
    let mut out = vec![0_u8; pkt.len()];
    let mut ctx_out = TestSkb::default();
    let ret = skel
        .progs
        .tc_route6_wan_egress
        .test_run(ProgramInput {
            data_in: Some(pkt),
            data_out: Some(&mut out),
            context_in: Some(ctx.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            ..Default::default()
        })
        .expect("run tc_route6_wan_egress")
        .return_value as i32;
    let mark = ctx_out.mark;
    let forwarded = ctx_out.cb[0];
    let chain_id = ctx_out.cb[1] >> 16;
    (ret, out, mark, forwarded, chain_id)
}

fn seed_flow_rule(skel: &TcWanEgressRouteSkel<'_>, dst: Ipv6Addr, mark: u32) {
    seed_flow_rule_under(skel, 0, dst, mark);
}

/// Seed flow `flow_id`'s ip-trie with a single dst rule.
fn seed_flow_rule_under(skel: &TcWanEgressRouteSkel<'_>, flow_id: u32, dst: Ipv6Addr, mark: u32) {
    let rules = vec![IpMarkInfo {
        mark: FlowMark::from(mark as u16),
        cidr: IpConfig { ip: IpAddr::V6(dst), prefix: 128 },
        priority: 100,
        qos: 0,
    }];
    create_inner_flow_match_map_v6(&skel.maps.flow6_ip_map, flow_id, &rules).unwrap();
}

fn seed_wan_slots(
    skel: &TcWanEgressRouteSkel<'_>,
    flow_id: u32,
    ifindex: u32,
    is_docker: bool,
    mac: Option<MacAddr>,
    chain: u16,
) {
    let mut info = RouteTargetInfo::dummy(ifindex, "test-wan", IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    info.mac = mac;
    info.is_docker = is_docker;
    info.gateway_ip = IpAddr::V6(gateway_addr());
    let targets = [(WanRouteTarget::link(chain, info), 1)];
    seed_flow_targets_v6(&skel.maps.rt6_flow_target_map, flow_id, &targets);
}

fn assert_no_route_cache(skel: &TcWanEgressRouteSkel<'_>) {
    assert!(lookup_rt6_cache_value(&skel.maps, LAN_CACHE, local_addr(), remote_addr()).is_none());
    assert!(
        lookup_rt6_cache_l2_typed(
            &skel.maps,
            WAN_CACHE,
            local_addr(),
            remote_addr(),
            12345,
            443,
            6
        )
        .is_none()
    );
}

// ---------------------------------------------------------------------------
// flow verdict + pick_wan
// ---------------------------------------------------------------------------

#[test]
fn wan6_egress_default_flow_without_slot_target_drops() {
    load_skel!("tc-wan6-eg-default-drop", skel);
    assert_no_route_cache(&skel);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_SHOT, "default flow without slot target must drop");
    assert_eq!(
        mark,
        normal_mark(FlowMarkAction::KeepGoing, 0, false),
        "mark stays a Normal-layout zero mark"
    );
    assert_eq!(forwarded, 0);
}

#[test]
fn wan6_egress_flow_redirect_sets_forwarded_cb() {
    load_skel!("tc-wan6-eg-flow-redirect", skel);
    assert_no_route_cache(&skel);
    seed_flow_rule(&skel, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 11);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, forwarded, chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(out, pkt, "no mac rewrite expected for a mac-less slot target");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false), "mark = rule flow mark");
    assert_eq!(forwarded, 1, "pick_wan must set the forwarded cb flag");
    assert_eq!(chain_id, 11, "pick_wan must stash the target chain id in cb");
    let cached = lookup_rt6_cache_value(&skel.maps, LAN_CACHE, local_addr(), remote_addr())
        .expect("v6 egress pick_wan must populate LAN route cache");
    assert_eq!(cached.ifindex, TARGET_IFINDEX);
    assert_eq!(cached.link_chain_id, 11);
    assert_eq!(cached.mark_value, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn wan6_egress_flow_drop_shots_with_untouched_mark() {
    load_skel!("tc-wan6-eg-flow-drop", skel);
    assert_no_route_cache(&skel);
    seed_flow_rule(&skel, remote_addr(), 0x0200); // action DROP

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_SHOT, "FLOW_DROP rule must drop");
    assert_eq!(mark, 0, "drop returns before the mark-source write");
}

#[test]
fn wan6_egress_flow_redirect_without_slot_target_drops() {
    load_skel!("tc-wan6-eg-flow-noslot", skel);
    assert_no_route_cache(&skel);
    seed_flow_rule(&skel, remote_addr(), FLOW_REDIRECT_MARK);
    // rt6_flow_target_map intentionally left empty for flow 5

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_SHOT, "matched flow without slots must drop");
    assert_eq!(out, pkt);
    assert_eq!(
        mark,
        normal_mark(FlowMarkAction::Redirect, 5, false),
        "mark is stamped before pick_wan drops"
    );
    assert_eq!(forwarded, 0);
}

#[test]
fn wan6_egress_slot_with_mac_redirects_without_rewrite() {
    load_skel!("tc-wan6-eg-flow-mac", skel);
    seed_flow_rule(&skel, remote_addr(), FLOW_REDIRECT_MARK);
    let target_mac = MacAddr::from_str("02:22:33:44:55:66").unwrap();
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, Some(target_mac), 0);

    let gw_mac = MacAddr::from_str("02:55:66:77:88:99").unwrap();
    let gw_dev = MacAddr::from_str("02:aa:bb:cc:dd:f0").unwrap();
    insert_ip6_vmac(&skel.maps.ip6_vmac, gateway_addr(), gw_mac, gw_dev, TARGET_IFINDEX);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, _mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(out, pkt, "the target link's egress root owns the Ethernet rewrite");
}

#[test]
fn wan6_egress_docker_slot_pushes_vlan_and_redirects() {
    load_skel!("tc-wan6-eg-flow-docker", skel);
    seed_flow_rule(&skel, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, true, None, 0);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, _mark, forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(out, pkt, "vlan push only sets the hwaccel tag under test_run");
    assert_eq!(forwarded, 0, "docker branch returns before the forwarded cb flag");
}

#[test]
fn wan6_egress_same_device_target_tailcalls_into_empty_root_and_shots() {
    load_skel!("tc-wan6-eg-sameif", skel);
    seed_flow_rule(&skel, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, LOOPBACK_IFINDEX, false, None, 0);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, _mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_SHOT, "empty root prog array after the tail call → SHOT");
    assert_eq!(out, pkt);
}

// ---------------------------------------------------------------------------
// entry (tc_wan_egress_route) dispatch rows
// ---------------------------------------------------------------------------

/// Runs the entry prog; returns (ret, out, mark, forwarded, chain_id).
fn run_wan6_egress_entry(
    skel: &TcWanEgressRouteSkel<'_>,
    pkt: &[u8],
    ctx: &mut TestSkb,
) -> (i32, Vec<u8>, u32, u32, u32) {
    let mut out = vec![0_u8; pkt.len()];
    let mut ctx_out = TestSkb::default();
    let ret = skel
        .progs
        .tc_wan_egress_route
        .test_run(ProgramInput {
            data_in: Some(pkt),
            data_out: Some(&mut out),
            context_in: Some(ctx.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            ..Default::default()
        })
        .expect("run tc_wan_egress_route")
        .return_value as i32;
    let mark = ctx_out.mark;
    let forwarded = ctx_out.cb[0];
    let chain_id = ctx_out.cb[1] >> 16;
    (ret, out, mark, forwarded, chain_id)
}

/// Registers the v6 route worker as the egress root of chain `chain`.
fn register_v6_root_at_chain(skel: &TcWanEgressRouteSkel<'_>, chain: u32) {
    let root_fd = skel.progs.tc_route6_wan_egress.as_fd().as_raw_fd();
    skel.maps
        .tc_wan_egress_roots
        .update(&chain.to_ne_bytes(), &root_fd.to_ne_bytes(), MapFlags::ANY)
        .unwrap();
}

#[test]
fn wan6_egress_entry_forwarded_tailcalls_target_chain_root() {
    // FORWARDED cb + chain id: the entry tail-calls straight into
    // tc_wan_egress_roots[chain]; the registered root (the v6 worker
    // itself as a stand-in) completes the routing.
    load_skel!("tc-wan6-eg-entry-fwd", skel);
    seed_flow_rule(&skel, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 11);
    register_v6_root_at_chain(&skel, 11);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        cb: [1, 11 << 16, 0, 0, 0],
        ..Default::default()
    };
    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, forwarded, chain_id) = run_wan6_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT, "entry → chain root → worker redirects");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 11, "chain id rides the cb untouched");
}

#[test]
fn wan6_egress_entry_forwarded_with_empty_chain_shots() {
    // FORWARDED cb + chain id but no root assembled at that chain: the
    // tail call misses and the entry drops the packet.
    load_skel!("tc-wan6-eg-entry-fwd-empty", skel);
    seed_flow_rule(&skel, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 11);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        cb: [1, 11 << 16, 0, 0, 0],
        ..Default::default()
    };
    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, _mark, _forwarded, _chain_id) = run_wan6_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_SHOT, "empty egress root map → tail call falls through to SHOT");
}

#[test]
fn wan6_egress_entry_lan_handoff_skips_verdict_and_honors_lan_flow() {
    // LAN-originated handoff (ingress_ifindex != 0): the entry
    // dispatches to the DIRECT_V6 worker, which skips the flow verdict
    // and hands the LAN-stamped flow id to pick_wan untouched.
    // Discrimination: flow 5's trie carries a DROP rule — had the
    // verdict run, the packet would drop — and only the flow-5 slot is
    // seeded.
    load_skel!("tc-wan6-eg-entry-handoff", skel);
    seed_flow_rule_under(&skel, 5, remote_addr(), 0x0200); // action DROP
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 11);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 7,
        mark: FLOW_REDIRECT_MARK, // LAN side already chose flow 5
        ..Default::default()
    };
    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, forwarded, chain_id) = run_wan6_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT, "preserved LAN flow id routes via its slot");
    assert_eq!(mark, FLOW_REDIRECT_MARK, "the direct worker never rewrites the mark");
    assert_eq!(forwarded, 1, "pick_wan sets the forwarded flag");
    assert_eq!(chain_id, 11, "flow-5 slot target chain rides the cb");
}

#[test]
fn wan6_egress_entry_lan_handoff_without_flow_id_uses_default_slots() {
    // LAN matched no flow rule: the mark carries no flow id and pick_wan
    // falls back to the flow-0 default slots.
    load_skel!("tc-wan6-eg-entry-handoff-default", skel);
    seed_wan_slots(&skel, 0, TARGET_IFINDEX, false, None, 11);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 7,
        ..Default::default()
    };
    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, forwarded, chain_id) = run_wan6_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT, "flow-0 default slot routes the handoff");
    assert_eq!(mark, 0, "the direct worker never rewrites the mark");
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 11);
}

#[test]
fn wan6_egress_entry_bridged_container_keep_going_runs_flow_verdict() {
    // Symmetric v6 regression test: bridged container traffic arriving with
    // ingress_ifindex != 0 and mark = 2 (FLOW_KEEP_GOING) must run
    // route6_flow_verdict() so flow6_ip_map[2] rules (allow_reuse_port /
    // redirect) take effect.
    load_skel!("tc-wan6-eg-entry-bridge-nat1", skel);
    let nat1_keep_going = normal_mark(FlowMarkAction::KeepGoing, 2, true);
    seed_flow_rule_under(&skel, 2, remote_addr(), nat1_keep_going);
    seed_wan_slots(&skel, 2, TARGET_IFINDEX, false, None, 13);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 7,
        mark: 2,
        ..Default::default()
    };
    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, forwarded, chain_id) = run_wan6_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT);
    // FlowMark::from(KeepGoing) clears the low flow_id byte on encode, while
    // route6_flow_verdict() stamps the resolved flow_id (2) back into the mark
    // alongside the allow_reuse_port (NAT1) bit from flow6_ip_map[2].
    assert_eq!(mark, nat1_keep_going | 2);
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 13);
}

#[test]
fn wan6_egress_entry_local_traffic_runs_verdict() {
    // Locally generated (ingress_ifindex == 0): the normal worker runs
    // the verdict (flow-0 trie rule redirects to flow 5's slot).
    load_skel!("tc-wan6-eg-entry-local", skel);
    seed_flow_rule(&skel, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 11);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, forwarded, chain_id) =
        run_wan6_egress_entry(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 11);
}

// ---------------------------------------------------------------------------
// rt6_lan_map (lan_redirect_check_in_wan_egress) rows
// ---------------------------------------------------------------------------

#[test]
fn wan6_egress_lan_entry_other_iface_redirects_before_verdict() {
    load_skel!("tc-wan6-eg-lan-nomac", skel);
    assert_no_route_cache(&skel);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::99").unwrap(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT, "mac-less LAN entry on another iface plain-redirects");
    assert_eq!(mark, 0, "returned before the mark-source write");
}

#[test]
fn wan6_egress_lan_entry_own_addr_hands_to_stack() {
    load_skel!("tc-wan6-eg-lan-own", skel);
    assert_no_route_cache(&skel);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        remote_addr(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_UNSPEC, "LAN-typed entry for the target address itself");
    assert_eq!(mark, 0);
}

#[test]
fn wan6_egress_wan_typed_entry_falls_through_to_pick_wan() {
    // F3 skips WAN-typed entries with TC_ACT_OK, then the packet continues
    // into verdict + pick_wan where the default flow has no slot → SHOT.
    load_skel!("tc-wan6-eg-wan-entry", skel);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::1").unwrap(),
        WAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_SHOT);
    assert_eq!(mark, normal_mark(FlowMarkAction::KeepGoing, 0, false), "mark keeps the zero mark");
}

#[test]
fn wan6_egress_lan_entry_same_iface_hands_to_stack() {
    // F3 hairpin guard: entry ifindex == skb->ifindex → UNSPEC.
    load_skel!("tc-wan6-eg-lan-hairpin", skel);
    assert_no_route_cache(&skel);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::99").unwrap(),
        LAN_ROUTE_TYPE,
        LOOPBACK_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_UNSPEC, "entry pointing at the egress device itself");
    assert_eq!(out, pkt);
    assert_eq!(mark, 0, "returned before the mark-source write");
}

#[test]
fn wan6_egress_lan_entry_nexthop_resolves_gateway_mac() {
    load_skel!("tc-wan6-eg-lan-nexthop", skel);
    let entry_mac = [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa];
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::1").unwrap(), // nexthop address
        ROUTE_TYPE_NEXTHOP,
        TARGET_IFINDEX,
        true,
        entry_mac,
    );
    let gw_mac = MacAddr::from_str("02:55:66:77:88:99").unwrap();
    let gw_dev = MacAddr::from_str("02:aa:bb:cc:dd:f0").unwrap();
    insert_ip6_vmac(
        &skel.maps.ip6_vmac,
        Ipv6Addr::from_str("fd00::1").unwrap(),
        gw_mac,
        gw_dev,
        TARGET_IFINDEX,
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(&out[0..6], &gw_mac.octets());
    assert_eq!(&out[6..12], &entry_mac);
    assert_eq!(&out[12..14], &[0x86, 0xdd]);
    assert_eq!(mark, 0, "returned before the mark-source write");
}

#[test]
fn wan6_egress_lan_entry_with_mac_rewrites_header() {
    load_skel!("tc-wan6-eg-lan-mac", skel);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::99").unwrap(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        true,
        [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa],
    );
    let host_mac = MacAddr::from_str("02:11:22:33:44:55").unwrap();
    let dev_mac = MacAddr::from_str("02:aa:bb:cc:dd:ee").unwrap();
    insert_ip6_vmac(&skel.maps.ip6_vmac, remote_addr(), host_mac, dev_mac, TARGET_IFINDEX);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(&out[0..6], &host_mac.octets(), "dst = ip_mac[daddr].mac");
    assert_eq!(&out[6..12], &[0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa], "src = lan entry mac_addr");
    assert_eq!(&out[12..14], &[0x86, 0xdd]);
    assert_eq!(mark, 0, "returned before the mark-source write");
}

#[test]
fn wan6_egress_lan_entry_with_mac_without_ip_mac_falls_to_neigh() {
    // F3 has_mac entry with no ip6_vmac[daddr]: like F1, the check ends in
    // the bpf_redirect_neigh fallback instead of falling to the verdict.
    load_skel!("tc-wan6-eg-lan-macmiss", skel);
    insert_route6_lan_entry(
        &skel.maps.rt6_lan_map,
        128,
        remote_addr(),
        Ipv6Addr::from_str("fd00::99").unwrap(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        true,
        [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa],
    );
    // no ip6_vmac entry for daddr

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT, "neigh fallback still redirects");
    assert_eq!(out, pkt, "no rewrite happened");
    assert_eq!(mark, 0, "returned before the mark-source write");
}

#[test]
fn wan6_egress_multicast_dst_hands_to_stack() {
    // v6-specific: multicast and link-local targets pass through F3.
    load_skel!("tc-wan6-eg-mcast", skel);
    let pkt = simple_ipv6_tcp_syn(local_addr(), Ipv6Addr::from_str("ff02::1").unwrap());
    let (ret, _out, _mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret, RET_UNSPEC);
}

#[test]
fn wan6_egress_link_local_dst_hands_to_stack() {
    // is_broadcast_ip6 row 2: fe80::/10 link-local targets (the multicast
    // row above only covers ff00::/8).
    load_skel!("tc-wan6-eg-linklocal", skel);
    let pkt = simple_ipv6_tcp_syn(local_addr(), Ipv6Addr::from_str("fe80::1").unwrap());
    let (ret, out, _mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret, RET_UNSPEC);
    assert_eq!(out, pkt);
}

// ---------------------------------------------------------------------------
// flow_verdict: FLOW_DIRECT + DNS rules
// ---------------------------------------------------------------------------

#[test]
fn wan6_egress_flow_direct_resets_flow_id_to_default() {
    // FLOW_DIRECT resets the flow id to 0: the rule matches under the
    // *incoming* flow id (5 via ctx.mark) but pick_wan uses flow 0's slots.
    load_skel!("tc-wan6-eg-flow-direct", skel);
    let rules = vec![IpMarkInfo {
        mark: FlowMark::from(FLOW_DIRECT_MARK as u16),
        cidr: IpConfig { ip: IpAddr::V6(remote_addr()), prefix: 128 },
        priority: 100,
        qos: 0,
    }];
    create_inner_flow_match_map_v6(&skel.maps.flow6_ip_map, 5, &rules).unwrap();
    seed_wan_slots(&skel, 0, TARGET_IFINDEX, false, None, 0);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 0,
        mark: 5, // incoming flow id from an earlier stage
        ..Default::default()
    };
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(mark, normal_mark(FlowMarkAction::Direct, 0, false), "DIRECT mark with reset id");
}

#[test]
fn wan6_egress_dns_rule_redirects_when_no_ip_rule() {
    // DNS rule row: with an empty ip-trie, the dns mark alone drives the
    // verdict (the priority-comparison rows are locked by the v4 egress and
    // v6 lan-ingress twins — same inlined route6_flow_verdict).
    load_skel!("tc-wan6-eg-dns-only", skel);
    assert_no_route_cache(&skel);
    create_flow_dns_inner_map_v6(
        &skel.maps.flow6_dns_map,
        0,
        &[FlowMarkInfo {
            ip: IpAddr::V6(remote_addr()),
            mark: FLOW_REDIRECT_MARK,
            priority: 100,
            qos: 0,
        }],
    );
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 0);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, mark, forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT, "dns-only rule must drive the redirect");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1);
}

#[test]
fn wan6_egress_preserves_mark_type_tag() {
    // A SkipRouteAndStage tag (chain id in the low 16 bits) must pass the
    // egress verdict untouched: with no rule matching, the verdict keeps
    // the input mark and the tag bits survive.
    load_skel!("tc-wan6-eg-flow-tagkeep", skel);
    assert_no_route_cache(&skel);

    let tag_mark = u32::from(SocketMark::new(MarkType::SkipRouteAndStage { chain_id: 0x1234 }, 0));
    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 0,
        mark: tag_mark,
        ..Default::default()
    };
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut ctx);

    // verdict resolves flow id 0x1234 & 0xFF = 0x34, no slot seeded → drop
    assert_eq!(ret, RET_SHOT);
    assert_eq!(mark, tag_mark, "the mark-type tag must pass egress unchanged");
}

// ---------------------------------------------------------------------------
// pick_wan has_mac + gateway-miss fallback
// ---------------------------------------------------------------------------

#[test]
fn wan6_egress_slot_with_mac_ignores_missing_gateway_mac() {
    // pick_wan only selects the link; a missing ip6_vmac entry for the gate
    // address no longer affects the redirect.
    load_skel!("tc-wan6-eg-flow-gwmiss", skel);
    seed_flow_rule(&skel, remote_addr(), FLOW_REDIRECT_MARK);
    let target_mac = MacAddr::from_str("02:22:33:44:55:66").unwrap();
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, Some(target_mac), 0);
    // no ip6_vmac entry for the slot gate address

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, out, mark, forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(out, pkt, "no rewrite happened");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1, "the cb flag is stamped before the redirect");
}

// ---------------------------------------------------------------------------
// truncated frames
// ---------------------------------------------------------------------------

#[test]
fn wan6_egress_truncated_ip6_header_passes_to_stack() {
    // read_context truncation row (v6): the rodata l3 offset overruns the L3
    // header read → SHOT, mapped to "pass" (PROG_TEST_RUN rejects short
    // frames).
    load_skel!("tc-wan6-eg-runt", skel, 15);
    let mut pkt = vec![0xff_u8; 14 + 40]; // eth + full-size "ip6" payload
    pkt[12] = 0x86;
    pkt[13] = 0xdd;

    let (ret, out, mark, _forwarded, _chain_id) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_OK, "truncated ip6 header must pass, not drop");
    assert_eq!(out, pkt);
    assert_eq!(mark, 0);
}

#[test]
fn wan6_egress_cache_pins_local_flow_across_cross_and_same_wan() {
    load_skel!("tc-wan6-eg-cache-pin", skel);
    seed_flow_rule(&skel, remote_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 11);

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());

    let (ret1, _out1, mark1, fwd1, chain1) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret1, RET_REDIRECT);
    assert_eq!(mark1, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(fwd1, 1);
    assert_eq!(chain1, 11);

    // Replace rule with FLOW_DROP and clear flow-5 target bank.
    seed_flow_rule(&skel, remote_addr(), 0x0200);
    seed_flow_targets_v6(&skel.maps.rt6_flow_target_map, 5, &[]);

    let (ret2, _out2, mark2, fwd2, chain2) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret2, RET_REDIRECT, "warm cross-WAN v6 packet must redirect from cache");
    assert_eq!(mark2, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(fwd2, 1);
    assert_eq!(chain2, 11);

    let mut same_wan_ctx = TestSkb {
        ifindex: TARGET_IFINDEX,
        ingress_ifindex: 0,
        ..Default::default()
    };
    let (ret3, _out3, mark3, fwd3, _chain3) = run_wan6_egress(&skel, &pkt, &mut same_wan_ctx);
    assert_eq!(ret3, RET_SHOT, "same-WAN v6 cache hit must tail-call tc_wan_egress_roots[11]");
    assert_eq!(mark3, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(fwd3, 0, "same-WAN v6 cache hit must not self-redirect");
}

#[test]
fn wan6_egress_honors_wan_pin_and_drops_when_pinned_ifindex_zero() {
    load_skel!("tc-wan6-eg-wan-pin", skel);
    seed_flow_rule(&skel, remote_addr(), 0x0200);
    put_rt6_cache_l2_entry(
        &skel.maps,
        WAN_CACHE,
        local_addr(),
        remote_addr(),
        12345,
        443,
        6,
        Route6CacheValue {
            ifindex: TARGET_IFINDEX,
            link_chain_id: 14,
            ..Default::default()
        },
    );

    let pkt = simple_ipv6_tcp_syn(local_addr(), remote_addr());
    let (ret, _out, _mark, fwd, chain) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret, RET_REDIRECT, "v6 WAN_PIN must steer egress before flow_verdict");
    assert_eq!(fwd, 1);
    assert_eq!(chain, 14);

    put_rt6_cache_l2_entry(
        &skel.maps,
        WAN_CACHE,
        local_addr(),
        remote_addr(),
        12345,
        443,
        6,
        Route6CacheValue {
            ifindex: 0,
            link_chain_id: 14,
            ..Default::default()
        },
    );
    let (ret_drop, _, _, _, _) = run_wan6_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret_drop, RET_SHOT, "v6 WAN_PIN with ifindex==0 must drop");
}
