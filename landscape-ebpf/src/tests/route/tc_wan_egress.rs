//! IPv4 whole-flow baseline for the WAN-egress route worker
//! `tc_route4_wan_egress` (tc_wan_egress_route.bpf.c).
//!
//! The workers cover the local path (ingress_ifindex == 0, flow verdict +
//! pick_wan) and — via the DIRECT_{V4,V6}_SLOT dispatch — the LAN-originated
//! handoff (tc_route4_wan_direct_egress skips the verdict and hands the
//! LAN-stamped flow id to pick_wan untouched; flow-0 default slots when the
//! mark carries no id); already forwarded frames enter via
//! tc_wan_egress_roots[chain] tail-call instead.
//! Each test runs the complete pipeline once — scan →
//! lan_redirect_check_in_wan_egress → flow_verdict → pick_wan_in_wan_egress —
//! and locks the current behaviour before any route rewrite.
//!
//! Baseline quirks locked here (see tc_wan_egress_route.bpf.c):
//!   * no slot target + default flow → TC_ACT_SHOT (same as the TC LAN worker);
//!   * a slot target on the egress device itself (ifindex == skb->ifindex)
//!     tail-calls into tc_wan_egress_roots[target chain]; with the root map
//!     empty (no chain assembled) the packet is dropped — root assembly is
//!     out of scope for these worker-level tests;
//!   * the docker slot branch never sets the forwarded cb flag;
//!   * the worker never writes any route cache;
//!   * F3 (in_wan_egress) skips WAN-typed lan entries with TC_ACT_OK.
//!
//! PROG_TEST_RUN verdict mapping: OK=0, UNSPEC=-1, SHOT=2, REDIRECT=7.
//! ctx.ifindex = 1 (loopback) so no real device is required; the
//! cross-link redirected handoffs leave L2 to the target link root; the
//! worker only stamps the forwarded cb and redirects.

use std::{
    net::{IpAddr, Ipv4Addr},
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
        Route4CacheValue, flow_dns::create_flow_dns_inner_map_v4,
        flow_wanip::create_inner_flow_match_map_v4, route::seed_flow_targets_v4,
    },
    tests::{
        TestSkb,
        helper::map::{
            LAN_CACHE, LAN_ROUTE_TYPE, ROUTE_TYPE_NEXTHOP, TARGET_IFINDEX, WAN_CACHE,
            WAN_ROUTE_TYPE, create_route4_cache_inner_map, insert_ip4_vmac,
            insert_route4_lan_entry, lookup_rt4_cache_l2_typed, lookup_rt4_cache_value,
            normal_mark, put_rt4_cache_l2_entry, seed_flow_match_ip_v4, seed_flow_match_mac,
        },
        isolated_pin_root,
        pkt::{simple_ipv4_tcp, simple_ipv6_tcp_syn},
    },
};

use crate::skel::tc_wan_egress_route::TcWanEgressRouteSkel;

const RET_OK: i32 = 0;
const RET_UNSPEC: i32 = -1;
const RET_SHOT: i32 = 2;
const RET_REDIRECT: i32 = 7;

const FLOW_REDIRECT_MARK: u32 = 0x0305; // action REDIRECT, flow id 5
const FLOW_DROP_MARK: u32 = 0x0200; // action DROP
const FLOW_DIRECT_MARK: u32 = 0x0100; // action DIRECT

/// Eth src mac of the packet_builder frames (match_flow_id_v4 reads it).
const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

/// skb->ifindex under PROG_TEST_RUN when ctx.ifindex <= 1 (loopback dev).
const LOOPBACK_IFINDEX: u32 = 1;

fn local_addr() -> Ipv4Addr {
    Ipv4Addr::from_str("192.168.1.10").unwrap()
}
fn remote_wan_addr() -> Ipv4Addr {
    Ipv4Addr::from_str("10.0.0.20").unwrap()
}
fn wan_gateway() -> Ipv4Addr {
    Ipv4Addr::from_str("100.64.0.2").unwrap()
}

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
        create_route4_cache_inner_map(&$skel.maps, LAN_CACHE);
    };
    ($pin:expr, $skel:ident, $l3_offset:expr) => {
        let pin_root = isolated_pin_root($pin);
        let mut builder = crate::skel::tc_wan_egress_route::TcWanEgressRouteSkelBuilder::default();
        builder.object_builder_mut().pin_root_path(&pin_root).unwrap();
        let mut open_object = std::mem::MaybeUninit::uninit();
        let mut open_skel = builder.open(&mut open_object).unwrap();
        open_skel.maps.rodata_data.as_deref_mut().unwrap().current_l3_offset = $l3_offset;
        let $skel = open_skel.load().unwrap();
        create_route4_cache_inner_map(&$skel.maps, LAN_CACHE);
    };
}

fn run_wan_egress(
    skel: &TcWanEgressRouteSkel<'_>,
    pkt: &[u8],
    ctx: &mut TestSkb,
) -> (i32, Vec<u8>, u32, u32, u32) {
    let mut out = vec![0_u8; pkt.len()];
    let mut ctx_out = TestSkb::default();
    let ret = skel
        .progs
        .tc_route4_wan_egress
        .test_run(ProgramInput {
            data_in: Some(pkt),
            data_out: Some(&mut out),
            context_in: Some(ctx.as_mut_bytes()),
            context_out: Some(ctx_out.as_mut_bytes()),
            ..Default::default()
        })
        .expect("run tc_route4_wan_egress")
        .return_value as i32;
    // TestSkb is packed: copy the asserted fields out explicitly.
    let mark = ctx_out.mark;
    let forwarded = ctx_out.cb[0] & 1;
    let chain_id = ctx_out.cb[1] >> 16;
    (ret, out, mark, forwarded, chain_id)
}

fn seed_flow_rule(skel: &TcWanEgressRouteSkel<'_>, dst: Ipv4Addr, mark: u32) {
    seed_flow_rule_under(skel, 0, dst, mark);
}

/// Seed flow `flow_id`'s ip-trie with a single dst rule.
fn seed_flow_rule_under(skel: &TcWanEgressRouteSkel<'_>, flow_id: u32, dst: Ipv4Addr, mark: u32) {
    let rules = vec![IpMarkInfo {
        mark: FlowMark::from(mark as u16),
        cidr: IpConfig { ip: IpAddr::V4(dst), prefix: 32 },
        priority: 100,
        qos: 0,
    }];
    create_inner_flow_match_map_v4(&skel.maps.flow4_ip_map, flow_id, &rules).unwrap();
}

fn seed_wan_slots(
    skel: &TcWanEgressRouteSkel<'_>,
    flow_id: u32,
    ifindex: u32,
    is_docker: bool,
    mac: Option<MacAddr>,
    chain: u16,
) {
    let mut info = RouteTargetInfo::dummy(ifindex, "test-wan", IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    info.mac = mac;
    info.is_docker = is_docker;
    info.gateway_ip = IpAddr::V4(wan_gateway());
    let targets = [(WanRouteTarget::link(chain, info), 1)];
    seed_flow_targets_v4(&skel.maps.rt4_flow_target_map, flow_id, &targets);
}

fn assert_no_route_cache(skel: &TcWanEgressRouteSkel<'_>) {
    assert!(
        lookup_rt4_cache_value(&skel.maps, LAN_CACHE, local_addr(), remote_wan_addr()).is_none()
    );
    assert!(
        lookup_rt4_cache_l2_typed(
            &skel.maps,
            WAN_CACHE,
            local_addr(),
            remote_wan_addr(),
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
fn wan_egress_default_flow_without_slot_target_drops() {
    load_skel!("tc-wan-eg-flow-default-drop", skel);
    assert_no_route_cache(&skel);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_SHOT, "default flow without slot target must drop");
    assert_eq!(
        mark,
        normal_mark(FlowMarkAction::KeepGoing, 0, false),
        "mark stays a Normal-layout zero mark"
    );
    assert_eq!(forwarded, 0);
}

#[test]
fn wan_egress_flow_redirect_sets_forwarded_cb() {
    load_skel!("tc-wan-eg-flow-redirect", skel);
    assert_no_route_cache(&skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 9);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, out, mark, forwarded, chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(out, pkt, "no mac rewrite expected for a mac-less slot target");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false), "mark = rule flow mark");
    assert_eq!(forwarded, 1, "pick_wan must set the forwarded cb flag");
    assert_eq!(chain_id, 9, "pick_wan must stash the target chain id in cb");
    let cached = lookup_rt4_cache_value(&skel.maps, LAN_CACHE, local_addr(), remote_wan_addr())
        .expect("egress pick_wan must populate LAN route cache");
    assert_eq!(cached.ifindex, TARGET_IFINDEX);
    assert_eq!(cached.link_chain_id, 9);
    assert_eq!(cached.mark_value, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn wan_egress_slot_with_mac_defers_header_rewrite_to_root() {
    load_skel!("tc-wan-eg-flow-mac", skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    let target_mac = MacAddr::from_str("02:22:33:44:55:66").unwrap();
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, Some(target_mac), 9);

    // Even with a resolvable gateway MAC, the route worker must leave L2 to
    // the target link's from-LAN egress root.
    let gw_mac = MacAddr::from_str("02:55:66:77:88:99").unwrap();
    let gw_dev = MacAddr::from_str("02:aa:bb:cc:dd:f0").unwrap();
    insert_ip4_vmac(&skel.maps.ip4_vmac, wan_gateway(), gw_mac, gw_dev, TARGET_IFINDEX);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, out, _mark, forwarded, chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(out, pkt, "the route worker must not rewrite Ethernet");
    assert_eq!(forwarded, 1, "cross-link handoff must enter the target root");
    assert_eq!(chain_id, 9, "target link chain id rides the forwarded cb");
}

#[test]
fn wan_egress_docker_slot_pushes_vlan_and_redirects() {
    load_skel!("tc-wan-eg-flow-docker", skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, true, None, 0);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, out, _mark, forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(out, pkt, "vlan tag is hwaccel-only under PROG_TEST_RUN");
    assert_eq!(forwarded, 0, "docker branch returns before the forwarded cb flag");
}

#[test]
fn wan_egress_same_device_target_tailcalls_into_empty_root_and_shots() {
    // A slot target on the egress device itself tail-calls into
    // tc_wan_egress_roots[0] (empty chain); with no chain assembled the
    // tail call fails and the worker falls back to TC_ACT_SHOT.
    load_skel!("tc-wan-eg-same-dev", skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, LOOPBACK_IFINDEX, false, None, 0);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, _mark, forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_SHOT, "empty egress root map → tail call falls through to SHOT");
    assert_eq!(forwarded, 0, "same-device branch never sets the forwarded flag");
}

// ---------------------------------------------------------------------------
// entry (tc_wan_egress_route) dispatch rows
// ---------------------------------------------------------------------------

/// Runs the entry prog; returns (ret, out, mark, forwarded, chain_id).
fn run_wan_egress_entry(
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
    let forwarded = ctx_out.cb[0] & 1;
    let chain_id = ctx_out.cb[1] >> 16;
    (ret, out, mark, forwarded, chain_id)
}

/// Registers the v4 route worker as the egress root of chain `chain`.
fn register_v4_root_at_chain(skel: &TcWanEgressRouteSkel<'_>, chain: u32) {
    let root_fd = skel.progs.tc_route4_wan_egress.as_fd().as_raw_fd();
    skel.maps
        .tc_wan_egress_roots
        .update(&chain.to_ne_bytes(), &root_fd.to_ne_bytes(), MapFlags::ANY)
        .unwrap();
}

#[test]
fn wan_egress_entry_forwarded_tailcalls_target_chain_root() {
    // FORWARDED cb + chain id: the entry tail-calls straight into
    // tc_wan_egress_roots[chain]; the registered root (the v4 worker
    // itself as a stand-in) completes the routing.
    load_skel!("tc-wan-eg-entry-fwd", skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 9);
    register_v4_root_at_chain(&skel, 9);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        cb: [1, 9 << 16, 0, 0, 0],
        ..Default::default()
    };
    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded, chain_id) = run_wan_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT, "entry → chain root → worker redirects");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 9, "chain id rides the cb untouched");
}

#[test]
fn wan_egress_entry_forwarded_with_empty_chain_shots() {
    // FORWARDED cb + chain id but no root assembled at that chain: the
    // tail call misses and the entry drops the packet.
    load_skel!("tc-wan-eg-entry-fwd-empty", skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 9);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        cb: [1, 9 << 16, 0, 0, 0],
        ..Default::default()
    };
    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, _mark, _forwarded, _chain_id) = run_wan_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_SHOT, "empty egress root map → tail call falls through to SHOT");
}

#[test]
fn wan_egress_entry_neigh_redirect_reentry_passes_through() {
    // bpf_redirect_neigh() may re-enter this egress hook while resolving the
    // neighbour.  The forwarded cb from the first pass must not cause a
    // second root/fallback loop; the re-entry returns UNSPEC and lets the
    // kernel carry the now-resolved skb.
    load_skel!("tc-wan-eg-entry-neigh-reentry", skel);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        cb: [1, 9 << 16, 0x4e483452, u32::from_ne_bytes(wan_gateway().octets()), LOOPBACK_IFINDEX],
        ..Default::default()
    };
    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, out, _mark, forwarded, chain_id) = run_wan_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_UNSPEC, "neigh-redirect re-entry bypasses the chain");
    assert_eq!(out, pkt);
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 9);

    ctx.cb[4] = TARGET_IFINDEX;
    assert_eq!(
        run_wan_egress_entry(&skel, &pkt, &mut ctx).0,
        RET_SHOT,
        "another interface must dispatch to its chain"
    );
}

#[test]
fn wan_egress_entry_lan_handoff_skips_verdict_and_honors_lan_flow() {
    // LAN-originated handoff (ingress_ifindex != 0, no XDP fast path on
    // the LAN iface): the entry dispatches to the DIRECT_V4 worker,
    // which skips the flow verdict and hands the LAN-stamped flow id to
    // pick_wan untouched.  Discrimination: flow 5's trie carries a DROP
    // rule — had the verdict run, the packet would drop — and only the
    // flow-5 slot is seeded.
    load_skel!("tc-wan-eg-entry-handoff", skel);
    seed_flow_rule_under(&skel, 5, remote_wan_addr(), FLOW_DROP_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 9);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 7,
        mark: FLOW_REDIRECT_MARK, // LAN side already chose flow 5
        ..Default::default()
    };
    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded, chain_id) = run_wan_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT, "preserved LAN flow id routes via its slot");
    assert_eq!(mark, FLOW_REDIRECT_MARK, "the direct worker never rewrites the mark");
    assert_eq!(forwarded, 1, "pick_wan sets the forwarded flag");
    assert_eq!(chain_id, 9, "flow-5 slot target chain rides the cb");
}

#[test]
fn wan_egress_entry_lan_handoff_without_flow_id_uses_default_slots() {
    // LAN matched no flow rule: the mark carries no flow id and pick_wan
    // falls back to the flow-0 default slots.
    load_skel!("tc-wan-eg-entry-handoff-default", skel);
    seed_wan_slots(&skel, 0, TARGET_IFINDEX, false, None, 9);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 7,
        ..Default::default()
    };
    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded, chain_id) = run_wan_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT, "flow-0 default slot routes the handoff");
    assert_eq!(mark, 0, "the direct worker never rewrites the mark");
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 9);
}

#[test]
fn wan_egress_entry_bridged_container_keep_going_runs_flow_verdict_for_nat1_and_redirect() {
    // Bridged container traffic (e.g. sing-box via docker0/veth) arrives at
    // WAN TC egress with ingress_ifindex != 0, cb forwarded == 0, and
    // SO_MARK = 2 (FLOW_KEEP_GOING, flow_id = 2). The entry MUST run
    // route4_flow_verdict() so flow4_ip_map[2] rules (allow_reuse_port / NAT1
    // or redirect to a pinned WAN flow) actually take effect.
    load_skel!("tc-wan-eg-entry-bridge-nat1", skel);
    let nat1_keep_going = normal_mark(FlowMarkAction::KeepGoing, 2, true);
    seed_flow_rule_under(&skel, 2, remote_wan_addr(), nat1_keep_going);
    seed_wan_slots(&skel, 2, TARGET_IFINDEX, false, None, 12);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 7,
        mark: 2, // FLOW_KEEP_GOING + flow_id 2
        ..Default::default()
    };
    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded, chain_id) = run_wan_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT, "bridged container flow 2 must route via flow 2 slot");
    // FlowMark::from(KeepGoing) clears the low flow_id byte on encode, while
    // route4_flow_verdict() stamps the resolved flow_id (2) back into the mark
    // alongside the allow_reuse_port (NAT1) bit from flow4_ip_map[2].
    assert_eq!(
        mark,
        nat1_keep_going | 2,
        "route4_flow_verdict must preserve flow_id 2 and stamp allow_reuse_port (NAT1) bit from flow4_ip_map[2]"
    );
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 12);

    // Same bridged container path when flow4_ip_map[2] redirects to flow 6 with NAT1.
    load_skel!("tc-wan-eg-entry-bridge-redir", skel_redir);
    let redir_flow6_nat1 = normal_mark(FlowMarkAction::Redirect, 6, true);
    seed_flow_rule_under(&skel_redir, 2, remote_wan_addr(), redir_flow6_nat1);
    seed_wan_slots(&skel_redir, 6, TARGET_IFINDEX, false, None, 14);

    let mut ctx2 = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 7,
        mark: 2,
        ..Default::default()
    };
    let (ret, _out, mark, forwarded, chain_id) = run_wan_egress_entry(&skel_redir, &pkt, &mut ctx2);
    assert_eq!(ret, RET_REDIRECT, "flow 2 rule redirecting to flow 6 must route via flow 6 slot");
    assert_eq!(mark, redir_flow6_nat1);
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 14);
}

#[test]
fn wan_egress_entry_bridged_container_unmarked_classifies_via_flow_match_map() {
    // Unmarked bridged container traffic (ingress_ifindex != 0, mark = 0)
    // must still classify via flow_match_map and evaluate that flow's rules.
    load_skel!("tc-wan-eg-entry-bridge-match", skel);
    seed_flow_match_ip_v4(&skel.maps.flow_match_map, local_addr(), CLIENT_MAC, 5);
    seed_flow_rule_under(&skel, 5, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 15);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 7,
        mark: 0,
        ..Default::default()
    };
    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded, chain_id) = run_wan_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 15);
}

#[test]
fn wan_egress_entry_lan_handoff_direct_action_still_skips_verdict() {
    // A LAN handoff with terminal FLOW_DIRECT mark must continue taking
    // TC_EGRESS_DIRECT_V4_SLOT and skip flow_verdict (flow 0 carries DROP).
    load_skel!("tc-wan-eg-entry-handoff-direct", skel);
    seed_flow_rule_under(&skel, 0, remote_wan_addr(), FLOW_DROP_MARK);
    seed_wan_slots(&skel, 0, TARGET_IFINDEX, false, None, 9);

    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 7,
        mark: FLOW_DIRECT_MARK,
        ..Default::default()
    };
    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded, chain_id) = run_wan_egress_entry(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT, "terminal FLOW_DIRECT handoff must skip verdict");
    assert_eq!(mark, FLOW_DIRECT_MARK);
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 9);
}

#[test]
fn wan_egress_entry_local_traffic_runs_verdict() {
    // Locally generated (ingress_ifindex == 0): the normal worker runs
    // the verdict (flow-0 trie rule redirects to flow 5's slot).
    load_skel!("tc-wan-eg-entry-local", skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 9);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded, chain_id) =
        run_wan_egress_entry(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1);
    assert_eq!(chain_id, 9);
}

// ---------------------------------------------------------------------------
// lan_redirect_check_in_wan_egress rows (F3)
// ---------------------------------------------------------------------------

#[test]
fn wan_egress_lan_entry_other_iface_redirects_before_verdict() {
    load_skel!("tc-wan-eg-lan-nomac", skel);
    assert_no_route_cache(&skel);
    insert_route4_lan_entry(
        &skel.maps.rt4_lan_map,
        32,
        remote_wan_addr(),
        Ipv4Addr::from_str("192.168.1.99").unwrap(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT, "mac-less LAN entry on another iface plain-redirects");
    assert_eq!(mark, 0, "F3 return path leaves the mark untouched");
}

#[test]
fn wan_egress_lan_entry_own_addr_hands_to_stack() {
    load_skel!("tc-wan-eg-lan-self", skel);
    insert_route4_lan_entry(
        &skel.maps.rt4_lan_map,
        32,
        remote_wan_addr(),
        remote_wan_addr(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, _mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret, RET_UNSPEC);
}

#[test]
fn wan_egress_wan_typed_entry_falls_through_to_pick_wan() {
    // F3 skips WAN-typed entries with TC_ACT_OK, but unlike a real match the
    // packet then continues into flow verdict + pick_wan, where the default
    // flow has no slot -> SHOT.
    load_skel!("tc-wan-eg-wan-entry", skel);
    insert_route4_lan_entry(
        &skel.maps.rt4_lan_map,
        32,
        remote_wan_addr(),
        Ipv4Addr::from_str("192.168.1.0").unwrap(),
        WAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret, RET_SHOT);
    assert_eq!(mark, normal_mark(FlowMarkAction::KeepGoing, 0, false), "mark keeps the zero mark");
}

#[test]
fn wan_egress_flow_drop_shots_with_untouched_mark() {
    // FLOW_DROP verdict returns before the mark-source write.
    load_skel!("tc-wan-eg-flow-drop", skel);
    assert_no_route_cache(&skel);
    seed_flow_rule(&skel, remote_wan_addr(), 0x0200); // action DROP

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_SHOT, "FLOW_DROP rule must drop");
    assert_eq!(mark, 0, "drop returns before the mark-source write");
}

#[test]
fn wan_egress_lan_entry_with_mac_rewrites_header() {
    // F3 LAN-type with has_mac: dst mac from ip4_vmac[daddr], src mac from
    // the entry, then plain redirect.
    load_skel!("tc-wan-eg-lan-mac", skel);
    let entry_mac = [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa];
    insert_route4_lan_entry(
        &skel.maps.rt4_lan_map,
        32,
        remote_wan_addr(),
        Ipv4Addr::from_str("192.168.1.99").unwrap(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        true,
        entry_mac,
    );
    let host_mac = MacAddr::from_str("02:11:22:33:44:55").unwrap();
    let dev_mac = MacAddr::from_str("02:aa:bb:cc:dd:ee").unwrap();
    insert_ip4_vmac(&skel.maps.ip4_vmac, remote_wan_addr(), host_mac, dev_mac, TARGET_IFINDEX);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(&out[0..6], &host_mac.octets(), "dst = ip_mac[daddr].mac");
    assert_eq!(&out[6..12], &entry_mac, "src = lan entry mac_addr");
    assert_eq!(&out[12..14], &[0x08, 0x00]);
    assert_eq!(mark, 0, "returned before the mark-source write");
}

#[test]
fn wan_egress_lan_entry_with_mac_without_ip_mac_falls_to_neigh() {
    // F3 has_mac entry with no ip4_vmac[daddr]: like F1, the check ends in
    // the bpf_redirect_neigh fallback (param = daddr) instead of falling
    // through to the verdict.
    load_skel!("tc-wan-eg-lan-macmiss", skel);
    insert_route4_lan_entry(
        &skel.maps.rt4_lan_map,
        32,
        remote_wan_addr(),
        Ipv4Addr::from_str("192.168.1.99").unwrap(),
        LAN_ROUTE_TYPE,
        TARGET_IFINDEX,
        true,
        [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa],
    );
    // no ip4_vmac entry for daddr

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT, "neigh fallback still redirects");
    assert_eq!(out, pkt, "no rewrite happened");
    assert_eq!(mark, 0, "returned before the mark-source write");
}

#[test]
fn wan_egress_broadcast_dst_hands_to_stack() {
    load_skel!("tc-wan-eg-bcast", skel);
    let pkt = simple_ipv4_tcp(local_addr(), Ipv4Addr::BROADCAST);
    let (ret, _out, _mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret, RET_UNSPEC);
}

#[test]
fn wan_egress_flow_redirect_without_slot_target_drops() {
    // pick_wan slot-miss with flow_id != 0 → SHOT, even though the flow rule
    // matched. The mark is already stamped when the drop happens.
    load_skel!("tc-wan-eg-flow-noslot", skel);
    assert_no_route_cache(&skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    // rt4_flow_target_map intentionally left empty for flow 5

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, out, mark, forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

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
fn wan_egress_lan_entry_same_iface_hands_to_stack() {
    // F3 hairpin guard: entry ifindex == skb->ifindex → UNSPEC before any
    // mark/verdict work.
    load_skel!("tc-wan-eg-lan-hairpin", skel);
    assert_no_route_cache(&skel);
    insert_route4_lan_entry(
        &skel.maps.rt4_lan_map,
        32,
        remote_wan_addr(),
        Ipv4Addr::from_str("192.168.1.99").unwrap(),
        LAN_ROUTE_TYPE,
        LOOPBACK_IFINDEX,
        false,
        [0; 6],
    );

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_UNSPEC, "entry pointing at the egress device itself");
    assert_eq!(out, pkt);
    assert_eq!(mark, 0, "returned before the mark-source write");
}

#[test]
fn wan_egress_lan_entry_nexthop_resolves_gateway_mac() {
    load_skel!("tc-wan-eg-lan-nexthop", skel);
    let entry_mac = [0x02, 0xee, 0xdd, 0xcc, 0xbb, 0xaa];
    insert_route4_lan_entry(
        &skel.maps.rt4_lan_map,
        32,
        remote_wan_addr(),
        Ipv4Addr::from_str("192.168.1.1").unwrap(), // nexthop address
        ROUTE_TYPE_NEXTHOP,
        TARGET_IFINDEX,
        true,
        entry_mac,
    );
    let gw_mac = MacAddr::from_str("02:55:66:77:88:99").unwrap();
    let gw_dev = MacAddr::from_str("02:aa:bb:cc:dd:f0").unwrap();
    insert_ip4_vmac(
        &skel.maps.ip4_vmac,
        Ipv4Addr::from_str("192.168.1.1").unwrap(),
        gw_mac,
        gw_dev,
        TARGET_IFINDEX,
    );

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT);
    // store_mac_v4(dst = ip_mac[nexthop].mac, src = lan entry mac_addr)
    assert_eq!(&out[0..6], &gw_mac.octets());
    assert_eq!(&out[6..12], &entry_mac);
    assert_eq!(&out[12..14], &[0x08, 0x00]);
    assert_eq!(mark, 0, "returned before the mark-source write");
}

// ---------------------------------------------------------------------------
// flow_verdict: FLOW_DIRECT + DNS rules + flow_match classification
// ---------------------------------------------------------------------------

#[test]
fn wan_egress_flow_direct_resets_flow_id_to_default() {
    // FLOW_DIRECT semantics: the action survives but the flow id is reset to
    // 0, so pick_wan resolves through flow 0's slots while the ip-trie rule
    // was matched under the *incoming* flow id (5 here, via ctx.mark).
    load_skel!("tc-wan-eg-flow-direct", skel);
    seed_flow_rule_under(&skel, 5, remote_wan_addr(), FLOW_DIRECT_MARK);
    seed_wan_slots(&skel, 0, TARGET_IFINDEX, false, None, 0);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 0,
        mark: 5, // incoming flow id from an earlier stage
        ..Default::default()
    };
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut ctx);

    assert_eq!(ret, RET_REDIRECT);
    assert_eq!(mark, normal_mark(FlowMarkAction::Direct, 0, false), "DIRECT mark with reset id");
}

#[test]
fn wan_egress_dns_rule_redirects_when_no_ip_rule() {
    // DNS rule row: with an empty ip-trie, the dns mark alone drives the
    // verdict.
    load_skel!("tc-wan-eg-dns-only", skel);
    assert_no_route_cache(&skel);
    create_flow_dns_inner_map_v4(
        &skel.maps.flow4_dns_map,
        0,
        &[FlowMarkInfo {
            ip: IpAddr::V4(remote_wan_addr()),
            mark: FLOW_REDIRECT_MARK,
            priority: 100,
            qos: 0,
        }],
    );
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 0);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT, "dns-only rule must drive the redirect");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1);
}

#[test]
fn wan_egress_dns_rule_lower_or_equal_priority_wins() {
    // The dns comparison is `dns.priority <= priority`: with equal
    // priorities the dns rule overrides the ip rule.
    load_skel!("tc-wan-eg-dns-wins", skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK); // ip priority 100
    create_flow_dns_inner_map_v4(
        &skel.maps.flow4_dns_map,
        0,
        &[FlowMarkInfo {
            ip: IpAddr::V4(remote_wan_addr()),
            mark: FLOW_DROP_MARK,
            priority: 100, // equal → dns wins
            qos: 0,
        }],
    );

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_SHOT, "dns rule with equal priority must win");
    assert_eq!(mark, 0, "drop returns before the mark-source write");
}

#[test]
fn wan_egress_dns_rule_higher_priority_loses_to_ip_rule() {
    load_skel!("tc-wan-eg-dns-loses", skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK); // ip priority 100
    create_flow_dns_inner_map_v4(
        &skel.maps.flow4_dns_map,
        0,
        &[FlowMarkInfo {
            ip: IpAddr::V4(remote_wan_addr()),
            mark: FLOW_DROP_MARK,
            priority: 200, // higher → ip rule wins
            qos: 0,
        }],
    );
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 0);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT, "lower-priority dns rule must not override");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn wan_egress_flow_match_by_src_mac_selects_flow() {
    // match_flow_id_v4 MAC row: the sender's mac classifies the packet into
    // flow 5, whose rules/slots apply even though ctx.mark is 0.
    load_skel!("tc-wan-eg-class-mac", skel);
    assert_no_route_cache(&skel);
    seed_flow_match_mac(&skel.maps.flow_match_map, CLIENT_MAC, 5);
    seed_flow_rule_under(&skel, 5, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 0);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT, "mac-classified flow 5 must drive the redirect");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn wan_egress_flow_match_by_src_ip_selects_flow() {
    // match_flow_id_v4 IP row: same classification via the /32 src address.
    // The key mirrors the BPF construction (mac[4..6] union-tail leak, see
    // crate::tests::helper::map::seed_flow_match_ip_v4).
    load_skel!("tc-wan-eg-class-ip", skel);
    assert_no_route_cache(&skel);
    seed_flow_match_ip_v4(&skel.maps.flow_match_map, local_addr(), CLIENT_MAC, 5);
    seed_flow_rule_under(&skel, 5, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 0);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT, "ip-classified flow 5 must drive the redirect");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
}

#[test]
fn wan_egress_preserves_mark_type_tag() {
    // A SkipRouteAndStage tag (chain id in the low 16 bits) must pass the
    // egress verdict untouched: with no rule matching, the verdict keeps
    // the input mark and the tag bits survive.
    load_skel!("tc-wan-eg-flow-tagkeep", skel);
    assert_no_route_cache(&skel);

    let tag_mark = u32::from(SocketMark::new(MarkType::SkipRouteAndStage { chain_id: 0x1234 }, 0));
    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let mut ctx = TestSkb {
        ifindex: LOOPBACK_IFINDEX,
        ingress_ifindex: 0,
        mark: tag_mark,
        ..Default::default()
    };
    let (ret, _out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut ctx);

    // verdict resolves flow id 0x1234 & 0xFF = 0x34, no slot seeded → drop
    assert_eq!(ret, RET_SHOT);
    assert_eq!(mark, tag_mark, "the mark-type tag must pass egress unchanged");
}

// ---------------------------------------------------------------------------
// pick_wan has_mac + gateway-miss deferral
// ---------------------------------------------------------------------------

#[test]
fn wan_egress_slot_with_mac_gateway_miss_defers_to_root() {
    // A missing gateway MAC is no longer resolved at the route worker; the
    // target link's root retries the lookup and arms NEIGH_FALLBACK if needed.
    load_skel!("tc-wan-eg-flow-gwmiss", skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    let target_mac = MacAddr::from_str("02:22:33:44:55:66").unwrap();
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, Some(target_mac), 9);
    // no ip4_vmac entry for the slot gate address

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, out, mark, forwarded, chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_REDIRECT, "cross-link handoff still redirects");
    assert_eq!(out, pkt, "the route worker must not rewrite Ethernet");
    assert_eq!(mark, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(forwarded, 1, "the cb flag must target the link root");
    assert_eq!(chain_id, 9);
}

// ---------------------------------------------------------------------------
// broadcast sub-rows + non-IPv4/truncated frames
// ---------------------------------------------------------------------------

#[test]
fn wan_egress_unspecified_and_multicast_dst_hands_to_stack() {
    // is_broadcast_ip4 sub-rows beyond 255.255.255.255: 0.0.0.0 and the
    // 224.0.0.0/4 multicast range are "broadcast-like".
    load_skel!("tc-wan-eg-bcast-subrows", skel);
    for dst in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::from_str("224.0.0.1").unwrap()] {
        let pkt = simple_ipv4_tcp(local_addr(), dst);
        let (ret, _out, _mark, _forwarded, _chain_id) =
            run_wan_egress(&skel, &pkt, &mut egress_ctx());
        assert_eq!(ret, RET_UNSPEC, "{dst} must hand to the stack like broadcast");
    }
}

#[test]
fn wan_egress_ipv6_frame_hands_to_stack() {
    // route4_read_context_from_scan non-v4 row.
    load_skel!("tc-wan-eg-v6frame", skel);
    let pkt = simple_ipv6_tcp_syn(
        std::net::Ipv6Addr::from_str("fd00::10").unwrap(),
        std::net::Ipv6Addr::from_str("fd00::20").unwrap(),
    );
    let (ret, out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret, RET_OK, "v6 frame must pass the v4 worker");
    assert_eq!(out, pkt);
    assert_eq!(mark, 0);
}

#[test]
fn wan_egress_truncated_ip_header_passes_to_stack() {
    // read_context truncation row: the rodata l3 offset overruns the L3
    // header read → SHOT, mapped to "pass" (PROG_TEST_RUN rejects short
    // frames).
    load_skel!("tc-wan-eg-runt", skel, 15);
    let mut pkt = vec![0xff_u8; 14 + 20]; // eth + full-size "IP" payload
    pkt[12] = 0x08;
    pkt[13] = 0x00;

    let (ret, out, mark, _forwarded, _chain_id) = run_wan_egress(&skel, &pkt, &mut egress_ctx());

    assert_eq!(ret, RET_OK, "truncated IP header must pass, not drop");
    assert_eq!(out, pkt);
    assert_eq!(mark, 0);
}

#[test]
fn wan_egress_cache_pins_local_flow_across_cross_and_same_wan() {
    load_skel!("tc-wan-eg-cache-pin", skel);
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_REDIRECT_MARK);
    seed_wan_slots(&skel, 5, TARGET_IFINDEX, false, None, 9);

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());

    // 1. Cold packet on WAN1 (ifindex=1) resolves flow 5 -> TARGET_IFINDEX (11), chain 9.
    let (ret1, _out1, mark1, fwd1, chain1) = run_wan_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret1, RET_REDIRECT);
    assert_eq!(mark1, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(fwd1, 1);
    assert_eq!(chain1, 9);

    // Replace rule with FLOW_DROP and clear flow-5 target bank: subsequent packets
    // can ONLY succeed via the cached egress verdict.
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_DROP_MARK);
    seed_flow_targets_v4(&skel.maps.rt4_flow_target_map, 5, &[]);

    // 2. Warm packet still arriving on WAN1 (ifindex=1) redirects to TARGET_IFINDEX via cache.
    let (ret2, _out2, mark2, fwd2, chain2) = run_wan_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret2, RET_REDIRECT, "warm cross-WAN packet must redirect from cache");
    assert_eq!(mark2, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(fwd2, 1);
    assert_eq!(chain2, 9);

    // 3. If multipath default routing hands a later packet directly to TARGET_IFINDEX,
    // `cached.ifindex == skb->ifindex` tail-calls straight into `tc_wan_egress_roots[9]`
    // (empty here -> SHOT, with `mark` already stamped and `forwarded == 0`, proving no
    // self-redirect loop!).
    let mut same_wan_ctx = TestSkb {
        ifindex: TARGET_IFINDEX,
        ingress_ifindex: 0,
        ..Default::default()
    };
    let (ret3, _out3, mark3, fwd3, _chain3) = run_wan_egress(&skel, &pkt, &mut same_wan_ctx);
    assert_eq!(ret3, RET_SHOT, "same-WAN cache hit must tail-call tc_wan_egress_roots[9]");
    assert_eq!(mark3, normal_mark(FlowMarkAction::Redirect, 5, false));
    assert_eq!(fwd3, 0, "same-WAN cache hit must not self-redirect");
}

#[test]
fn wan_egress_honors_wan_pin_and_drops_when_pinned_ifindex_zero() {
    load_skel!("tc-wan-eg-wan-pin", skel);
    // Competing policy rule points to flow 5 / Drop, while WAN_PIN pins to chain 12 on TARGET_IFINDEX.
    seed_flow_rule(&skel, remote_wan_addr(), FLOW_DROP_MARK);
    put_rt4_cache_l2_entry(
        &skel.maps,
        WAN_CACHE,
        local_addr(),
        remote_wan_addr(),
        12345,
        443,
        6,
        Route4CacheValue {
            ifindex: TARGET_IFINDEX,
            link_chain_id: 12,
            ..Default::default()
        },
    );

    let pkt = simple_ipv4_tcp(local_addr(), remote_wan_addr());
    let (ret, _out, _mark, fwd, chain) = run_wan_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret, RET_REDIRECT, "WAN_PIN must steer egress before flow_verdict");
    assert_eq!(fwd, 1);
    assert_eq!(chain, 12);

    // Unresolved WAN_PIN (`ifindex == 0`) must drop instead of falling back to another WAN.
    put_rt4_cache_l2_entry(
        &skel.maps,
        WAN_CACHE,
        local_addr(),
        remote_wan_addr(),
        12345,
        443,
        6,
        Route4CacheValue {
            ifindex: 0,
            link_chain_id: 12,
            ..Default::default()
        },
    );
    let (ret_drop, _, _, _, _) = run_wan_egress(&skel, &pkt, &mut egress_ctx());
    assert_eq!(ret_drop, RET_SHOT, "WAN_PIN with ifindex==0 must drop");
}
