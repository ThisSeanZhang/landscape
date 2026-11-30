//! Webserver-facing flow-verdict tracing: `trace_flow_match`, `trace_flow_verdict`,
//! per-flow rule lookups (`flow4/6_*` maps) and route-cache consistency checks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use landscape_common::{
    domain::flow::config::FlowBalanceMode,
    domain::flow::mark::FlowMark,
    domain::flow::trace::{
        CacheEntryView, CacheTrace, EgressTargetView, EgressTrace, FlowMatchRequest,
        FlowMatchResult, FlowMatchSource, FlowRuleMatchResult, FlowVerdictRequest,
        FlowVerdictResult, FlowVerdictSource, LanRouteMatch, LanRouteMatchKind, RouteCacheLayer,
        SingleVerdictResult,
    },
};
use libbpf_rs::{MapCore, MapFlags};
use zerocopy::{FromBytes, IntoBytes};

use super::cache::{LAN_CACHE, RouteCache};
use super::selector::{TARGET_TYPE_FIVE_TUPLE, header_type, header_zone};
use super::types::{
    ROUTE_MAX_TARGETS, Route4LanInfoRaw, Route4LanKey, Route6LanInfoRaw, Route6LanKey,
    RouteTargetBank, RouteTargetSelector,
};
use crate::{
    LANDSCAPE_IPV4_TYPE, LANDSCAPE_IPV6_TYPE,
    maps::{
        FlowDnsMatchKeyV4, FlowDnsMatchKeyV6, FlowDnsMatchValueV4, FlowDnsMatchValueV6,
        FlowIpTrieKeyV4, FlowIpTrieKeyV6, FlowIpTrieValueV4, FlowIpTrieValueV6, FlowMatchKey,
        LandscapeMapPath,
    },
};

const FLOW_ENTRY_MODE_MAC: u8 = 0;
const FLOW_ENTRY_MODE_IP: u8 = 1;
const FLOW_ID_MASK: u32 = 0x000000FF;
const FLOW_ACTION_MASK: u32 = 0x00007F00;

const ROUTE_TYPE_LAN: u8 = 0;
const ROUTE_TYPE_NEXTHOP: u8 = 1;
const ROUTE_TYPE_WAN: u8 = 2;

const ROUTE_L4_PROTO_PORTLESS: u8 = 0xff;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const TRACE_L2_SCAN_LIMIT: usize = 16;
pub(crate) fn pick_effective_flow(
    flow_id_by_mac: Option<u32>,
    flow_id_by_ip: Option<u32>,
    ip_source: FlowMatchSource,
) -> (u32, FlowMatchSource) {
    if let Some(flow_id) = flow_id_by_ip {
        return (flow_id, ip_source);
    }

    if let Some(flow_id) = flow_id_by_mac {
        return (flow_id, FlowMatchSource::Mac);
    }

    (0, FlowMatchSource::Default)
}

/// Step 1: Match source client → flow_id
#[allow(clippy::field_reassign_with_default)]
pub fn trace_flow_match(paths: &LandscapeMapPath, req: FlowMatchRequest) -> FlowMatchResult {
    let flow_match_map = match libbpf_rs::MapHandle::from_pinned_path(&paths.flow_match_map) {
        Ok(map) => map,
        Err(e) => {
            tracing::error!("Failed to open flow_match_map: {e:?}");
            return FlowMatchResult {
                flow_id_by_mac: None,
                flow_id_by_ip: None,
                flow_id_by_ipv4: None,
                flow_id_by_ipv6: None,
                effective_flow_id: 0,
                effective_flow_id_v4: 0,
                effective_flow_id_v6: 0,
                effective_flow_source: FlowMatchSource::Default,
                effective_flow_source_v4: FlowMatchSource::Default,
                effective_flow_source_v6: FlowMatchSource::Default,
            };
        }
    };

    // MAC match
    let flow_id_by_mac = if let Some(mac) = &req.src_mac {
        let mut key = FlowMatchKey::default();
        key.prefixlen = 80; // FLOW_MAC_MATCH_LEN
        key.l3_protocol = 0;
        key.is_match_ip = FLOW_ENTRY_MODE_MAC;
        key.set_src_mac(mac.octets());

        match flow_match_map.lookup(key.as_bytes(), MapFlags::ANY) {
            Ok(Some(val)) => u32::read_from_bytes(&val).ok(),
            _ => None,
        }
    } else {
        None
    };

    // IPv4 match
    let flow_id_by_ipv4 = if let Some(ipv4) = &req.src_ipv4 {
        let mut key = FlowMatchKey::default();
        key.prefixlen = 64; // FLOW_IP_IPV4_MATCH_LEN
        key.l3_protocol = LANDSCAPE_IPV4_TYPE;
        key.is_match_ip = FLOW_ENTRY_MODE_IP;
        key.set_src_ipv4_be(ipv4.to_bits());

        match flow_match_map.lookup(key.as_bytes(), MapFlags::ANY) {
            Ok(Some(val)) => u32::read_from_bytes(&val).ok(),
            _ => None,
        }
    } else {
        None
    };

    // IPv6 match
    let flow_id_by_ipv6 = if let Some(ipv6) = &req.src_ipv6 {
        let mut key = FlowMatchKey::default();
        key.prefixlen = 160; // FLOW_IP_IPV6_MATCH_LEN
        key.l3_protocol = LANDSCAPE_IPV6_TYPE;
        key.is_match_ip = FLOW_ENTRY_MODE_IP;
        key.set_src_ipv6(*ipv6);

        match flow_match_map.lookup(key.as_bytes(), MapFlags::ANY) {
            Ok(Some(val)) => u32::read_from_bytes(&val).ok(),
            _ => None,
        }
    } else {
        None
    };

    // IP match: IPv4 takes precedence over IPv6
    let flow_id_by_ip = flow_id_by_ipv4.or(flow_id_by_ipv6);
    let (effective_flow_id_v4, effective_flow_source_v4) =
        pick_effective_flow(flow_id_by_mac, flow_id_by_ipv4, FlowMatchSource::Ipv4);
    let (effective_flow_id_v6, effective_flow_source_v6) =
        pick_effective_flow(flow_id_by_mac, flow_id_by_ipv6, FlowMatchSource::Ipv6);
    let (effective_flow_id, effective_flow_source) = if flow_id_by_ipv4.is_some() {
        (effective_flow_id_v4, FlowMatchSource::Ipv4)
    } else if flow_id_by_ipv6.is_some() {
        (effective_flow_id_v6, FlowMatchSource::Ipv6)
    } else if flow_id_by_mac.is_some() {
        (effective_flow_id_v4, FlowMatchSource::Mac)
    } else {
        (0, FlowMatchSource::Default)
    };

    FlowMatchResult {
        flow_id_by_mac,
        flow_id_by_ip,
        flow_id_by_ipv4,
        flow_id_by_ipv6,
        effective_flow_id,
        effective_flow_id_v4,
        effective_flow_id_v6,
        effective_flow_source,
        effective_flow_source_v4,
        effective_flow_source_v6,
    }
}

/// Step 2: Full-pipeline flow verdict on multiple dst_ips (IPv4 & IPv6):
/// LAN/local short-circuit -> IP/DNS verdict -> WAN selector simulation -> Arena L1/L2/WanPin cache.
pub fn trace_flow_verdict(
    paths: &LandscapeMapPath,
    route_cache: &RouteCache,
    req: FlowVerdictRequest,
) -> FlowVerdictResult {
    let l4_query = normalize_l4_query(req.l4_proto, req.src_port, req.dst_port);

    let verdicts = req
        .dst_ips
        .iter()
        .map(|dst_ip| match dst_ip {
            IpAddr::V4(v4) => {
                let lan_route = trace_lan_route_v4(paths, *v4);
                let (ip_rule_match, dns_rule_match, effective_rule_source, effective_mark) =
                    trace_flow_verdict_single_v4(paths, req.flow_id, *v4);
                let expected_cache_mark = expected_cache_mark_value(req.flow_id, &effective_mark);
                let is_drop = is_drop_mark(&effective_mark);
                let egress = if lan_route.is_some() || is_drop {
                    None
                } else {
                    let target_flow_id = resolve_target_flow_id(req.flow_id, &effective_mark);
                    trace_egress_v4(paths, target_flow_id, req.src_ipv4, *v4, l4_query)
                };
                let expected_mode = egress.as_ref().map(|e| e.balance_mode);
                let (has_cache, cached_mark, cache_consistent, cache) =
                    if let Some(src) = req.src_ipv4 {
                        trace_cache_check_v4(
                            route_cache,
                            src,
                            *v4,
                            l4_query,
                            expected_cache_mark,
                            expected_mode,
                            lan_route.is_some() || is_drop,
                        )
                    } else {
                        (false, None, true, CacheTrace::default())
                    };

                SingleVerdictResult {
                    dst_ip: *dst_ip,
                    ip_rule_match,
                    dns_rule_match,
                    effective_rule_source,
                    effective_mark,
                    expected_cache_mark,
                    has_cache,
                    cached_mark,
                    cache_consistent,
                    lan_route,
                    egress,
                    cache,
                }
            }
            IpAddr::V6(v6) => {
                let lan_route = trace_lan_route_v6(paths, *v6);
                let (ip_rule_match, dns_rule_match, effective_rule_source, effective_mark) =
                    trace_flow_verdict_single_v6(paths, req.flow_id, *v6);
                let expected_cache_mark = expected_cache_mark_value(req.flow_id, &effective_mark);
                let is_drop = is_drop_mark(&effective_mark);
                let egress = if lan_route.is_some() || is_drop {
                    None
                } else {
                    let target_flow_id = resolve_target_flow_id(req.flow_id, &effective_mark);
                    trace_egress_v6(paths, target_flow_id, req.src_ipv6, *v6, l4_query)
                };
                let expected_mode = egress.as_ref().map(|e| e.balance_mode);
                let (has_cache, cached_mark, cache_consistent, cache) =
                    if let Some(src) = req.src_ipv6 {
                        trace_cache_check_v6(
                            route_cache,
                            src,
                            *v6,
                            l4_query,
                            expected_cache_mark,
                            expected_mode,
                            lan_route.is_some() || is_drop,
                        )
                    } else {
                        (false, None, true, CacheTrace::default())
                    };

                SingleVerdictResult {
                    dst_ip: *dst_ip,
                    ip_rule_match,
                    dns_rule_match,
                    effective_rule_source,
                    effective_mark,
                    expected_cache_mark,
                    has_cache,
                    cached_mark,
                    cache_consistent,
                    lan_route,
                    egress,
                    cache,
                }
            }
        })
        .collect();

    FlowVerdictResult { verdicts }
}

fn lookup_inner_map(
    outer_map: &libbpf_rs::MapHandle,
    outer_key: &[u8],
) -> Option<libbpf_rs::MapHandle> {
    match outer_map.lookup(outer_key, MapFlags::ANY) {
        Ok(Some(val)) => {
            let id = i32::read_from_bytes(&val).ok()?;
            libbpf_rs::MapHandle::from_map_id(id as u32).ok()
        }
        _ => None,
    }
}

pub(crate) fn compute_effective_mark(
    ip_rule_match: &Option<FlowRuleMatchResult>,
    dns_rule_match: &Option<FlowRuleMatchResult>,
) -> (FlowVerdictSource, FlowMark) {
    match (ip_rule_match, dns_rule_match) {
        (Some(ip), Some(dns)) => {
            if dns.priority <= ip.priority {
                (FlowVerdictSource::DnsRule, dns.mark)
            } else {
                (FlowVerdictSource::IpRule, ip.mark)
            }
        }
        (Some(ip), None) => (FlowVerdictSource::IpRule, ip.mark),
        (None, Some(dns)) => (FlowVerdictSource::DnsRule, dns.mark),
        (None, None) => (FlowVerdictSource::Default, FlowMark::default()),
    }
}

pub(crate) fn expected_cache_mark_value(flow_id: u32, effective_mark: &FlowMark) -> u32 {
    let mark_value: u32 = (*effective_mark).into();
    let raw_action = ((mark_value & FLOW_ACTION_MASK) >> 8) as u8;

    if raw_action == 0 {
        return (mark_value & !FLOW_ID_MASK) | (flow_id & FLOW_ID_MASK);
    }

    mark_value
}

#[allow(clippy::field_reassign_with_default)]
fn trace_flow_verdict_single_v4(
    paths: &LandscapeMapPath,
    flow_id: u32,
    dst_ip: Ipv4Addr,
) -> (Option<FlowRuleMatchResult>, Option<FlowRuleMatchResult>, FlowVerdictSource, FlowMark) {
    let flow_id_key = flow_id.as_bytes();

    // IP trie lookup
    let ip_rule_match = (|| -> Option<FlowRuleMatchResult> {
        let outer = libbpf_rs::MapHandle::from_pinned_path(&paths.flow4_ip_map).ok()?;
        let inner = lookup_inner_map(&outer, flow_id_key)?;

        let mut trie_key = FlowIpTrieKeyV4::default();
        trie_key.prefixlen = 32;
        trie_key.addr = dst_ip.to_bits().to_be();

        let val_bytes = inner.lookup(trie_key.as_bytes(), MapFlags::ANY).ok()??;
        if val_bytes.len() < size_of::<FlowIpTrieValueV4>() {
            return None;
        }
        let val = FlowIpTrieValueV4::read_from_bytes(&val_bytes).ok()?;
        Some(FlowRuleMatchResult {
            // The map value is a payload-only standard layout; decode the low 16 bits
            mark: FlowMark::from(val.mark as u16),
            priority: val.priority,
        })
    })();

    // DNS hash lookup
    let dns_rule_match = (|| -> Option<FlowRuleMatchResult> {
        let outer = libbpf_rs::MapHandle::from_pinned_path(&paths.flow4_dns_map).ok()?;
        let inner = lookup_inner_map(&outer, flow_id_key)?;

        let mut dns_key = FlowDnsMatchKeyV4::default();
        dns_key.addr = dst_ip.to_bits().to_be();

        let val_bytes = inner.lookup(dns_key.as_bytes(), MapFlags::ANY).ok()??;
        if val_bytes.len() < size_of::<FlowDnsMatchValueV4>() {
            return None;
        }
        let val = FlowDnsMatchValueV4::read_from_bytes(&val_bytes).ok()?;
        Some(FlowRuleMatchResult {
            // The map value is a payload-only standard layout; decode the low 16 bits
            mark: FlowMark::from(val.mark as u16),
            priority: val.priority,
        })
    })();

    let (effective_rule_source, effective_mark) =
        compute_effective_mark(&ip_rule_match, &dns_rule_match);
    (ip_rule_match, dns_rule_match, effective_rule_source, effective_mark)
}

#[allow(clippy::field_reassign_with_default)]
fn trace_flow_verdict_single_v6(
    paths: &LandscapeMapPath,
    flow_id: u32,
    dst_ip: Ipv6Addr,
) -> (Option<FlowRuleMatchResult>, Option<FlowRuleMatchResult>, FlowVerdictSource, FlowMark) {
    let flow_id_key = flow_id.as_bytes();

    // IP trie lookup
    let ip_rule_match = (|| -> Option<FlowRuleMatchResult> {
        let outer = libbpf_rs::MapHandle::from_pinned_path(&paths.flow6_ip_map).ok()?;
        let inner = lookup_inner_map(&outer, flow_id_key)?;

        let mut trie_key = FlowIpTrieKeyV6::default();
        trie_key.prefixlen = 128;
        trie_key.addr = dst_ip.to_bits().to_be_bytes();

        let val_bytes = inner.lookup(trie_key.as_bytes(), MapFlags::ANY).ok()??;
        if val_bytes.len() < size_of::<FlowIpTrieValueV6>() {
            return None;
        }
        let val = FlowIpTrieValueV6::read_from_bytes(&val_bytes).ok()?;
        Some(FlowRuleMatchResult {
            // The map value is a payload-only standard layout; decode the low 16 bits
            mark: FlowMark::from(val.mark as u16),
            priority: val.priority,
        })
    })();

    // DNS hash lookup
    let dns_rule_match = (|| -> Option<FlowRuleMatchResult> {
        let outer = libbpf_rs::MapHandle::from_pinned_path(&paths.flow6_dns_map).ok()?;
        let inner = lookup_inner_map(&outer, flow_id_key)?;

        let mut dns_key = FlowDnsMatchKeyV6::default();
        dns_key.addr = dst_ip.to_bits().to_be_bytes();

        let val_bytes = inner.lookup(dns_key.as_bytes(), MapFlags::ANY).ok()??;
        if val_bytes.len() < size_of::<FlowDnsMatchValueV6>() {
            return None;
        }
        let val = FlowDnsMatchValueV6::read_from_bytes(&val_bytes).ok()?;
        Some(FlowRuleMatchResult {
            // The map value is a payload-only standard layout; decode the low 16 bits
            mark: FlowMark::from(val.mark as u16),
            priority: val.priority,
        })
    })();

    let (effective_rule_source, effective_mark) =
        compute_effective_mark(&ip_rule_match, &dns_rule_match);
    (ip_rule_match, dns_rule_match, effective_rule_source, effective_mark)
}

fn normalize_l4_query(
    l4_proto: Option<u8>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
) -> Option<(u16, u16, u8)> {
    let proto = l4_proto?;
    if proto == 0 {
        return None;
    }
    match proto {
        IPPROTO_TCP | IPPROTO_UDP | IPPROTO_ICMP | IPPROTO_ICMPV6 => {
            Some((src_port.unwrap_or(0), dst_port.unwrap_or(0), proto))
        }
        _ => Some((0, 0, ROUTE_L4_PROTO_PORTLESS)),
    }
}

fn is_drop_mark(effective_mark: &FlowMark) -> bool {
    let mark_value: u32 = (*effective_mark).into();
    ((mark_value & FLOW_ACTION_MASK) >> 8) == 2
}

fn resolve_target_flow_id(entry_flow_id: u32, effective_mark: &FlowMark) -> u32 {
    let mark_value: u32 = (*effective_mark).into();
    let raw_action = ((mark_value & FLOW_ACTION_MASK) >> 8) as u8;
    match raw_action {
        1 => 0,
        3 => mark_value & FLOW_ID_MASK,
        _ => entry_flow_id,
    }
}

fn trace_lan_route_v4(paths: &LandscapeMapPath, dst_ip: Ipv4Addr) -> Option<LanRouteMatch> {
    let map = libbpf_rs::MapHandle::from_pinned_path(&paths.rt4_lan_map).ok()?;
    let dst_be = dst_ip.to_bits().to_be();
    let key = Route4LanKey { prefixlen: 32, addr: dst_be };
    let val_bytes = map.lookup(key.as_bytes(), MapFlags::ANY).ok()??;
    let info = Route4LanInfoRaw::read_from_bytes(&val_bytes).ok()?;
    let kind = match info.route_type {
        ROUTE_TYPE_WAN if info.addr == dst_be => LanRouteMatchKind::LocalHost,
        ROUTE_TYPE_WAN => return None,
        ROUTE_TYPE_LAN if info.addr == dst_be => LanRouteMatchKind::LocalHost,
        ROUTE_TYPE_LAN => LanRouteMatchKind::LanDirect,
        ROUTE_TYPE_NEXTHOP => LanRouteMatchKind::LanNextHop,
        _ => return None,
    };
    Some(LanRouteMatch { kind, ifindex: info.ifindex, iface_name: None })
}

fn trace_lan_route_v6(paths: &LandscapeMapPath, dst_ip: Ipv6Addr) -> Option<LanRouteMatch> {
    let map = libbpf_rs::MapHandle::from_pinned_path(&paths.rt6_lan_map).ok()?;
    let dst_octets = dst_ip.octets();
    let key = Route6LanKey { prefixlen: 128, addr: dst_octets };
    let val_bytes = map.lookup(key.as_bytes(), MapFlags::ANY).ok()??;
    let info = Route6LanInfoRaw::read_from_bytes(&val_bytes).ok()?;
    let kind = match info.route_type {
        ROUTE_TYPE_WAN if info.addr == dst_octets => LanRouteMatchKind::LocalHost,
        ROUTE_TYPE_WAN => return None,
        ROUTE_TYPE_LAN if info.addr == dst_octets => LanRouteMatchKind::LocalHost,
        ROUTE_TYPE_LAN => LanRouteMatchKind::LanDirect,
        ROUTE_TYPE_NEXTHOP => LanRouteMatchKind::LanNextHop,
        _ => return None,
    };
    Some(LanRouteMatch { kind, ifindex: info.ifindex, iface_name: None })
}

#[inline]
fn route_hash_mix32(mut x: u32) -> u32 {
    x ^= x >> 16;
    x = x.wrapping_mul(0x7feb_352d);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846c_a68b);
    x ^ (x >> 16)
}

fn selector_pick_index(selector: &RouteTargetSelector, n: usize, h: u32) -> usize {
    if n <= 1 {
        return 0;
    }
    let mut lo = 0usize;
    let mut hi = n - 1;
    for _ in 0..4 {
        if lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            if h < selector.cut[mid] {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
    }
    lo.min(n - 1)
}

fn build_egress_trace(
    target_flow_id: u32,
    bank: &RouteTargetBank,
    selected_idx: Option<usize>,
) -> EgressTrace {
    let balance_mode = if header_type(bank.header) == TARGET_TYPE_FIVE_TUPLE {
        FlowBalanceMode::FiveTuple
    } else {
        FlowBalanceMode::DstIp
    };
    let selector = &bank.zone[header_zone(bank.header)];
    let n = (selector.n as usize).min(ROUTE_MAX_TARGETS);

    let mut candidates = Vec::with_capacity(n);
    for idx in 0..n {
        let lo: u64 = if idx == 0 { 0 } else { u64::from(selector.cut[idx - 1]) };
        let hi: u64 = if idx + 1 == n { 1u64 << 32 } else { u64::from(selector.cut[idx]) };
        let span = hi.saturating_sub(lo);
        let weight_bps = ((span.saturating_mul(10_000) + (1u64 << 31)) >> 32).min(10_000) as u16;
        let t = selector.target[idx];
        candidates.push(EgressTargetView {
            ifindex: t.ifindex,
            iface_name: None,
            is_docker: t.is_docker != 0,
            link_chain_id: t.link_chain_id,
            weight_bps,
            selected: selected_idx == Some(idx),
        });
    }
    let selected_target = selected_idx.and_then(|idx| candidates.get(idx).cloned());
    EgressTrace {
        target_flow_id,
        balance_mode,
        candidates,
        selected_target,
    }
}

fn trace_egress_v4(
    paths: &LandscapeMapPath,
    target_flow_id: u32,
    src_ip: Option<Ipv4Addr>,
    dst_ip: Ipv4Addr,
    l4_query: Option<(u16, u16, u8)>,
) -> Option<EgressTrace> {
    let map = libbpf_rs::MapHandle::from_pinned_path(&paths.rt4_flow_target_map).ok()?;
    let val_bytes = map.lookup(&target_flow_id.to_ne_bytes(), MapFlags::ANY).ok()??;
    let bank = RouteTargetBank::read_from_bytes(&val_bytes).ok()?;
    let selector = &bank.zone[header_zone(bank.header)];
    let n = (selector.n as usize).min(ROUTE_MAX_TARGETS);
    let five_tuple = header_type(bank.header) == TARGET_TYPE_FIVE_TUPLE;

    let selected_idx = if n == 0 {
        None
    } else if n == 1 {
        Some(0)
    } else if !five_tuple {
        let daddr_be = dst_ip.to_bits().to_be();
        let h = route_hash_mix32(daddr_be);
        Some(selector_pick_index(selector, n, h))
    } else if let (Some(src), Some((sport, dport, proto))) = (src_ip, l4_query) {
        let saddr_be = src.to_bits().to_be();
        let daddr_be = dst_ip.to_bits().to_be();
        let ports = u32::from(sport.to_be()) | (u32::from(dport.to_be()) << 16);
        let mut h = route_hash_mix32(saddr_be ^ 0x9e37_79b9);
        h = route_hash_mix32(h ^ daddr_be);
        h = route_hash_mix32(h ^ ports);
        h = route_hash_mix32(h ^ u32::from(proto));
        Some(selector_pick_index(selector, n, h))
    } else {
        None
    };

    Some(build_egress_trace(target_flow_id, &bank, selected_idx))
}

fn trace_egress_v6(
    paths: &LandscapeMapPath,
    target_flow_id: u32,
    src_ip: Option<Ipv6Addr>,
    dst_ip: Ipv6Addr,
    l4_query: Option<(u16, u16, u8)>,
) -> Option<EgressTrace> {
    let map = libbpf_rs::MapHandle::from_pinned_path(&paths.rt6_flow_target_map).ok()?;
    let val_bytes = map.lookup(&target_flow_id.to_ne_bytes(), MapFlags::ANY).ok()??;
    let bank = RouteTargetBank::read_from_bytes(&val_bytes).ok()?;
    let selector = &bank.zone[header_zone(bank.header)];
    let n = (selector.n as usize).min(ROUTE_MAX_TARGETS);
    let five_tuple = header_type(bank.header) == TARGET_TYPE_FIVE_TUPLE;

    let selected_idx = if n == 0 {
        None
    } else if n == 1 {
        Some(0)
    } else if !five_tuple {
        let mut h = 0u32;
        for chunk in dst_ip.octets().as_chunks::<4>().0 {
            h = route_hash_mix32(h ^ u32::from_ne_bytes(*chunk));
        }
        Some(selector_pick_index(selector, n, h))
    } else if let (Some(src), Some((sport, dport, proto))) = (src_ip, l4_query) {
        let ports = u32::from(sport.to_be()) | (u32::from(dport.to_be()) << 16);
        let mut h = 0u32;
        for chunk in src.octets().as_chunks::<4>().0 {
            h = route_hash_mix32(h ^ u32::from_ne_bytes(*chunk));
        }
        for chunk in dst_ip.octets().as_chunks::<4>().0 {
            h = route_hash_mix32(h ^ u32::from_ne_bytes(*chunk));
        }
        h = route_hash_mix32(h ^ ports);
        h = route_hash_mix32(h ^ u32::from(proto));
        Some(selector_pick_index(selector, n, h))
    } else {
        None
    };

    Some(build_egress_trace(target_flow_id, &bank, selected_idx))
}

fn is_lan_entry_consistent(
    layer: RouteCacheLayer,
    mark_value: u32,
    expected_cache_mark: u32,
    expected_mode: Option<FlowBalanceMode>,
    no_wan_egress: bool,
) -> bool {
    if no_wan_egress || mark_value != expected_cache_mark {
        return false;
    }
    !matches!(
        (layer, expected_mode),
        (RouteCacheLayer::L1, Some(FlowBalanceMode::FiveTuple))
            | (RouteCacheLayer::L2, Some(FlowBalanceMode::DstIp))
    )
}

fn summarize_cache_entries(
    total_entries: u32,
    entries: Vec<CacheEntryView>,
) -> (bool, Option<u32>, bool, CacheTrace) {
    let lan_entries: Vec<&CacheEntryView> =
        entries.iter().filter(|e| e.layer != RouteCacheLayer::WanPin).collect();
    let has_cache = !lan_entries.is_empty();
    let first_mismatch = lan_entries.iter().find(|e| !e.consistent).copied();
    let cached_mark = first_mismatch.or_else(|| lan_entries.first().copied()).map(|e| e.mark_value);
    let cache_consistent = first_mismatch.is_none();
    (has_cache, cached_mark, cache_consistent, CacheTrace { total_entries, entries })
}

fn trace_cache_check_v4(
    route_cache: &RouteCache,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    l4_query: Option<(u16, u16, u8)>,
    expected_cache_mark: u32,
    expected_mode: Option<FlowBalanceMode>,
    no_wan_egress: bool,
) -> (bool, Option<u32>, bool, CacheTrace) {
    let mut entries = Vec::new();
    let mut total_entries = 0u32;

    if let Some((sport, dport, proto)) = l4_query {
        if let Some(val) = route_cache.lookup_v4_l2(None, src_ip, dst_ip, sport, dport, proto)
            && (val.is_pinned != 0 || val.ifindex != 0)
        {
            let layer =
                if val.is_pinned != 0 { RouteCacheLayer::WanPin } else { RouteCacheLayer::L2 };
            let consistent = layer == RouteCacheLayer::WanPin
                || is_lan_entry_consistent(
                    layer,
                    val.mark_value,
                    expected_cache_mark,
                    expected_mode,
                    no_wan_egress,
                );
            total_entries += 1;
            entries.push(CacheEntryView {
                layer,
                ifindex: val.ifindex,
                iface_name: None,
                is_docker: val.is_docker != 0,
                link_chain_id: val.link_chain_id,
                mark_value: val.mark_value,
                consistent,
                l4_proto: Some(proto),
                src_port: Some(sport),
                dst_port: Some(dport),
            });
        }
    } else {
        let (l2_total, l2_records) =
            route_cache.scan_v4_l2_by_pair(src_ip, dst_ip, TRACE_L2_SCAN_LIMIT);
        total_entries = total_entries.saturating_add(l2_total);
        for rec in l2_records {
            let layer = if rec.is_pinned { RouteCacheLayer::WanPin } else { RouteCacheLayer::L2 };
            let consistent = layer == RouteCacheLayer::WanPin
                || is_lan_entry_consistent(
                    layer,
                    rec.mark_value,
                    expected_cache_mark,
                    expected_mode,
                    no_wan_egress,
                );
            entries.push(CacheEntryView {
                layer,
                ifindex: rec.ifindex,
                iface_name: None,
                is_docker: rec.is_docker,
                link_chain_id: rec.link_chain_id,
                mark_value: rec.mark_value,
                consistent,
                l4_proto: Some(rec.proto),
                src_port: Some(rec.local_port),
                dst_port: Some(rec.remote_port),
            });
        }
    }

    if let Some(val) = route_cache.lookup_v4(Some(LAN_CACHE), src_ip, dst_ip)
        && val.ifindex != 0
    {
        let consistent = is_lan_entry_consistent(
            RouteCacheLayer::L1,
            val.mark_value,
            expected_cache_mark,
            expected_mode,
            no_wan_egress,
        );
        total_entries = total_entries.saturating_add(1);
        entries.push(CacheEntryView {
            layer: RouteCacheLayer::L1,
            ifindex: val.ifindex,
            iface_name: None,
            is_docker: val.is_docker != 0,
            link_chain_id: val.link_chain_id,
            mark_value: val.mark_value,
            consistent,
            l4_proto: None,
            src_port: None,
            dst_port: None,
        });
    }

    summarize_cache_entries(total_entries, entries)
}

fn trace_cache_check_v6(
    route_cache: &RouteCache,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    l4_query: Option<(u16, u16, u8)>,
    expected_cache_mark: u32,
    expected_mode: Option<FlowBalanceMode>,
    no_wan_egress: bool,
) -> (bool, Option<u32>, bool, CacheTrace) {
    let mut entries = Vec::new();
    let mut total_entries = 0u32;

    if let Some((sport, dport, proto)) = l4_query {
        if let Some(val) = route_cache.lookup_v6_l2(None, src_ip, dst_ip, sport, dport, proto)
            && (val.is_pinned != 0 || val.ifindex != 0)
        {
            let layer =
                if val.is_pinned != 0 { RouteCacheLayer::WanPin } else { RouteCacheLayer::L2 };
            let consistent = layer == RouteCacheLayer::WanPin
                || is_lan_entry_consistent(
                    layer,
                    val.mark_value,
                    expected_cache_mark,
                    expected_mode,
                    no_wan_egress,
                );
            total_entries += 1;
            entries.push(CacheEntryView {
                layer,
                ifindex: val.ifindex,
                iface_name: None,
                is_docker: val.is_docker != 0,
                link_chain_id: val.link_chain_id,
                mark_value: val.mark_value,
                consistent,
                l4_proto: Some(proto),
                src_port: Some(sport),
                dst_port: Some(dport),
            });
        }
    } else {
        let (l2_total, l2_records) =
            route_cache.scan_v6_l2_by_pair(src_ip, dst_ip, TRACE_L2_SCAN_LIMIT);
        total_entries = total_entries.saturating_add(l2_total);
        for rec in l2_records {
            let layer = if rec.is_pinned { RouteCacheLayer::WanPin } else { RouteCacheLayer::L2 };
            let consistent = layer == RouteCacheLayer::WanPin
                || is_lan_entry_consistent(
                    layer,
                    rec.mark_value,
                    expected_cache_mark,
                    expected_mode,
                    no_wan_egress,
                );
            entries.push(CacheEntryView {
                layer,
                ifindex: rec.ifindex,
                iface_name: None,
                is_docker: rec.is_docker,
                link_chain_id: rec.link_chain_id,
                mark_value: rec.mark_value,
                consistent,
                l4_proto: Some(rec.proto),
                src_port: Some(rec.local_port),
                dst_port: Some(rec.remote_port),
            });
        }
    }

    if let Some(val) = route_cache.lookup_v6(Some(LAN_CACHE), src_ip, dst_ip)
        && val.ifindex != 0
    {
        let consistent = is_lan_entry_consistent(
            RouteCacheLayer::L1,
            val.mark_value,
            expected_cache_mark,
            expected_mode,
            no_wan_egress,
        );
        total_entries = total_entries.saturating_add(1);
        entries.push(CacheEntryView {
            layer: RouteCacheLayer::L1,
            ifindex: val.ifindex,
            iface_name: None,
            is_docker: val.is_docker != 0,
            link_chain_id: val.link_chain_id,
            mark_value: val.mark_value,
            consistent,
            l4_proto: None,
            src_port: None,
            dst_port: None,
        });
    }

    summarize_cache_entries(total_entries, entries)
}
