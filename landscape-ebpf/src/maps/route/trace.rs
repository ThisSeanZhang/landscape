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
    RouteTargetBank, RouteTargetSelector, target_kind_from_u8,
};
use crate::{
    LANDSCAPE_IPV4_TYPE, LANDSCAPE_IPV6_TYPE,
    maps::{
        FlowDnsIpv4MatchKey, FlowDnsIpv4MatchValue, FlowDnsIpv6MatchKey, FlowDnsIpv6MatchValue,
        FlowIpv4TrieKey, FlowIpv4TrieValue, FlowIpv6TrieKey, FlowIpv6TrieValue, FlowMatchKey,
        LandscapeMapPath,
        flow_wanip::types::{FLOW_L4_MAX_RULES_PER_FLOW, FlowL4RuleSet},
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
                let verdict_ctx = lookup_verdict_context_v4(paths, req.flow_id, *v4);
                let resolved = resolve_verdict_with_l4(
                    &verdict_ctx.base_ip_match,
                    &verdict_ctx.dns_rule_match,
                    verdict_ctx.l4_rules.as_ref(),
                    l4_query,
                );
                let expected_cache_mark =
                    expected_cache_mark_value(req.flow_id, &resolved.effective_mark);
                let is_drop = is_drop_mark(&resolved.effective_mark);
                let egress = if lan_route.is_some() || is_drop {
                    None
                } else {
                    let target_flow_id =
                        resolve_target_flow_id(req.flow_id, &resolved.effective_mark);
                    trace_egress_v4(paths, target_flow_id, req.src_ipv4, *v4, l4_query)
                };
                let expected_mode = egress.as_ref().map(|e| e.balance_mode);
                let (has_cache, cached_mark, cache_consistent, cache) =
                    if let Some(src) = req.src_ipv4 {
                        trace_cache_check_v4(
                            route_cache,
                            req.flow_id,
                            src,
                            *v4,
                            l4_query,
                            &verdict_ctx,
                            expected_cache_mark,
                            expected_mode,
                            resolved.l4_force_l2,
                            lan_route.is_some(),
                            is_drop,
                        )
                    } else {
                        (false, None, true, CacheTrace::default())
                    };

                SingleVerdictResult {
                    dst_ip: *dst_ip,
                    ip_rule_match: resolved.ip_rule_match,
                    dns_rule_match: verdict_ctx.dns_rule_match,
                    effective_rule_source: resolved.effective_rule_source,
                    effective_mark: resolved.effective_mark,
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
                let verdict_ctx = lookup_verdict_context_v6(paths, req.flow_id, *v6);
                let resolved = resolve_verdict_with_l4(
                    &verdict_ctx.base_ip_match,
                    &verdict_ctx.dns_rule_match,
                    verdict_ctx.l4_rules.as_ref(),
                    l4_query,
                );
                let expected_cache_mark =
                    expected_cache_mark_value(req.flow_id, &resolved.effective_mark);
                let is_drop = is_drop_mark(&resolved.effective_mark);
                let egress = if lan_route.is_some() || is_drop {
                    None
                } else {
                    let target_flow_id =
                        resolve_target_flow_id(req.flow_id, &resolved.effective_mark);
                    trace_egress_v6(paths, target_flow_id, req.src_ipv6, *v6, l4_query)
                };
                let expected_mode = egress.as_ref().map(|e| e.balance_mode);
                let (has_cache, cached_mark, cache_consistent, cache) =
                    if let Some(src) = req.src_ipv6 {
                        trace_cache_check_v6(
                            route_cache,
                            req.flow_id,
                            src,
                            *v6,
                            l4_query,
                            &verdict_ctx,
                            expected_cache_mark,
                            expected_mode,
                            resolved.l4_force_l2,
                            lan_route.is_some(),
                            is_drop,
                        )
                    } else {
                        (false, None, true, CacheTrace::default())
                    };

                SingleVerdictResult {
                    dst_ip: *dst_ip,
                    ip_rule_match: resolved.ip_rule_match,
                    dns_rule_match: verdict_ctx.dns_rule_match,
                    effective_rule_source: resolved.effective_rule_source,
                    effective_mark: resolved.effective_mark,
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

fn lookup_flow_l4_rules(paths: &LandscapeMapPath, flow_id: u32) -> Option<FlowL4RuleSet> {
    if flow_id >= 256 {
        return None;
    }
    let map = libbpf_rs::MapHandle::from_pinned_path(&paths.flow_l4_rule_map).ok()?;
    let val_bytes = map.lookup(flow_id.as_bytes(), MapFlags::ANY).ok()??;
    if val_bytes.len() < size_of::<FlowL4RuleSet>() {
        return None;
    }
    FlowL4RuleSet::read_from_bytes(&val_bytes).ok()
}

struct VerdictLookupContext {
    base_ip_match: Option<FlowRuleMatchResult>,
    dns_rule_match: Option<FlowRuleMatchResult>,
    l4_rules: Option<FlowL4RuleSet>,
}

struct ResolvedVerdict {
    ip_rule_match: Option<FlowRuleMatchResult>,
    effective_rule_source: FlowVerdictSource,
    effective_mark: FlowMark,
    l4_force_l2: bool,
}

fn resolve_verdict_with_l4(
    base_ip_match: &Option<FlowRuleMatchResult>,
    dns_rule_match: &Option<FlowRuleMatchResult>,
    rule_set: Option<&FlowL4RuleSet>,
    l4_query: Option<(u16, u16, u8)>,
) -> ResolvedVerdict {
    let ip_prio = base_ip_match.as_ref().map_or(u16::MAX, |m| m.priority);
    let dns_prio = dns_rule_match.as_ref().map_or(u16::MAX, |m| m.priority);
    let best_ip_dns_prio = ip_prio.min(dns_prio);

    let mut wan_match = base_ip_match.clone();
    let mut wan_from_l4 = false;
    let mut l4_force_l2 = false;

    if let Some(rule_set) = rule_set {
        let count = (rule_set.count as usize).min(FLOW_L4_MAX_RULES_PER_FLOW);
        if count > 0 {
            if best_ip_dns_prio >= rule_set.entries[0].priority {
                l4_force_l2 = true;
            }
            // Merge L4 port rules against L3 IP priority independently of DNS so
            // `SingleVerdictResult.ip_rule_match` always reflects the true WAN-side hit.
            if let Some((_, dport, proto)) = l4_query
                && (proto == IPPROTO_TCP || proto == IPPROTO_UDP)
                && dport != 0
            {
                for e in &rule_set.entries[..count] {
                    if e.priority > ip_prio {
                        break;
                    }
                    if (e.l4_proto == 0 || e.l4_proto == proto)
                        && dport >= e.start_port
                        && dport <= e.end_port
                    {
                        wan_match = Some(FlowRuleMatchResult {
                            mark: FlowMark::from(e.mark as u16),
                            priority: e.priority,
                        });
                        wan_from_l4 = true;
                        break;
                    }
                }
            }
        }
    }

    // Final arbitration matching BPF flow_verdict:
    // IP -> DNS (`dns <= ip` wins) -> L4 (`l4 <= best_ip_dns_prio` wins).
    let (effective_rule_source, effective_mark) = if wan_from_l4 {
        match (wan_match.as_ref(), dns_rule_match.as_ref()) {
            (Some(wan), Some(dns)) if wan.priority <= dns.priority => {
                (FlowVerdictSource::IpRule, wan.mark)
            }
            (Some(_), Some(dns)) => (FlowVerdictSource::DnsRule, dns.mark),
            (Some(wan), None) => (FlowVerdictSource::IpRule, wan.mark),
            (None, _) => compute_effective_mark(&wan_match, dns_rule_match),
        }
    } else {
        compute_effective_mark(&wan_match, dns_rule_match)
    };

    ResolvedVerdict {
        ip_rule_match: wan_match,
        effective_rule_source,
        effective_mark,
        l4_force_l2,
    }
}

#[allow(clippy::field_reassign_with_default)]
fn lookup_verdict_context_v4(
    paths: &LandscapeMapPath,
    flow_id: u32,
    dst_ip: Ipv4Addr,
) -> VerdictLookupContext {
    let flow_id_key = flow_id.as_bytes();

    // IP trie lookup
    let base_ip_match = (|| -> Option<FlowRuleMatchResult> {
        let outer = libbpf_rs::MapHandle::from_pinned_path(&paths.flow4_ip_map).ok()?;
        let inner = lookup_inner_map(&outer, flow_id_key)?;

        let mut trie_key = FlowIpv4TrieKey::default();
        trie_key.prefixlen = 32;
        trie_key.addr = dst_ip.to_bits().to_be();

        let val_bytes = inner.lookup(trie_key.as_bytes(), MapFlags::ANY).ok()??;
        if val_bytes.len() < size_of::<FlowIpv4TrieValue>() {
            return None;
        }
        let val = FlowIpv4TrieValue::read_from_bytes(&val_bytes).ok()?;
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

        let mut dns_key = FlowDnsIpv4MatchKey::default();
        dns_key.addr = dst_ip.to_bits().to_be();

        let val_bytes = inner.lookup(dns_key.as_bytes(), MapFlags::ANY).ok()??;
        if val_bytes.len() < size_of::<FlowDnsIpv4MatchValue>() {
            return None;
        }
        let val = FlowDnsIpv4MatchValue::read_from_bytes(&val_bytes).ok()?;
        Some(FlowRuleMatchResult {
            // The map value is a payload-only standard layout; decode the low 16 bits
            mark: FlowMark::from(val.mark as u16),
            priority: val.priority,
        })
    })();

    let l4_rules = lookup_flow_l4_rules(paths, flow_id);
    VerdictLookupContext { base_ip_match, dns_rule_match, l4_rules }
}

#[allow(clippy::field_reassign_with_default)]
fn lookup_verdict_context_v6(
    paths: &LandscapeMapPath,
    flow_id: u32,
    dst_ip: Ipv6Addr,
) -> VerdictLookupContext {
    let flow_id_key = flow_id.as_bytes();

    // IP trie lookup
    let base_ip_match = (|| -> Option<FlowRuleMatchResult> {
        let outer = libbpf_rs::MapHandle::from_pinned_path(&paths.flow6_ip_map).ok()?;
        let inner = lookup_inner_map(&outer, flow_id_key)?;

        let mut trie_key = FlowIpv6TrieKey::default();
        trie_key.prefixlen = 128;
        trie_key.addr = dst_ip.to_bits().to_be_bytes();

        let val_bytes = inner.lookup(trie_key.as_bytes(), MapFlags::ANY).ok()??;
        if val_bytes.len() < size_of::<FlowIpv6TrieValue>() {
            return None;
        }
        let val = FlowIpv6TrieValue::read_from_bytes(&val_bytes).ok()?;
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

        let mut dns_key = FlowDnsIpv6MatchKey::default();
        dns_key.addr = dst_ip.to_bits().to_be_bytes();

        let val_bytes = inner.lookup(dns_key.as_bytes(), MapFlags::ANY).ok()??;
        if val_bytes.len() < size_of::<FlowDnsIpv6MatchValue>() {
            return None;
        }
        let val = FlowDnsIpv6MatchValue::read_from_bytes(&val_bytes).ok()?;
        Some(FlowRuleMatchResult {
            // The map value is a payload-only standard layout; decode the low 16 bits
            mark: FlowMark::from(val.mark as u16),
            priority: val.priority,
        })
    })();

    let l4_rules = lookup_flow_l4_rules(paths, flow_id);
    VerdictLookupContext { base_ip_match, dns_rule_match, l4_rules }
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
    Some(LanRouteMatch {
        kind,
        vid: (info.vid != 0).then_some(info.vid),
        ifindex: info.ifindex,
        iface_name: None,
    })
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
    Some(LanRouteMatch {
        kind,
        vid: (info.vid != 0).then_some(info.vid),
        ifindex: info.ifindex,
        iface_name: None,
    })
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
    let selector = &bank.zone[header_zone(bank.header)];
    let balance_mode = if header_type(bank.header) == TARGET_TYPE_FIVE_TUPLE {
        FlowBalanceMode::FiveTuple
    } else if selector.failover == 1 {
        FlowBalanceMode::Failover
    } else {
        FlowBalanceMode::DstIp
    };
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
            kind: target_kind_from_u8(t.target_kind),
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
    l4_force_l2: bool,
    entry_proto: Option<u8>,
    no_wan_egress: bool,
) -> bool {
    if no_wan_egress || mark_value != expected_cache_mark {
        return false;
    }
    if l4_force_l2 && entry_proto == Some(0) {
        return false;
    }
    let expected_l2 = match (expected_mode, l4_force_l2) {
        (_, true) | (Some(FlowBalanceMode::FiveTuple), false) => Some(entry_proto != Some(0)),
        (Some(FlowBalanceMode::DstIp | FlowBalanceMode::Failover), false) => Some(false),
        (None, false) => None,
    };
    match expected_l2 {
        Some(want_l2) => (layer == RouteCacheLayer::L2) == want_l2,
        None => true,
    }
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

#[allow(clippy::too_many_arguments)]
fn is_scanned_l2_record_consistent(
    flow_id: u32,
    verdict_ctx: &VerdictLookupContext,
    local_port: u16,
    remote_port: u16,
    proto: u8,
    mark_value: u32,
    outer_expected_mode: Option<FlowBalanceMode>,
    lan_routed: bool,
) -> bool {
    let rec_verdict = resolve_verdict_with_l4(
        &verdict_ctx.base_ip_match,
        &verdict_ctx.dns_rule_match,
        verdict_ctx.l4_rules.as_ref(),
        Some((local_port, remote_port, proto)),
    );
    let rec_expected_cache_mark = expected_cache_mark_value(flow_id, &rec_verdict.effective_mark);
    let rec_is_drop = is_drop_mark(&rec_verdict.effective_mark);
    is_lan_entry_consistent(
        RouteCacheLayer::L2,
        mark_value,
        rec_expected_cache_mark,
        if rec_verdict.l4_force_l2 { None } else { outer_expected_mode },
        rec_verdict.l4_force_l2,
        Some(proto),
        lan_routed || rec_is_drop,
    )
}

#[allow(clippy::too_many_arguments)]
fn trace_cache_check_v4(
    route_cache: &RouteCache,
    flow_id: u32,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    l4_query: Option<(u16, u16, u8)>,
    verdict_ctx: &VerdictLookupContext,
    expected_cache_mark: u32,
    expected_mode: Option<FlowBalanceMode>,
    l4_force_l2: bool,
    lan_routed: bool,
    outer_is_drop: bool,
) -> (bool, Option<u32>, bool, CacheTrace) {
    let no_wan_egress = lan_routed || outer_is_drop;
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
                    l4_force_l2,
                    Some(proto),
                    no_wan_egress,
                );
            total_entries += 1;
            entries.push(CacheEntryView {
                layer,
                ifindex: val.ifindex,
                iface_name: None,
                kind: target_kind_from_u8(val.target_kind),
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
                || is_scanned_l2_record_consistent(
                    flow_id,
                    verdict_ctx,
                    rec.local_port,
                    rec.remote_port,
                    rec.proto,
                    rec.mark_value,
                    expected_mode,
                    lan_routed,
                );
            entries.push(CacheEntryView {
                layer,
                ifindex: rec.ifindex,
                iface_name: None,
                kind: target_kind_from_u8(rec.target_kind),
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
            l4_force_l2,
            None,
            no_wan_egress,
        );
        total_entries = total_entries.saturating_add(1);
        entries.push(CacheEntryView {
            layer: RouteCacheLayer::L1,
            ifindex: val.ifindex,
            iface_name: None,
            kind: target_kind_from_u8(val.target_kind),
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

#[allow(clippy::too_many_arguments)]
fn trace_cache_check_v6(
    route_cache: &RouteCache,
    flow_id: u32,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    l4_query: Option<(u16, u16, u8)>,
    verdict_ctx: &VerdictLookupContext,
    expected_cache_mark: u32,
    expected_mode: Option<FlowBalanceMode>,
    l4_force_l2: bool,
    lan_routed: bool,
    outer_is_drop: bool,
) -> (bool, Option<u32>, bool, CacheTrace) {
    let no_wan_egress = lan_routed || outer_is_drop;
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
                    l4_force_l2,
                    Some(proto),
                    no_wan_egress,
                );
            total_entries += 1;
            entries.push(CacheEntryView {
                layer,
                ifindex: val.ifindex,
                iface_name: None,
                kind: target_kind_from_u8(val.target_kind),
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
                || is_scanned_l2_record_consistent(
                    flow_id,
                    verdict_ctx,
                    rec.local_port,
                    rec.remote_port,
                    rec.proto,
                    rec.mark_value,
                    expected_mode,
                    lan_routed,
                );
            entries.push(CacheEntryView {
                layer,
                ifindex: rec.ifindex,
                iface_name: None,
                kind: target_kind_from_u8(rec.target_kind),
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
            l4_force_l2,
            None,
            no_wan_egress,
        );
        total_entries = total_entries.saturating_add(1);
        entries.push(CacheEntryView {
            layer: RouteCacheLayer::L1,
            ifindex: val.ifindex,
            iface_name: None,
            kind: target_kind_from_u8(val.target_kind),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maps::flow_wanip::types::FlowL4RuleEntry;
    use landscape_common::domain::flow::mark::FlowMarkAction;

    fn make_rule_set(entries: &[FlowL4RuleEntry]) -> FlowL4RuleSet {
        let mut set = FlowL4RuleSet { count: entries.len() as u32, ..Default::default() };
        for (dst, src) in set.entries.iter_mut().zip(entries.iter()) {
            *dst = *src;
        }
        set
    }

    #[test]
    fn trace_reports_failover_for_the_active_zone_only() {
        use crate::maps::route::selector::{balance_mode_type, compile_selector, pack_header};
        use landscape_common::route::RouteTargetKind;
        use landscape_common::route::dataplane::WanTargetCandidate;
        let mut bank = RouteTargetBank::default();
        bank.zone[1] = compile_selector(
            FlowBalanceMode::Failover,
            &[WanTargetCandidate {
                ifindex: 7,
                link_chain_id: 3,
                has_mac: true,
                kind: RouteTargetKind::WanLink,
                weight: 1,
            }],
        );
        bank.header = pack_header(1, balance_mode_type(FlowBalanceMode::Failover));
        let trace = build_egress_trace(5, &bank, Some(0));
        assert_eq!(trace.balance_mode, FlowBalanceMode::Failover);
        assert_eq!(trace.candidates.len(), 1);
        assert_eq!(trace.selected_target.unwrap().link_chain_id, 3);
        bank.header = pack_header(2, balance_mode_type(FlowBalanceMode::DstIp));
        assert_eq!(build_egress_trace(5, &bank, None).balance_mode, FlowBalanceMode::DstIp);
    }

    #[test]
    fn lan_entry_consistency_handles_l4_force_l2_on_dst_ip_flow() {
        let mark = 0x0305;

        // DstIp + l4_force_l2: Arena L2 entry with non-zero proto is consistent; L1 is stale.
        assert!(is_lan_entry_consistent(
            RouteCacheLayer::L2,
            mark,
            mark,
            Some(FlowBalanceMode::DstIp),
            true,
            Some(IPPROTO_TCP),
            false,
        ));
        assert!(is_lan_entry_consistent(
            RouteCacheLayer::L2,
            mark,
            mark,
            Some(FlowBalanceMode::DstIp),
            true,
            Some(ROUTE_L4_PROTO_PORTLESS),
            false,
        ));
        assert!(!is_lan_entry_consistent(
            RouteCacheLayer::L1,
            mark,
            mark,
            Some(FlowBalanceMode::DstIp),
            true,
            None,
            false,
        ));
        assert!(!is_lan_entry_consistent(
            RouteCacheLayer::L2,
            mark,
            mark,
            Some(FlowBalanceMode::DstIp),
            true,
            Some(0),
            false,
        ));
        assert!(!is_lan_entry_consistent(
            RouteCacheLayer::L2,
            mark,
            mark,
            Some(FlowBalanceMode::DstIp),
            true,
            Some(IPPROTO_TCP),
            true,
        ));

        // Pure DstIp without l4_force_l2: L1 is consistent, L2 is stale.
        assert!(is_lan_entry_consistent(
            RouteCacheLayer::L1,
            mark,
            mark,
            Some(FlowBalanceMode::DstIp),
            false,
            None,
            false,
        ));
        assert!(!is_lan_entry_consistent(
            RouteCacheLayer::L2,
            mark,
            mark,
            Some(FlowBalanceMode::DstIp),
            false,
            Some(IPPROTO_TCP),
            false,
        ));

        // FiveTuple without l4_force_l2: L2 is consistent, L1 is stale.
        assert!(is_lan_entry_consistent(
            RouteCacheLayer::L2,
            mark,
            mark,
            Some(FlowBalanceMode::FiveTuple),
            false,
            Some(IPPROTO_UDP),
            false,
        ));
        assert!(!is_lan_entry_consistent(
            RouteCacheLayer::L1,
            mark,
            mark,
            Some(FlowBalanceMode::FiveTuple),
            false,
            None,
            false,
        ));

        // Unknown target selector without l4_force_l2 keeps both L1 and L2 consistent.
        assert!(
            is_lan_entry_consistent(RouteCacheLayer::L1, mark, mark, None, false, None, false,)
        );
        assert!(is_lan_entry_consistent(
            RouteCacheLayer::L2,
            mark,
            mark,
            None,
            false,
            Some(IPPROTO_TCP),
            false,
        ));
    }

    #[test]
    fn resolve_verdict_with_l4_respects_priority_dns_visibility_and_protocol_safety() {
        let redirect_5 = FlowMark::new(FlowMarkAction::Redirect, 5, false);
        let redirect_7 = FlowMark::new(FlowMarkAction::Redirect, 7, false);
        let redirect_9 = FlowMark::new(FlowMarkAction::Redirect, 9, false);
        let rule_set = make_rule_set(&[FlowL4RuleEntry {
            mark: u32::from(redirect_5),
            start_port: 443,
            end_port: 443,
            priority: 50,
            l4_proto: 0, // Any (TCP or UDP only)
            ..Default::default()
        }]);

        // 1. Higher-priority IP rule (10 < 50) beats L4 rules and does NOT force L2.
        let r1 = resolve_verdict_with_l4(
            &Some(FlowRuleMatchResult { mark: redirect_7, priority: 10 }),
            &None,
            Some(&rule_set),
            Some((12345, 443, IPPROTO_TCP)),
        );
        assert!(!r1.l4_force_l2);
        assert_eq!(r1.effective_rule_source, FlowVerdictSource::IpRule);
        assert_eq!(r1.effective_mark, redirect_7);
        assert_eq!(r1.ip_rule_match.as_ref().map(|m| (m.mark, m.priority)), Some((redirect_7, 10)));

        // 2. DNS tie (50 == 50) is overridden by matching TCP :443 L4 rule.
        let r2 = resolve_verdict_with_l4(
            &None,
            &Some(FlowRuleMatchResult { mark: redirect_7, priority: 50 }),
            Some(&rule_set),
            Some((12345, 443, IPPROTO_TCP)),
        );
        assert!(r2.l4_force_l2);
        assert_eq!(r2.effective_rule_source, FlowVerdictSource::IpRule);
        assert_eq!(r2.effective_mark, redirect_5);
        assert_eq!(r2.ip_rule_match.as_ref().map(|m| (m.mark, m.priority)), Some((redirect_5, 50)));

        // 3. Higher-priority DNS (30 < 50) beats L4 port rule (50) AND lower CIDR (100),
        //    but `ip_rule_match` still reports the real WAN-side L4 match (prio 50) instead of
        //    None or stale CIDR (prio 100).
        let r3 = resolve_verdict_with_l4(
            &Some(FlowRuleMatchResult { mark: redirect_9, priority: 100 }),
            &Some(FlowRuleMatchResult { mark: redirect_7, priority: 30 }),
            Some(&rule_set),
            Some((12345, 443, IPPROTO_TCP)),
        );
        assert!(!r3.l4_force_l2);
        assert_eq!(r3.effective_rule_source, FlowVerdictSource::DnsRule);
        assert_eq!(r3.effective_mark, redirect_7);
        assert_eq!(r3.ip_rule_match.as_ref().map(|m| (m.mark, m.priority)), Some((redirect_5, 50)));

        // 4. ICMP with dport (echo.id) == 443 MUST NEVER match Any(443..=443), still forces L2.
        let r4 =
            resolve_verdict_with_l4(&None, &None, Some(&rule_set), Some((443, 443, IPPROTO_ICMP)));
        assert!(r4.l4_force_l2);
        assert_eq!(r4.effective_rule_source, FlowVerdictSource::Default);
        assert_eq!(r4.effective_mark, FlowMark::default());
        assert!(r4.ip_rule_match.is_none());

        // 5. Non-matching TCP :80 leaves verdict untouched but still forces L2.
        let r5 =
            resolve_verdict_with_l4(&None, &None, Some(&rule_set), Some((12345, 80, IPPROTO_TCP)));
        assert!(r5.l4_force_l2);
        assert_eq!(r5.effective_rule_source, FlowVerdictSource::Default);
        assert_eq!(r5.effective_mark, FlowMark::default());
    }

    #[test]
    fn scanned_l2_record_consistency_recomputes_per_tuple_without_l4_query() {
        let redirect_5 = FlowMark::new(FlowMarkAction::Redirect, 5, false);
        let drop_mark = FlowMark::new(FlowMarkAction::Drop, 0, false);
        let rule_set = make_rule_set(&[FlowL4RuleEntry {
            mark: u32::from(redirect_5),
            start_port: 443,
            end_port: 443,
            priority: 50,
            l4_proto: IPPROTO_TCP,
            ..Default::default()
        }]);

        // Case A: Default flow 0 (DstIp) + Port(Tcp, 443) -> Redirect(5).
        // Under l4_query == None, both L2(:443, mark=Redirect(5)) and L2(:80, mark=0) are consistent!
        let ctx_default = VerdictLookupContext {
            base_ip_match: None,
            dns_rule_match: None,
            l4_rules: Some(rule_set),
        };
        assert!(is_scanned_l2_record_consistent(
            0,
            &ctx_default,
            12345,
            443,
            IPPROTO_TCP,
            u32::from(redirect_5),
            Some(FlowBalanceMode::DstIp),
            false,
        ));
        assert!(is_scanned_l2_record_consistent(
            0,
            &ctx_default,
            12346,
            80,
            IPPROTO_TCP,
            0,
            Some(FlowBalanceMode::DstIp),
            false,
        ));
        // Stale mark on :443 is still caught as inconsistent.
        assert!(!is_scanned_l2_record_consistent(
            0,
            &ctx_default,
            12345,
            443,
            IPPROTO_TCP,
            0,
            Some(FlowBalanceMode::DstIp),
            false,
        ));

        // Case B: Base CIDR 0.0.0.0/0 -> Drop (prio 100) + Port(Tcp, 443) -> Redirect(5) (prio 50).
        // Outer no-port query sees Drop (`outer_expected_mode == None`), yet L2(:443) is consistent
        // while any stale L2(:80) is caught as inconsistent (because :80 resolves to Drop).
        let ctx_cidr_drop = VerdictLookupContext {
            base_ip_match: Some(FlowRuleMatchResult { mark: drop_mark, priority: 100 }),
            dns_rule_match: None,
            l4_rules: Some(rule_set),
        };
        assert!(is_scanned_l2_record_consistent(
            0,
            &ctx_cidr_drop,
            12345,
            443,
            IPPROTO_TCP,
            u32::from(redirect_5),
            None,
            false,
        ));
        assert!(!is_scanned_l2_record_consistent(
            0,
            &ctx_cidr_drop,
            12346,
            80,
            IPPROTO_TCP,
            0,
            None,
            false,
        ));
    }
}
