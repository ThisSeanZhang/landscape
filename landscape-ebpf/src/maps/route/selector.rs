//! Compile weighted WAN candidates into the per-flow selector ABI.
//!
//! The dataplane only compares a 32-bit hash against cumulative `cut`
//! thresholds; all weight arithmetic happens here in the control plane.

use landscape_common::domain::flow::config::FlowBalanceMode;
#[cfg(test)]
use landscape_common::route::RouteTargetKind;
use landscape_common::route::dataplane::WanTargetCandidate;

use super::types::{ROUTE_MAX_TARGETS, Route4TargetInfo, RouteTargetSelector, target_kind_to_u8};

pub(crate) const FINAL_CUT: u32 = u32::MAX;
pub(crate) const TARGET_TYPE_DST_IP: u64 = 0;
pub(crate) const TARGET_TYPE_FIVE_TUPLE: u64 = 1;

pub(crate) const fn balance_mode_type(mode: FlowBalanceMode) -> u64 {
    match mode {
        FlowBalanceMode::DstIp | FlowBalanceMode::Failover => TARGET_TYPE_DST_IP,
        FlowBalanceMode::FiveTuple => TARGET_TYPE_FIVE_TUPLE,
    }
}

/// Pack `(version, type)` into the bank header. Bit0 is the type, bits 1.. are
/// the monotonically increasing version; `zone = version & 1`.
pub(crate) const fn pack_header(version: u64, ty: u64) -> u64 {
    (version << 1) | (ty & 1)
}

pub(crate) const fn header_type(header: u64) -> u64 {
    header & 1
}

pub(crate) const fn header_version(header: u64) -> u64 {
    header >> 1
}

pub(crate) const fn header_zone(header: u64) -> usize {
    ((header >> 1) & 1) as usize
}

/// Compile one flow's weighted candidates into a zone. Zero-weight candidates
/// are dropped and duplicate forwarding targets are combined before the
/// cumulative cuts are computed.
pub(crate) fn compile_selector(
    mode: FlowBalanceMode,
    candidates: &[WanTargetCandidate],
) -> RouteTargetSelector {
    let mut combined: Vec<(Route4TargetInfo, u128)> = Vec::new();

    for candidate in candidates {
        if candidate.weight == 0 {
            continue;
        }
        let target = Route4TargetInfo {
            ifindex: candidate.ifindex,
            has_mac: u8::from(candidate.has_mac),
            target_kind: target_kind_to_u8(candidate.kind),
            link_chain_id: candidate.link_chain_id,
        };
        if let Some(entry) = combined.iter_mut().find(|(seen, _)| *seen == target) {
            entry.1 += u128::from(candidate.weight);
        } else if combined.len() < ROUTE_MAX_TARGETS {
            combined.push((target, u128::from(candidate.weight)));
        }
    }

    let mut selector = RouteTargetSelector {
        failover: u32::from(mode == FlowBalanceMode::Failover),
        ..Default::default()
    };
    let n = combined.len();
    if n == 0 {
        return selector;
    }
    selector.n = n as u32;
    for (idx, (target, _)) in combined.iter().enumerate() {
        selector.target[idx] = *target;
    }
    if n == 1 {
        selector.cut[0] = FINAL_CUT;
        return selector;
    }

    let total: u128 = combined.iter().map(|(_, weight)| *weight).sum();
    let mut prefix: u128 = 0;
    let mut prev: u32 = 0;
    for (idx, (_, weight)) in combined.iter().enumerate() {
        prefix += *weight;
        if idx + 1 == n {
            selector.cut[idx] = FINAL_CUT;
            break;
        }
        // Leave at least one hash code for every remaining target and keep the
        // cuts strictly increasing, even under extreme weight ratios.
        let remaining = (n - 1 - idx) as u32;
        let raw = ((prefix << 32) / total) as u64;
        let min = u64::from(prev.saturating_add(1));
        let max = u64::from(u32::MAX - remaining);
        let cut = raw.max(min).min(max) as u32;
        selector.cut[idx] = cut;
        prev = cut;
    }
    selector
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(ifindex: u32, weight: u32) -> WanTargetCandidate {
        WanTargetCandidate {
            ifindex,
            link_chain_id: 7,
            has_mac: false,
            kind: RouteTargetKind::WanLink,
            weight,
        }
    }

    fn eval(selector: &RouteTargetSelector, h: u32) -> u32 {
        let n = selector.n as usize;
        if n == 0 {
            return 0;
        }
        if n == 1 {
            return selector.target[0].ifindex;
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
        selector.target[lo].ifindex
    }

    #[test]
    fn empty_and_zero_weights_clear_the_selector() {
        let selector = compile_selector(FlowBalanceMode::DstIp, &[]);
        assert_eq!(selector.n, 0);
        let selector =
            compile_selector(FlowBalanceMode::DstIp, &[candidate(11, 0), candidate(12, 0)]);
        assert_eq!(selector.n, 0);
    }

    #[test]
    fn single_target_is_direct() {
        let selector = compile_selector(FlowBalanceMode::DstIp, &[candidate(11, 3)]);
        assert_eq!(selector.n, 1);
        assert_eq!(selector.target[0].ifindex, 11);
        assert_eq!(selector.cut[0], FINAL_CUT);
    }

    #[test]
    fn duplicate_targets_combine_weights() {
        let selector = compile_selector(
            FlowBalanceMode::DstIp,
            &[candidate(11, 1), candidate(12, 2), candidate(11, 3)],
        );
        assert_eq!(selector.n, 2);
        assert_eq!(selector.target[0].ifindex, 11);
        assert_eq!(selector.target[1].ifindex, 12);
        assert_eq!(selector.cut[0], ((4u128 << 32) / 6) as u32);
        assert_eq!(selector.cut[1], FINAL_CUT);
    }

    #[test]
    fn equal_weights_split_the_hash_range() {
        let selector =
            compile_selector(FlowBalanceMode::DstIp, &[candidate(11, 1), candidate(12, 1)]);
        let cut = selector.cut[0];
        assert_eq!(eval(&selector, 0), 11);
        assert_eq!(eval(&selector, cut - 1), 11);
        assert_eq!(eval(&selector, cut), 12);
        assert_eq!(eval(&selector, u32::MAX), 12);
    }

    #[test]
    fn extreme_ratios_keep_strictly_increasing_cuts() {
        let selector = compile_selector(
            FlowBalanceMode::DstIp,
            &[candidate(1, 1), candidate(2, u32::MAX), candidate(3, u32::MAX)],
        );
        assert_eq!(selector.n, 3);
        assert!(selector.cut[0] >= 1);
        assert!(selector.cut[0] < selector.cut[1]);
        assert!(selector.cut[1] < FINAL_CUT);
        assert_eq!(selector.cut[2], FINAL_CUT);
        assert_eq!(eval(&selector, 0), 1);
        assert_eq!(eval(&selector, u32::MAX), 3);
    }
}
