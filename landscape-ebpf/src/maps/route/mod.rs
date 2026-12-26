//! Route domain: LAN prefix routes (`rt4/6_lan_map`), per-flow WAN target
//! selectors (`rt4/6_flow_target_map`), the verdict cache
//! (`rt4/6_cache_map`) and webserver-facing flow-verdict tracing.
//!
//! * `lan.rs` — LAN prefix route writes
//! * `wan.rs` — per-flow WAN target-selector compilation and publication
//! * `trace.rs` — flow match/verdict/cache queries
//! * `cache.rs` — verdict cache inner-map lifecycle

pub mod cache;
mod init;
mod lan;
mod selector;
mod trace;
pub(crate) mod types;
mod wan;

pub use init::*;
pub use lan::*;
pub use trace::*;
pub(crate) use wan::*;

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use landscape_common::{
        domain::flow::mark::FlowMark,
        domain::flow::trace::{FlowMatchSource, FlowRuleMatchResult, FlowVerdictSource},
        route::{RouteTargetInfo, WanRouteTarget},
    };
    use libbpf_rs::{MapCore, MapFlags};
    use zerocopy::FromBytes;

    use super::types::{Route4TargetInfo, RouteTargetBank};
    use super::*;
    use crate::maps::create_map_handle;

    fn dummy_v4(ifindex: u32) -> RouteTargetInfo {
        RouteTargetInfo::dummy(ifindex, "wan", IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    }

    fn lookup_bank(map: &impl MapCore, flow_id: u32) -> RouteTargetBank {
        let bytes = map
            .lookup(&flow_id.to_ne_bytes(), MapFlags::ANY)
            .expect("lookup selector")
            .expect("selector present");
        RouteTargetBank::read_from_bytes(&bytes).expect("decode selector bank")
    }

    #[test]
    fn seed_flow_targets_filters_family_and_preserves_flags() {
        let mut eth = RouteTargetInfo::dummy(11, "wan", IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        eth.mac = Some([0x02, 0, 0, 0, 0, 0x11].into());
        let (_, docker) = RouteTargetInfo::new_docker(12, "docker");
        let targets = [(WanRouteTarget::link(0x123, eth), 1), (WanRouteTarget::netns(docker), 1)];
        let v4 = create_map_handle(&RT4_FLOW_TARGET_MAP_SPEC).unwrap();
        let v6 = create_map_handle(&RT6_FLOW_TARGET_MAP_SPEC).unwrap();
        seed_flow_targets_v4(&v4, 5, &targets);
        seed_flow_targets_v6(&v6, 5, &targets);

        let bank4 = lookup_bank(&v4, 5);
        let bank6 = lookup_bank(&v6, 5);
        assert_eq!(bank4.zone[1].n, 1);
        assert_eq!(
            bank4.zone[1].target[0],
            Route4TargetInfo {
                ifindex: 11,
                has_mac: 1,
                target_kind: types::ROUTE_TARGET_KIND_WAN_LINK,
                link_chain_id: 0x123
            }
        );
        assert_eq!(bank6.zone[1].n, 1);
        assert_eq!(
            bank6.zone[1].target[0],
            Route4TargetInfo {
                ifindex: 12,
                has_mac: 1,
                target_kind: types::ROUTE_TARGET_KIND_THIRD_PARTY_CONTAINER,
                link_chain_id: 0
            }
        );
    }

    #[test]
    fn seed_zero_weights_clears_selector() {
        let v4 = create_map_handle(&RT4_FLOW_TARGET_MAP_SPEC).unwrap();
        let target = (WanRouteTarget::link(0, dummy_v4(11)), 0);
        seed_flow_targets_v4(&v4, 5, &[target]);
        assert_eq!(lookup_bank(&v4, 5).zone[1].n, 0);
    }

    #[test]
    fn pick_effective_flow_prefers_ip_then_mac_then_default() {
        assert_eq!(
            pick_effective_flow(Some(3), Some(7), FlowMatchSource::Ipv4),
            (7, FlowMatchSource::Ipv4)
        );
        assert_eq!(
            pick_effective_flow(Some(3), None, FlowMatchSource::Ipv4),
            (3, FlowMatchSource::Mac)
        );
        assert_eq!(
            pick_effective_flow(None, None, FlowMatchSource::Ipv4),
            (0, FlowMatchSource::Default)
        );
    }

    #[test]
    fn expected_cache_mark_value_expands_keep_going_flow_id() {
        let keep_going = FlowMark::from(0x0000);
        let direct = FlowMark::from(0x0100);
        let redirect = FlowMark::from(0x0305);

        assert_eq!(expected_cache_mark_value(9, &keep_going), 0x0009);
        assert_eq!(expected_cache_mark_value(9, &direct), 0x0100);
        assert_eq!(expected_cache_mark_value(9, &redirect), 0x0305);
    }

    #[test]
    fn compute_effective_mark_prefers_dns_on_equal_priority() {
        let ip_rule = Some(FlowRuleMatchResult { mark: FlowMark::from(0x0100), priority: 10 });
        let dns_rule = Some(FlowRuleMatchResult { mark: FlowMark::from(0x0305), priority: 10 });

        let (source, mark) = compute_effective_mark(&ip_rule, &dns_rule);
        let mark_value: u32 = mark.into();

        assert_eq!(source, FlowVerdictSource::DnsRule);
        assert_eq!(mark_value, 0x0305);
    }
}
