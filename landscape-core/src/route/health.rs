//! Link health aggregation: per-link snapshots pushed by the health-check
//! sections, flip-only change events, and cleanup when WAN routes go away.

use std::collections::HashMap;

use landscape_common::domain::ddns::IpFamily;
use landscape_common::event::hub::WanLinkHealthEvent;
use landscape_common::{
    domain::wan::link::{WanLinkHealthInfo, WanLinkHealthState},
    route::RouteOwner,
};
use uuid::Uuid;

use super::{IpRouteService, clone_locked_state};

pub type LinkHealths = HashMap<Uuid, WanLinkHealthInfo>;

/// Whether a WAN link is eligible for routing decisions.
///
/// Links without a health-check entry or still in `Unknown` (just started or
/// health check disabled) are always treated as available so startup/unmonitored
/// links are never evicted.
pub(crate) fn is_link_available(healths: &LinkHealths, link_id: Uuid) -> bool {
    healths.get(&link_id).is_none_or(|info| info.state != WanLinkHealthState::Unhealthy)
}

/// Whether a route owner is eligible for routing decisions. Non-link owners
/// (Docker/Netns) are not subject to WAN link health probing.
pub(crate) fn is_owner_available(healths: &LinkHealths, owner: &RouteOwner) -> bool {
    match owner {
        RouteOwner::Link(link_id) => is_link_available(healths, *link_id),
        RouteOwner::Netns(_) | RouteOwner::NativeContainer(_) => true,
    }
}

/// True only when a link has an active `Healthy` verdict (used to prefer a
/// verified-healthy backup over an unmonitored `Unknown` backup).
pub(crate) fn is_owner_verified_healthy(healths: &LinkHealths, owner: &RouteOwner) -> bool {
    match owner {
        RouteOwner::Link(link_id) => {
            healths.get(link_id).is_some_and(|info| info.state == WanLinkHealthState::Healthy)
        }
        RouteOwner::Netns(_) | RouteOwner::NativeContainer(_) => false,
    }
}

impl IpRouteService {
    fn family_healths(&self, family: IpFamily) -> &tokio::sync::RwLock<LinkHealths> {
        match family {
            IpFamily::Ipv4 => &self.link_healths,
            IpFamily::Ipv6 => &self.link_healths_v6,
        }
    }

    pub async fn get_ipv6_link_healths(&self) -> LinkHealths {
        clone_locked_state(&self.link_healths_v6).await
    }

    pub(crate) async fn clone_link_healths(&self) -> LinkHealths {
        clone_locked_state(&self.link_healths).await
    }

    /// Upsert a link's health snapshot; refreshes Flow 0 default routing and
    /// broadcasts only on state flips.
    pub async fn update_link_health(&self, info: WanLinkHealthInfo) {
        self.update_family_health(IpFamily::Ipv4, info).await;
    }

    pub async fn update_family_health(&self, family: IpFamily, info: WanLinkHealthInfo) {
        let flip = {
            let mut lock = self.family_healths(family).write().await;
            let from = lock.get(&info.link_id).map_or(WanLinkHealthState::Unknown, |old| old.state);
            let to = info.state;
            lock.insert(info.link_id, info.clone());
            (from != to).then(|| {
                self.default_inputs_changed(
                    family,
                    from == WanLinkHealthState::Unhealthy || to == WanLinkHealthState::Unhealthy,
                );
                WanLinkHealthEvent { family, link_id: info.link_id, from, to, info }
            })
        };
        if let Some(event) = flip {
            self.refresh_default_router().await;
            if event.to == WanLinkHealthState::Unhealthy {
                let routes = match family {
                    IpFamily::Ipv4 => &self.ipv4_wan_ifaces,
                    IpFamily::Ipv6 => &self.ipv6_wan_ifaces,
                };
                let link_chain_id = routes
                    .read()
                    .await
                    .get(&RouteOwner::Link(event.link_id))
                    .map(|target| target.link_chain_id)
                    .unwrap_or(0);
                if link_chain_id != 0 {
                    // When a link silently blackholes without tearing down its
                    // dataplane chain or NAT stage, retire only this failing
                    // link's return-path pins for the affected address family.
                    self.dataplane.invalidate_wan_link_cache(family, link_chain_id);
                }
            }
            self.route_events.send_health(event);
        }
    }

    /// Remove a link's health entry without refreshing or broadcasting; returns
    /// the flip-to-`Unknown` event when a real verdict existed.
    pub(crate) async fn clear_link_health_inner(
        &self,
        link_id: Uuid,
        family: IpFamily,
    ) -> Option<WanLinkHealthEvent> {
        let mut healths = self.family_healths(family).write().await;
        healths.remove(&link_id).and_then(|old| {
            if old.state == WanLinkHealthState::Unknown {
                return None;
            }
            self.default_inputs_changed(family, old.state == WanLinkHealthState::Unhealthy);
            Some(WanLinkHealthEvent {
                family,
                link_id,
                from: old.state,
                to: WanLinkHealthState::Unknown,
                info: old,
            })
        })
    }

    /// Drop a link's entry (session gone / section stopped), refreshing Flow 0
    /// and broadcasting the removal as a flip to `Unknown`; silent when nothing
    /// is stored.
    pub async fn clear_link_health(&self, link_id: Uuid) {
        self.clear_family_health(IpFamily::Ipv4, link_id).await;
    }

    pub async fn clear_family_health(&self, family: IpFamily, link_id: Uuid) {
        if let Some(event) = self.clear_link_health_inner(link_id, family).await {
            self.refresh_default_router().await;
            self.route_events.send_health(event);
        }
    }

    pub async fn get_link_health(&self, link_id: Uuid) -> Option<WanLinkHealthInfo> {
        self.link_healths.read().await.get(&link_id).cloned()
    }

    pub async fn get_link_healths(&self) -> LinkHealths {
        self.clone_link_healths().await
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use landscape_common::{
        domain::wan::link::{TargetHealthStat, WanLinkHealthState},
        route::{RouteTargetInfo, WanRouteTarget},
    };

    use super::*;

    fn info(link_id: Uuid, state: WanLinkHealthState) -> WanLinkHealthInfo {
        WanLinkHealthInfo {
            link_id,
            state,
            consecutive_failures: 0,
            targets: vec![TargetHealthStat {
                target: Ipv4Addr::new(1, 1, 1, 1).into(),
                last_rtt_ms: Some(20),
                rtt_ewma_ms: Some(20.0),
            }],
            rtt_ewma_ms: Some(20.0),
            loss_ewma: Some(0.0),
            last_success_at: None,
            last_failure_at: None,
            updated_at: 0.0,
        }
    }

    fn service() -> IpRouteService {
        super::super::test_used_ip_route()
    }

    #[tokio::test]
    async fn same_state_upsert_is_silent() {
        let (service, hub) = super::super::test_ip_route_with_events();
        let link = Uuid::new_v4();
        let mut events = hub.subscribe_wan_health();

        service.update_link_health(info(link, WanLinkHealthState::Unknown)).await;
        service.update_link_health(info(link, WanLinkHealthState::Unknown)).await;

        assert!(events.try_recv().is_err());
        assert!(service.get_link_health(link).await.is_some());
    }

    #[tokio::test]
    async fn state_flips_broadcast_with_snapshot() {
        let (service, hub) = super::super::test_ip_route_with_events();
        let link = Uuid::new_v4();
        let mut events = hub.subscribe_wan_health();

        service.update_link_health(info(link, WanLinkHealthState::Unknown)).await;
        service.update_link_health(info(link, WanLinkHealthState::Healthy)).await;
        service.update_link_health(info(link, WanLinkHealthState::Healthy)).await;
        service.update_link_health(info(link, WanLinkHealthState::Unhealthy)).await;

        let event = events.try_recv().unwrap();
        assert_eq!(event.link_id, link);
        assert_eq!(
            (event.from, event.to),
            (WanLinkHealthState::Unknown, WanLinkHealthState::Healthy)
        );
        assert_eq!(event.info.state, WanLinkHealthState::Healthy);

        let event = events.try_recv().unwrap();
        assert_eq!(
            (event.from, event.to),
            (WanLinkHealthState::Healthy, WanLinkHealthState::Unhealthy)
        );
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn clear_broadcasts_only_for_real_verdicts() {
        let (service, hub) = super::super::test_ip_route_with_events();
        let link = Uuid::new_v4();
        let mut events = hub.subscribe_wan_health();

        service.clear_link_health(link).await;
        service.update_link_health(info(link, WanLinkHealthState::Unknown)).await;
        service.clear_link_health(link).await;
        assert!(events.try_recv().is_err(), "no verdict ever existed");

        service.update_link_health(info(link, WanLinkHealthState::Healthy)).await;
        assert!(events.try_recv().is_ok());

        service.clear_link_health(link).await;
        let event = events.try_recv().unwrap();
        assert_eq!(event.to, WanLinkHealthState::Unknown);
        assert_eq!(event.from, WanLinkHealthState::Healthy);
        assert!(service.get_link_health(link).await.is_none());
        assert!(service.get_link_healths().await.is_empty());
    }

    #[tokio::test]
    async fn removing_a_link_wan_route_clears_its_health() {
        let service = service();
        let link = Uuid::new_v4();
        service
            .insert_ipv4_link_route(
                link,
                WanRouteTarget::link(
                    0,
                    RouteTargetInfo::new_gateway_v4(
                        1,
                        "eth0",
                        None,
                        Ipv4Addr::new(192, 0, 2, 2),
                        Ipv4Addr::new(192, 0, 2, 1),
                        false,
                    ),
                ),
            )
            .await;
        service.update_link_health(info(link, WanLinkHealthState::Healthy)).await;
        assert!(service.get_link_health(link).await.is_some());

        service.remove_ipv4_link_route(link).await;
        assert!(service.get_link_health(link).await.is_none(), "route gone clears health");
    }

    #[tokio::test]
    async fn removing_a_netns_route_keeps_link_health() {
        let service = service();
        let link = Uuid::new_v4();
        service.update_link_health(info(link, WanLinkHealthState::Healthy)).await;

        service
            .remove_ipv4_wan_route(&landscape_common::route::RouteOwner::Netns("web".to_string()))
            .await;

        assert!(
            service.get_link_health(link).await.is_some(),
            "netns removal must not touch link health"
        );
    }
}
