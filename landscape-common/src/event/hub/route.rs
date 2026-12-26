//! WAN state changes are published synchronously after the route state is updated.
//! Consumers can re-read the current state if their broadcast reader lags.

use crate::database::FlowId;
use crate::{
    domain::{
        ddns::IpFamily,
        wan::link::{WanLinkHealthSnapshot, WanLinkHealthStatus},
    },
    route::RouteOwner,
};
use std::collections::HashMap;
use tokio::sync::{broadcast, watch};
use uuid::Uuid;

const ROUTE_CAPACITY: usize = 64;
const HEALTH_CAPACITY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WanRouteEventKind {
    Upserted,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanRouteEvent {
    pub owner: RouteOwner,
    pub family: IpFamily,
    pub kind: WanRouteEventKind,
}

/// Published when a link's debounced health state flips. `to: Unknown`
/// only ever means the entry was cleared: a verdict never falls back to
/// `Unknown` on its own.
#[derive(Debug, Clone, PartialEq)]
pub struct WanLinkHealthEvent {
    pub family: IpFamily,
    pub link_id: Uuid,
    pub from: WanLinkHealthStatus,
    pub to: WanLinkHealthStatus,
    /// Snapshot at the moment of the transition.
    pub info: WanLinkHealthSnapshot,
}

/// A generation changes even if a link redials with the same addresses.
/// An absent entry means Landscape has not yet observed this exit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppliedRoute {
    pub generation: u64,
    pub available: bool,
}

/// Latest successfully synchronized exits. Flow 0 is the default route.
/// Keep withdrawn entries so a slow observer can distinguish a withdrawal
/// from a route it has never seen, even after multiple coalesced changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedRoutes {
    pub ipv4: HashMap<FlowId, AppliedRoute>,
    pub ipv6: HashMap<FlowId, AppliedRoute>,
}

pub type AppliedRoutesReader = watch::Receiver<AppliedRoutes>;

pub type WanRouteEventReader = broadcast::Receiver<WanRouteEvent>;
pub type WanLinkHealthEventReader = broadcast::Receiver<WanLinkHealthEvent>;

#[derive(Debug, Clone, PartialEq)]
pub enum WanChangeEvent {
    Route(WanRouteEvent),
    Health(WanLinkHealthEvent),
}

/// Reads both broadcasts directly. Each source retains its own ordering and
/// lag counter. There is no ordering guarantee between the two sources.
pub struct WanChangeEventReader {
    routes: WanRouteEventReader,
    health: WanLinkHealthEventReader,
    routes_open: bool,
    health_open: bool,
}

impl WanChangeEventReader {
    pub(super) fn new(routes: WanRouteEventReader, health: WanLinkHealthEventReader) -> Self {
        Self {
            routes,
            health,
            routes_open: true,
            health_open: true,
        }
    }

    /// Forward lag from either source so consumers can refresh their state.
    /// Report closure only after both sources have drained.
    pub async fn recv(&mut self) -> Result<WanChangeEvent, broadcast::error::RecvError> {
        use broadcast::error::RecvError;

        loop {
            tokio::select! {
                result = self.routes.recv(), if self.routes_open => match result {
                    Err(RecvError::Closed) => self.routes_open = false,
                    other => return other.map(WanChangeEvent::Route),
                },
                result = self.health.recv(), if self.health_open => match result {
                    Err(RecvError::Closed) => self.health_open = false,
                    other => return other.map(WanChangeEvent::Health),
                },
                else => return Err(RecvError::Closed),
            }
        }
    }
}

/// Direct broadcasts preserve the route service's publication order without
/// enqueueing updates on the asynchronous device dispatcher.
#[derive(Clone)]
pub struct RouteEventSender {
    pub(super) applied: watch::Sender<AppliedRoutes>,
    pub(super) routes: broadcast::Sender<WanRouteEvent>,
    pub(super) health: broadcast::Sender<WanLinkHealthEvent>,
}

impl Default for RouteEventSender {
    fn default() -> Self {
        Self {
            applied: watch::channel(AppliedRoutes::default()).0,
            routes: broadcast::channel(ROUTE_CAPACITY).0,
            health: broadcast::channel(HEALTH_CAPACITY).0,
        }
    }
}

impl RouteEventSender {
    pub fn send_applied(&self, routes: AppliedRoutes) {
        self.applied.send_replace(routes);
    }

    pub fn send_route(&self, event: WanRouteEvent) {
        let _ = self.routes.send(event);
    }

    pub fn send_health(&self, event: WanLinkHealthEvent) {
        let _ = self.health.send(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::wan::link::HealthEvaluator;
    use broadcast::error::RecvError;

    #[tokio::test]
    async fn route_lag_is_recoverable_after_health_closes() {
        let (tx, routes) = broadcast::channel(1);
        let (health_tx, health) = broadcast::channel(1);
        let mut changes = WanChangeEventReader::new(routes, health);
        drop(health_tx);

        let mut event = WanRouteEvent {
            owner: RouteOwner::Link(Uuid::new_v4()),
            family: IpFamily::Ipv4,
            kind: WanRouteEventKind::Upserted,
        };
        tx.send(event.clone()).unwrap();
        event.kind = WanRouteEventKind::Removed;
        tx.send(event.clone()).unwrap();
        assert_eq!(changes.recv().await, Err(RecvError::Lagged(1)));
        drop(tx);
        assert_eq!(changes.recv().await, Ok(WanChangeEvent::Route(event)));
        assert_eq!(changes.recv().await, Err(RecvError::Closed));
    }

    #[tokio::test]
    async fn health_remains_readable_after_routes_close_and_a_wait_is_cancelled() {
        let (route_tx, routes) = broadcast::channel(1);
        let (tx, health) = broadcast::channel(1);
        let mut changes = WanChangeEventReader::new(routes, health);
        drop(route_tx);
        // Poll once with only the closed route channel ready, then cancel.
        tokio::select! {
            biased;
            result = changes.recv() => panic!("premature result: {result:?}"),
            _ = std::future::ready(()) => {}
        }

        let link_id = Uuid::new_v4();
        let event = WanLinkHealthEvent {
            family: IpFamily::Ipv4,
            link_id,
            from: WanLinkHealthStatus::Unhealthy,
            to: WanLinkHealthStatus::Unknown,
            info: HealthEvaluator::new(link_id, 1, 1, 1).info().clone(),
        };
        tx.send(event.clone()).unwrap();
        tx.send(event.clone()).unwrap();
        assert_eq!(changes.recv().await, Err(RecvError::Lagged(1)));
        assert_eq!(changes.recv().await, Ok(WanChangeEvent::Health(event)));
        drop(tx);
        assert_eq!(changes.recv().await, Err(RecvError::Closed));
    }
}
