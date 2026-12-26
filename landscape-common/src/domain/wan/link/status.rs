//! Per-section runtime status for a WAN link, surfaced to REST/UI.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::service::ServiceStatus;

/// Aggregate lifecycle of a WAN link, derived from its section statuses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum WanLinkPhase {
    /// Config exists but no acquisition intent.
    #[default]
    Idle,
    Starting,
    Running,
    /// Session up with a failed sub-service, or session down while
    /// sub-services are still attached.
    Degraded,
    Failed,
    Stop,
}

/// Sections disabled by config report [`ServiceStatus::Stop`].
#[derive(Debug, Clone, Default, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanLinkStatus {
    pub state: WanLinkPhase,
    pub session: ServiceStatus,
    pub ipv4: ServiceStatus,
    pub pd: ServiceStatus,
    pub nat4: ServiceStatus,
    pub nat6: ServiceStatus,
    pub firewall: ServiceStatus,
    pub mss: ServiceStatus,
    /// Portal and health-check lifecycles are independent of the aggregate link state.
    pub portal: ServiceStatus,
    pub health_check: ServiceStatus,
    pub health_check_v6: ServiceStatus,
}

impl WanLinkStatus {
    /// `session = None` means the link has no session child (no acquisition
    /// intent).
    #[allow(clippy::too_many_arguments)]
    pub fn compute_state(
        active: bool,
        session: Option<ServiceStatus>,
        ipv4: ServiceStatus,
        pd: ServiceStatus,
        nat4: ServiceStatus,
        nat6: ServiceStatus,
        firewall: ServiceStatus,
        mss: ServiceStatus,
    ) -> WanLinkPhase {
        if !active {
            return WanLinkPhase::Idle;
        }

        let acquisition_failed = ipv4 == ServiceStatus::Failed || pd == ServiceStatus::Failed;
        let has_address = ipv4 == ServiceStatus::Running || pd == ServiceStatus::Running;
        let sections = [ipv4, pd, nat4, nat6, firewall, mss];
        let any_section_active =
            sections.iter().any(|s| matches!(s, ServiceStatus::Staring | ServiceStatus::Running));
        let any_section_failed = sections.iter().any(|s| matches!(s, ServiceStatus::Failed));

        match session {
            Some(ServiceStatus::Failed) => WanLinkPhase::Failed,
            Some(ServiceStatus::Staring) => WanLinkPhase::Starting,
            Some(ServiceStatus::Stopping | ServiceStatus::Stop | ServiceStatus::Disabled) => {
                if any_section_active {
                    WanLinkPhase::Degraded
                } else {
                    WanLinkPhase::Stop
                }
            }
            Some(ServiceStatus::Running) | None => {
                if acquisition_failed && !has_address {
                    WanLinkPhase::Failed
                } else if any_section_failed {
                    WanLinkPhase::Degraded
                } else if sections.iter().any(|s| matches!(s, ServiceStatus::Staring)) {
                    WanLinkPhase::Starting
                } else if any_section_active || session == Some(ServiceStatus::Running) {
                    WanLinkPhase::Running
                } else {
                    WanLinkPhase::Stop
                }
            }
        }
    }

    pub fn refresh(&mut self, active: bool) {
        self.state = Self::compute_state(
            active,
            Some(self.session.clone()),
            self.ipv4.clone(),
            self.pd.clone(),
            self.nat4.clone(),
            self.nat6.clone(),
            self.firewall.clone(),
            self.mss.clone(),
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionKind {
    Ipv4,
    Pd,
    Nat4,
    Nat6,
    Firewall,
    Mss,
    Portal,
    HealthCheck,
    HealthCheckV6,
}

pub type WanLinkStatusStore = Arc<RwLock<HashMap<Uuid, WanLinkStatus>>>;

#[derive(Clone)]
pub struct WanLinkStatusHandle {
    id: Uuid,
    store: WanLinkStatusStore,
    active: Arc<AtomicBool>,
}

impl WanLinkStatusHandle {
    pub fn new(id: Uuid, store: WanLinkStatusStore, active: bool) -> Self {
        Self {
            id,
            store,
            active: Arc::new(AtomicBool::new(active)),
        }
    }

    pub async fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::Relaxed);
        self.update(|_| {}).await;
    }

    pub async fn set_session(&self, status: ServiceStatus) {
        self.update(|entry| entry.session = status).await;
    }

    pub async fn set_section(&self, kind: SectionKind, status: ServiceStatus) {
        self.update(|entry| match kind {
            SectionKind::Ipv4 => entry.ipv4 = status,
            SectionKind::Pd => entry.pd = status,
            SectionKind::Nat4 => entry.nat4 = status,
            SectionKind::Nat6 => entry.nat6 = status,
            SectionKind::Firewall => entry.firewall = status,
            SectionKind::Mss => entry.mss = status,
            SectionKind::HealthCheckV6 => entry.health_check_v6 = status,
            SectionKind::Portal => entry.portal = status,
            SectionKind::HealthCheck => entry.health_check = status,
        })
        .await;
    }

    pub async fn remove(&self) {
        self.store.write().await.remove(&self.id);
    }

    async fn update(&self, modify: impl FnOnce(&mut WanLinkStatus)) {
        let active = self.active.load(Ordering::Relaxed);
        let mut map = self.store.write().await;
        let entry = map.entry(self.id).or_default();
        modify(entry);
        entry.refresh(active);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> ServiceStatus {
        ServiceStatus::Running
    }

    fn dead() -> ServiceStatus {
        ServiceStatus::Stop
    }

    fn failed() -> ServiceStatus {
        ServiceStatus::Failed
    }

    #[test]
    fn inactive_link_is_idle_no_matter_what() {
        assert_eq!(
            WanLinkStatus::compute_state(
                false,
                Some(failed()),
                dead(),
                failed(),
                failed(),
                failed(),
                failed(),
                failed()
            ),
            WanLinkPhase::Idle
        );
    }

    #[test]
    fn session_failed_means_link_failed() {
        assert_eq!(
            WanLinkStatus::compute_state(
                true,
                Some(failed()),
                dead(),
                ok(),
                ok(),
                ok(),
                ok(),
                ok()
            ),
            WanLinkPhase::Failed
        );
    }

    #[test]
    fn failed_section_degrades_a_running_link() {
        assert_eq!(
            WanLinkStatus::compute_state(
                true,
                Some(ok()),
                dead(),
                ok(),
                ok(),
                failed(),
                dead(),
                failed()
            ),
            WanLinkPhase::Degraded
        );
    }

    #[test]
    fn stopped_session_with_live_sections_is_degraded() {
        assert_eq!(
            WanLinkStatus::compute_state(
                true,
                Some(dead()),
                dead(),
                ok(),
                ok(),
                dead(),
                dead(),
                dead()
            ),
            WanLinkPhase::Degraded
        );
    }

    #[test]
    fn no_session_follows_sections() {
        assert_eq!(
            WanLinkStatus::compute_state(true, None, dead(), ok(), ok(), dead(), dead(), dead()),
            WanLinkPhase::Running
        );
    }

    #[test]
    fn ipv4_participates_in_status_priority() {
        let mut link = WanLinkStatus {
            session: ok(),
            ipv4: ServiceStatus::Staring,
            nat4: failed(),
            ..Default::default()
        };
        link.refresh(true);
        assert_eq!(link.state, WanLinkPhase::Degraded);
        link.nat4 = dead();
        link.refresh(true);
        assert_eq!(link.state, WanLinkPhase::Starting);
        link.ipv4 = failed();
        link.refresh(true);
        assert_eq!(link.state, WanLinkPhase::Failed);
        link.pd = ok();
        link.refresh(true);
        assert_eq!(link.state, WanLinkPhase::Degraded);
        link.session = dead();
        link.ipv4 = ok();
        link.pd = dead();
        link.refresh(true);
        assert_eq!(link.state, WanLinkPhase::Degraded);
    }
}
