use std::{collections::HashSet, sync::Arc, time::Duration};

use landscape_common::{
    concurrency::{spawn_task, task_label},
    domain::dns::error::DnsServiceError,
    event::dns::DnsEvent,
};
use landscape_core::route::WanRouteEvent;
use tokio::sync::{broadcast, mpsc};

use super::DnsCoordinator;
use crate::server::{FlowDependencySelector, FlowRuntimeRefreshKind};

impl DnsCoordinator {
    /// Consumes DNS change events until the channel closes. A failed refresh
    /// is logged and does not stop the observer.
    pub fn spawn_event_loop(
        self: &Arc<Self>,
        mut receiver: mpsc::Receiver<DnsEvent>,
        mut wan_routes: broadcast::Receiver<WanRouteEvent>,
    ) {
        let coordinator = self.clone();
        spawn_task(task_label::task::DNS_SERVICE_OBSERVER, async move {
            let mut delay = Duration::from_secs(1);
            let mut retry_at = None;
            let mut wan_open = true;
            loop {
                tokio::select! {
                    event = receiver.recv() => {
                        let Some(event) = event else { break };
                        if let Err(error) = coordinator.handle_event(event).await {
                            tracing::error!(%error, "failed to apply DNS event");
                        }
                    }
                    change = wan_routes.recv(), if wan_open => {
                        let family = match change {
                            Ok(event) => Some(event.family),
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                tracing::warn!(skipped, "missed WAN events, restarting all DNS upstreams");
                                wan_routes = wan_routes.resubscribe();
                                None
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                wan_open = false;
                                continue;
                            }
                        };
                        let restarted = coordinator.builder.restart_wan_resolvers(family);
                        tracing::info!(?family, restarted, "restarted DNS upstreams after WAN route change");
                    }
                    _ = coordinator.server.wait_for_listener_failure(), if retry_at.is_none() => {
                        retry_at = Some(tokio::time::Instant::now() + delay);
                    }
                    _ = async {
                        match retry_at {
                            Some(deadline) => tokio::time::sleep_until(deadline).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        // UDP owns the flow lifetime. Recover using current rules, serialized
                        // with ordinary refreshes; a manual stop clears the list of failures.
                        for flow_id in coordinator.server.failed_flow_ids().await {
                            if let Err(error) = coordinator.refresh_flow(flow_id, FlowRuntimeRefreshKind::Full).await {
                                tracing::warn!(flow_id, %error, "failed to recover DNS flow");
                            }
                        }
                        if coordinator.server.failed_flow_ids().await.is_empty() {
                            retry_at = None;
                            delay = Duration::from_secs(1);
                        } else {
                            delay = (delay * 2).min(Duration::from_secs(30));
                            retry_at = Some(tokio::time::Instant::now() + delay);
                        }
                    }
                }
            }
        });
    }

    async fn handle_event(&self, event: DnsEvent) -> Result<(), DnsServiceError> {
        match event {
            DnsEvent::RulesChanged { flow_id: None } => {
                self.refresh_all(FlowRuntimeRefreshKind::ResolveOnly).await?;
            }
            DnsEvent::RedirectsChanged { flow_id: None } => {
                self.refresh_all(FlowRuntimeRefreshKind::RedirectOnly).await?;
            }
            DnsEvent::GeoSitesChanged { changed_keys: None } => {
                self.refresh_all(FlowRuntimeRefreshKind::Full).await?;
            }
            DnsEvent::RulesChanged { flow_id: Some(flow_id) } => {
                self.refresh_flow(flow_id, FlowRuntimeRefreshKind::ResolveOnly).await?;
            }
            DnsEvent::RedirectsChanged { flow_id: Some(flow_id) } => {
                self.refresh_flow(flow_id, FlowRuntimeRefreshKind::RedirectOnly).await?;
            }
            DnsEvent::DynamicRedirectsChanged { flow_id: Some(flow_id), .. } => {
                self.refresh_flow(flow_id, FlowRuntimeRefreshKind::RedirectOnly).await?;
            }
            DnsEvent::DynamicRedirectsChanged { flow_id: None, source_id } => {
                let refreshed = self
                    .refresh_dependent_flows(
                        FlowDependencySelector::DynamicRedirectSource(source_id),
                        FlowRuntimeRefreshKind::RedirectOnly,
                    )
                    .await?;
                if refreshed == 0 {
                    self.refresh_all(FlowRuntimeRefreshKind::RedirectOnly).await?;
                }
            }
            DnsEvent::UpstreamsChanged { upstream_ids } => {
                let upstream_ids = upstream_ids.into_iter().collect::<HashSet<_>>();
                // Drop pooled resolvers unconditionally so the dependent flows
                // below rebuild them.
                self.builder.invalidate_upstreams(&upstream_ids);
                self.refresh_dependent_flows(
                    FlowDependencySelector::Upstreams(upstream_ids),
                    FlowRuntimeRefreshKind::ResolveOnly,
                )
                .await?;
            }
            DnsEvent::GeoSitesChanged { changed_keys: Some(changed_keys) } => {
                self.refresh_dependent_flows(
                    FlowDependencySelector::GeoKeys(changed_keys),
                    FlowRuntimeRefreshKind::Full,
                )
                .await?;
            }
        }
        Ok(())
    }
}
