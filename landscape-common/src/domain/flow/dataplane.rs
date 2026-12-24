//! Flow rule sync: push flow-match rules and per-flow destination-IP
//! marks into the eBPF maps and invalidate the verdict cache.

use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::domain::flow::RuntimeFlowConfig;
use crate::domain::flow::ip_mark::{IpMarkInfo, PortMarkInfo};

/// One slot per numeric flow ID, shared by rule reloads and flow lifecycle changes.
#[derive(Clone, Default)]
pub struct DstMarkUpdates(Arc<Mutex<DstMarkState>>);

#[derive(Default)]
struct DstMarkState {
    current: CancellationToken,
    // Survives superseding edits until a clear or replacement actually succeeds.
    cleanup: Option<oneshot::Sender<()>>,
}

/// Created before reading the configuration. Retries keep this same generation.
pub struct DstMarkUpdate {
    updates: DstMarkUpdates,
    superseded: CancellationToken,
}

impl DstMarkUpdates {
    pub fn begin(&self) -> DstMarkUpdate {
        self.begin_update(None)
    }

    pub fn begin_cleanup(&self) -> (DstMarkUpdate, oneshot::Receiver<()>) {
        let (tx, rx) = oneshot::channel();
        (self.begin_update(Some(tx)), rx)
    }

    pub fn cleanup_pending(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).cleanup.is_some()
    }

    fn begin_update(&self, cleanup: Option<oneshot::Sender<()>>) -> DstMarkUpdate {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.current.cancel();
        state.current = CancellationToken::new();
        if cleanup.is_some() {
            state.cleanup = cleanup;
        }
        DstMarkUpdate {
            updates: self.clone(),
            superseded: state.current.clone(),
        }
    }
}

impl DstMarkUpdate {
    pub async fn superseded(&self) {
        self.superseded.cancelled().await;
    }

    /// Keep the generation stable from the final check through publication
    /// and rollback. A superseded build drops its private maps without writing.
    pub fn publish_if_current<E>(
        &self,
        publish: impl FnOnce() -> Result<(), E>,
    ) -> Result<bool, E> {
        let mut state = self.updates.0.lock().unwrap_or_else(|e| e.into_inner());
        if self.superseded.is_cancelled() {
            return Ok(false);
        }
        publish()?;
        if let Some(cleanup) = state.cleanup.take() {
            let _ = cleanup.send(());
        }
        Ok(true)
    }
}

/// eBPF capability for the flow rule services.
pub trait FlowRuleDataplane: Send + Sync {
    /// Reconcile the flow-match map to `configs` (also invalidates the
    /// LAN verdict cache on change).
    fn sync_flow_matches(&self, configs: &[RuntimeFlowConfig]);

    /// Report reconciliation failures so the service can retry the full snapshot.
    fn try_sync_flow_matches(&self, configs: &[RuntimeFlowConfig]) -> Result<(), String> {
        self.sync_flow_matches(configs);
        Ok(())
    }

    /// Create or update the per-flow destination-IP LPM marks of
    /// `flow_id`.
    fn set_dst_ip_marks(&self, flow_id: u32, ips: Vec<IpMarkInfo>);

    /// Create or update the per-flow destination L4 protocol/port-range
    /// marks of `flow_id`.
    fn set_dst_port_marks(&self, flow_id: u32, ports: Vec<PortMarkInfo>) {
        let _ = (flow_id, ports);
    }

    /// Refresh both kinds of destination marks. Fallible backends must stop
    /// before replacing port rules if publishing either IP family fails.
    fn try_set_dst_marks(
        &self,
        flow_id: u32,
        ips: Vec<IpMarkInfo>,
        ports: Vec<PortMarkInfo>,
    ) -> Result<(), String> {
        self.set_dst_ip_marks(flow_id, ips);
        self.set_dst_port_marks(flow_id, ports);
        Ok(())
    }

    /// Backends with a costly preparation step can defer the generation
    /// check until their private maps are ready to swap into the dataplane.
    fn try_set_dst_marks_if_current(
        &self,
        flow_id: u32,
        ips: Vec<IpMarkInfo>,
        ports: Vec<PortMarkInfo>,
        update: &DstMarkUpdate,
    ) -> Result<bool, String> {
        update.publish_if_current(|| self.try_set_dst_marks(flow_id, ips, ports))
    }

    /// Recreate the LAN verdict-cache inner maps (invalidate all cached
    /// verdicts).
    fn invalidate_lan_cache(&self);
}

/// No-op implementation for tests.
pub struct NoopFlowRuleDataplane;

impl FlowRuleDataplane for NoopFlowRuleDataplane {
    fn sync_flow_matches(&self, _configs: &[RuntimeFlowConfig]) {}

    fn set_dst_ip_marks(&self, _flow_id: u32, _ips: Vec<IpMarkInfo>) {}

    fn invalidate_lan_cache(&self) {}
}
