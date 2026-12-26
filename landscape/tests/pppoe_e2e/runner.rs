use super::cmd::enter_netns;
use super::env::ClientIfaceInfo;
use landscape::wan_service::pppoe_client::{PPPoEClientConfig, run};
use landscape_common::domain::wan::link::{WanLinkStateHandle, WanSessionStatus};
use landscape_common::route::RouteTargetKind;
use landscape_common::route::dataplane::{FlowWanTargets, WanTargetBatch, WanTargetCandidate};
use landscape_common::service::{ServiceHandle, ServiceStatus};
use landscape_ebpf::runtime::EbpfRuntime;
use std::sync::Arc;
use std::time::Duration;

// ── client spec ──────────────────────────────────────────────────────────────

pub(super) struct ClientSpec {
    pub(super) username: String,
    pub(super) password: String,
    pub(super) mtu: u16,
    /// LCP echo interval override (`lcp_echo_interval`); `None` = default.
    pub(super) echo_interval_secs: Option<u64>,
    /// Redial backoff base override (`redial_backoff_base_secs`); `None` =
    /// default 300 s.
    pub(super) redial_backoff_base_secs: Option<u64>,
}

// ── client runner ────────────────────────────────────────────────────────────

pub(super) struct ClientHandle {
    pub(super) status: ServiceHandle,
    pub(super) link: WanLinkStateHandle,
    pub(super) runtime: Arc<arc_swap::ArcSwap<WanSessionStatus>>,
    done_rx: std::sync::mpsc::Receiver<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ClientHandle {
    fn drop(&mut self) {
        if self.thread.is_some() {
            // A failed assertion must not leave the client dialing in a
            // detached namespace once the test releases its map space.
            if !self.status.is_exit() {
                self.status.just_change_status(ServiceStatus::Stopping);
            }
            let _ = self.join_inner(Duration::from_secs(5));
        }
    }
}

impl ClientHandle {
    /// Request a graceful stop and wait for the client task to finish.
    pub(super) fn stop_and_join(mut self, timeout: Duration) -> Result<(), String> {
        if !self.status.is_exit() {
            self.status.just_change_status(ServiceStatus::Stopping);
        }
        self.join_inner(timeout)
    }

    /// Wait for the client task to finish WITHOUT requesting a stop (for
    /// clients that are expected to exit on their own).
    pub(super) fn join(mut self, timeout: Duration) -> Result<(), String> {
        self.join_inner(timeout)
    }

    fn join_inner(&mut self, timeout: Duration) -> Result<(), String> {
        self.done_rx
            .recv_timeout(timeout)
            .map_err(|e| format!("client task did not finish within {timeout:?}: {e}"))?;
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| "client thread panicked".to_string())?;
        }
        Ok(())
    }
}

/// Spawn the REAL PPPoE client (`wan_service::pppoe_client::run`) inside the
/// client network namespace.  `setns(2)` only affects the calling thread, so
/// the client runs on a dedicated OS thread with its own single-threaded
/// tokio runtime; the returned handle lets the (host-side) test thread steer
/// and observe the shared `ServiceHandle`.  `scenario` selects the client's
/// isolated eBPF map space so parallel scenarios never share one.
pub(super) fn start_client(
    client_ns: &str,
    scenario: &str,
    info: &ClientIfaceInfo,
    spec: &ClientSpec,
) -> ClientHandle {
    let status = ServiceHandle::new();
    let (link, _) = WanLinkStateHandle::new(None);
    let client_link = link.clone();
    let runtime = Arc::new(arc_swap::ArcSwap::from_pointee(WanSessionStatus::Idle));
    let client_runtime = runtime.clone();
    // Move to `Staring` synchronously before spawning so observers can never
    // mistake the watch channel's initial `Stop` value for a terminal state
    // (run() also sets `Staring`, which is then a harmless no-op warning).
    status.just_change_status(ServiceStatus::Staring);
    let status_for_task = status.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let ns = client_ns.to_string();
    let scenario = scenario.to_string();
    let cfg = PPPoEClientConfig {
        link_id: uuid::Uuid::new_v4(),
        chain_id: 1,
        index: info.index,
        iface_name: info.name.clone(),
        iface_mac: info.mac,
        peer_id: spec.username.clone(),
        password: spec.password.clone(),
        requested_mru: spec.mtu,
        ac_name: None,
        lcp_echo_interval: spec.echo_interval_secs,
        redial_backoff_base_secs: spec.redial_backoff_base_secs,
    };

    let thread = std::thread::spawn(move || {
        enter_netns(&ns).expect("enter client netns");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime in client ns");
        rt.block_on(async move {
            let ebpf_rt = Arc::new(
                EbpfRuntime::init(&super::test_bpf_map_space(&scenario), None)
                    .expect("ebpf runtime in client ns"),
            );
            let _wan_route = landscape_ebpf::chain::tc_wan_route::init_tc_wan_route(
                &ebpf_rt, cfg.index, true, false,
            )
            .expect("attach tc_wan_ingress_intro in client ns");
            // The standalone client has no route service. Give host traffic
            // the same default WAN target that service publishes for IPCP.
            let target = WanTargetCandidate {
                ifindex: cfg.index,
                link_chain_id: cfg.chain_id,
                has_mac: true,
                kind: RouteTargetKind::WanLink,
                weight: 1,
            };
            ebpf_rt
                .clone()
                .route_table()
                .replace_wan_targets(&WanTargetBatch::new(
                    vec![FlowWanTargets::new(0, vec![target])],
                    vec![],
                ))
                .await
                .expect("publish single-link WAN target");
            run(
                cfg,
                status_for_task,
                landscape_ebpf::chain::wan_link::WanLinkDataplane::new(
                    ebpf_rt.backbone().clone(),
                    1,
                    None,
                    false,
                )
                .expect("wan link dataplane in client ns"),
                Some(client_link),
                client_runtime,
                Default::default(),
            )
            .await;
        });

        let _ = done_tx.send(());
    });

    ClientHandle {
        status,
        link,
        runtime,
        done_rx,
        thread: Some(thread),
    }
}

// ── status observation ───────────────────────────────────────────────────────

#[derive(Debug)]
pub(super) struct StatusOutcome {
    pub(super) ever_running: bool,
    pub(super) final_status: ServiceStatus,
}

/// Wait until the service reaches `Running`.
pub(super) async fn wait_for_running(
    status: &ServiceHandle,
    timeout: Duration,
) -> Result<(), String> {
    tokio::time::timeout(timeout, status.wait_for(|s| matches!(s, ServiceStatus::Running)))
        .await
        .map_err(|_| format!("client did not reach Running within {timeout:?}"))
}

/// Wait until the service reaches a terminal state (`Stop` or `Failed`).
pub(super) async fn wait_for_exit(
    status: &ServiceHandle,
    timeout: Duration,
) -> Result<StatusOutcome, String> {
    tokio::time::timeout(timeout, async {
        let mut ever_running = false;
        loop {
            let current = status.current();
            match current {
                ServiceStatus::Running => ever_running = true,
                ServiceStatus::Stop | ServiceStatus::Failed => {
                    return StatusOutcome { ever_running, final_status: current };
                }
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| format!("client did not reach a terminal state within {timeout:?}"))
}
