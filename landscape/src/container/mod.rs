//! Native container runtime service.
//!
//! Owns the content-addressed image store, the embedded per-container shim
//! runtime, the in-flight image pull task manager, and event-driven
//! per-container supervisor tasks for `RestartPolicy` enforcement.

use landscape_common::database::store::{Change, WriteMode};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant};

use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::domain::iface::DeviceKind;
use landscape_common::route::{
    LanRouteInfo, LanRouteMode, RouteOwner, RouteTargetInfo, WanRouteTarget,
};
use landscape_common::system::container::{
    Container, ContainerConfig, ContainerDetail, ContainerFileListResp, ContainerFilePreviewResp,
    ContainerFlowEdgeMode, ContainerImageContainerRef, ContainerImagePullReq,
    ContainerImageSummary, ContainerInspect, ContainerInspectNetwork, ContainerInspectResources,
    ContainerNetwork, ContainerNetworkMode, ContainerRegistry, ContainerRunStatus,
    ContainerRuntimeState, LANDSCAPE_CONTAINER_DIR_NAME, RestartPolicy, error::ContainerApiError,
};
use landscape_common::system::pty::{LandscapePtySize, SessionChannel};
use landscape_container::bundle::BundleOptions;
use landscape_container::files::{
    ContainerFsView, ContainerMountPoint, MountRootPolicy, OpenedContainerFile,
};
use landscape_container::image::ImageStore;
use landscape_container::network;
use landscape_container::runtime::{
    ContainerRuntime, ContainerStateInfo, ContainerStatus, StartedContainer,
};
use landscape_database::container::repository::ContainerRepository;
use landscape_database::container_network::repository::ContainerNetworkRepository;
use landscape_database::container_registry::repository::ContainerRegistryRepository;
use landscape_ebpf::native_flow_edge::{NativeFlowEdgeHandle, attach_native_flow_edge};
use tokio::sync::{Mutex, watch};
use uuid::Uuid;

pub mod image;

pub use landscape_container::runtime::try_exec_helper_from_env;

use crate::sys_service::route::IpRouteService;
use crate::sys_service::web_pty::{LandscapePtySession, PtyCommand};
use image::ContainerImagePullManager;

const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_HTTP_LOG_TAIL_BYTES: usize = 256 * 1024;
const MAX_HTTP_LOG_TAIL_BYTES: usize = 2 * 1024 * 1024;
const BASE_RESTART_BACKOFF_SECS: u64 = 5;
const MAX_RESTART_BACKOFF_SECS: u64 = 60;
const HEALTHY_UPTIME_RESET: Duration = Duration::from_secs(30);

struct SupervisorHandle {
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

struct NativeFlowEdgeRegistration {
    owner: RouteOwner,
    handle: NativeFlowEdgeHandle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContainerLaunchSnapshot {
    config: ContainerConfig,
    network_mode: ContainerNetworkMode,
    network_id: Option<Uuid>,
    ipv4: Option<String>,
    host_ipv4: Option<String>,
    mac: Option<String>,
    image_digest: String,
    /// Host `(st_dev, st_ino)` for each bind-mount target captured at launch
    /// so read-only file browsing detects swapped mount roots.
    mount_identities: HashMap<PathBuf, (u64, u64)>,
}

impl ContainerLaunchSnapshot {
    fn from_container(
        container: &Container,
        image_digest: String,
        mount_identities: HashMap<PathBuf, (u64, u64)>,
    ) -> Self {
        Self {
            config: container.config.clone(),
            network_mode: container.network_mode,
            network_id: container.network_id,
            ipv4: container.ipv4.clone(),
            host_ipv4: container.host_ipv4.clone(),
            mac: container.mac.clone(),
            image_digest,
            mount_identities,
        }
    }

    fn differs_from(&self, container: &Container, current_image_digest: Option<&str>) -> bool {
        self.config != container.config
            || self.network_mode != container.network_mode
            || self.network_id != container.network_id
            || self.ipv4 != container.ipv4
            || self.host_ipv4 != container.host_ipv4
            || self.mac != container.mac
            || current_image_digest != Some(self.image_digest.as_str())
    }
}

#[derive(Debug, Clone, Default)]
struct ContainerLifecycleInfo {
    restarting: bool,
    next_restart_at: Option<String>,
    restart_count: u32,
    last_exit_code: Option<i32>,
    last_error: Option<String>,
    /// Image digest pinned while `launch_once` is in progress so concurrent
    /// image GC/delete cannot reclaim layers between image load and launch.
    launching_image_digest: Option<String>,
    launched: Option<ContainerLaunchSnapshot>,
}

impl ContainerLifecycleInfo {
    fn finish_supervisor(&mut self, teardown_confirmed: bool) {
        self.restarting = false;
        self.next_restart_at = None;
        if teardown_confirmed {
            self.launched = None;
        }
    }
}

struct LaunchingDigestGuard {
    lifecycle: Arc<StdMutex<HashMap<Uuid, ContainerLifecycleInfo>>>,
    id: Uuid,
    armed: bool,
}

impl LaunchingDigestGuard {
    fn arm(
        lifecycle: Arc<StdMutex<HashMap<Uuid, ContainerLifecycleInfo>>>,
        id: Uuid,
        digest: String,
    ) -> Self {
        {
            let mut guard = lifecycle.lock().unwrap_or_else(|e| e.into_inner());
            guard.entry(id).or_default().launching_image_digest = Some(digest);
        }
        Self { lifecycle, id, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for LaunchingDigestGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut guard = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(info) = guard.get_mut(&self.id) {
            info.launching_image_digest = None;
        }
    }
}

#[derive(Clone)]
pub struct LandscapeContainerService {
    image_store: ImageStore,
    runtime: ContainerRuntime,
    /// Desired-state container configs.
    container_store: ContainerRepository,
    /// Desired-state container bridge networks.
    network_store: ContainerNetworkRepository,
    /// Persisted container image registries and mirrors.
    registry_store: ContainerRegistryRepository,
    route_service: IpRouteService,
    /// Host-injected Flow edge registrations keyed by container ID.
    flow_edges: Arc<Mutex<HashMap<Uuid, NativeFlowEdgeRegistration>>>,
    pub pull_manager: ContainerImagePullManager,
    /// Per-container serialization for API/lifecycle operations.
    op_locks: Arc<StdMutex<HashMap<Uuid, Weak<Mutex<()>>>>>,
    /// Serializes automatic IPv4 allocation on container bridges.
    ip_alloc_lock: Arc<Mutex<()>>,
    /// Active event-driven supervisors keyed by container ID.
    supervisors: Arc<Mutex<HashMap<Uuid, SupervisorHandle>>>,
    /// In-memory lifecycle observability and drift snapshots keyed by container ID.
    lifecycle: Arc<StdMutex<HashMap<Uuid, ContainerLifecycleInfo>>>,
    /// One-shot boot startup task handle so `shutdown()` can await/abort it.
    boot_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    /// Global shutdown signal so boot startup and supervisors exit immediately
    /// on shutdown.
    shutdown_tx: Arc<watch::Sender<bool>>,
}

// Called once before the service can accept multipart uploads.
fn cleanup_abandoned_uploads(root: &std::path::Path) {
    if let Ok(entries) = std::fs::read_dir(root.join("uploads")) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name
                .to_str()
                .and_then(|s| s.strip_prefix("upload-")?.strip_suffix(".tar"))
                .is_some_and(|id| Uuid::parse_str(id).is_ok())
                && let Err(err) = std::fs::remove_file(entry.path())
            {
                tracing::warn!("failed to remove abandoned image upload: {err}");
            }
        }
    }
}

impl LandscapeContainerService {
    pub fn new(
        home_path: PathBuf,
        container_store: ContainerRepository,
        network_store: ContainerNetworkRepository,
        registry_store: ContainerRegistryRepository,
        route_service: IpRouteService,
    ) -> Result<Self, landscape_container::ContainerError> {
        let container_root = home_path.join(LANDSCAPE_CONTAINER_DIR_NAME);
        let runtime = ContainerRuntime::new(&container_root)?;
        cleanup_abandoned_uploads(&container_root);
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Self {
            image_store: ImageStore::new(container_root),
            runtime,
            container_store,
            network_store,
            registry_store,
            route_service,
            flow_edges: Arc::new(Mutex::new(HashMap::new())),
            pull_manager: ContainerImagePullManager::new(),
            op_locks: Arc::new(StdMutex::new(HashMap::new())),
            ip_alloc_lock: Arc::new(Mutex::new(())),
            supervisors: Arc::new(Mutex::new(HashMap::new())),
            lifecycle: Arc::new(StdMutex::new(HashMap::new())),
            boot_handle: Arc::new(Mutex::new(None)),
            shutdown_tx: Arc::new(shutdown_tx),
        })
    }

    pub fn image_store(&self) -> &ImageStore {
        &self.image_store
    }

    pub fn runtime(&self) -> &ContainerRuntime {
        &self.runtime
    }

    fn container_op_lock(&self, id: Uuid) -> Arc<Mutex<()>> {
        let mut locks = self.op_locks.lock().unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = locks.get(&id).and_then(Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(id, Arc::downgrade(&lock));
        lock
    }

    async fn cleanup_native_flow_edge(&self, id: Uuid) {
        let registration = self.flow_edges.lock().await.remove(&id);
        let Some(registration) = registration else {
            return;
        };
        let owner = registration.owner;
        self.route_service.remove_ipv4_wan_route(&owner).await;
        self.route_service.remove_ipv6_wan_route(&owner).await;
        if let Err(error) = registration.handle.detach().await {
            tracing::warn!("failed to detach native flow edge for container {id}: {error}");
        }
    }

    async fn cleanup_all_native_flow_edges(&self) {
        let registrations: Vec<(Uuid, NativeFlowEdgeRegistration)> =
            self.flow_edges.lock().await.drain().collect();
        for (id, registration) in registrations {
            let owner = registration.owner;
            self.route_service.remove_ipv4_wan_route(&owner).await;
            self.route_service.remove_ipv6_wan_route(&owner).await;
            if let Err(error) = registration.handle.detach().await {
                tracing::warn!("failed to detach native flow edge for container {id}: {error}");
            }
        }
    }

    async fn register_native_flow_edge(
        &self,
        id: Uuid,
        host_ifindex: u32,
        host_veth: &str,
        handle: NativeFlowEdgeHandle,
    ) {
        let route_owner = RouteOwner::NativeContainer(id);
        let (ipv4, ipv6) = RouteTargetInfo::new_native_container(host_ifindex, host_veth);
        self.route_service.insert_ipv4_wan_route(&route_owner, WanRouteTarget::netns(ipv4)).await;
        self.route_service.insert_ipv6_wan_route(&route_owner, WanRouteTarget::netns(ipv6)).await;
        self.flow_edges
            .lock()
            .await
            .insert(id, NativeFlowEdgeRegistration { owner: route_owner, handle });
    }

    /// Spawn the one-shot boot startup task:
    /// 1. Cleans up any stale containers left behind by a previous crash
    ///    (preserving each container's `upper/`).
    /// 2. Starts all `enable == true` containers whose image is already local,
    ///    each managed by its own event-driven supervisor task.
    pub fn start_reconciler(&self) {
        let service = self.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();
        let handle = spawn_task(task_label::task::CONTAINER_RECONCILER, async move {
            let failed_ids = service.runtime.stop_all(Duration::from_secs(5)).await;
            if !failed_ids.is_empty() {
                tracing::warn!(
                    "container startup crash-recovery had {} error(s): {:?}",
                    failed_ids.len(),
                    failed_ids
                );
            }
            network::cleanup_all_stale_container_networks(&failed_ids).await;

            if *shutdown_rx.borrow() {
                return;
            }

            // Materialize all enabled managed bridges before starting containers.
            if let Ok(networks) = service.network_store.list().await {
                for net in networks {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                    if net.enable {
                        if let Err(error) = network::ensure_bridge(&net.bridge_config()).await {
                            tracing::warn!(
                                "boot failed to materialize container bridge '{}': {error}",
                                net.bridge_name
                            );
                        } else {
                            service.sync_network_lan_route(&net).await;
                        }
                    }
                }
            }

            let containers = match service.container_store.list().await {
                Ok(list) => list,
                Err(error) => {
                    tracing::warn!("failed to list containers on boot: {error}");
                    return;
                }
            };

            for container in containers {
                if *shutdown_rx.borrow() {
                    return;
                }
                if !container.enable {
                    continue;
                }
                match service.start_container(container.id).await {
                    Ok(_) => {
                        tracing::info!(
                            "boot started container '{}' ({})",
                            container.config.name,
                            container.id
                        );
                    }
                    Err(ContainerApiError::ImageNotFound) => {
                        tracing::debug!(
                            "boot skipping container '{}' ({}): image '{}' not pulled locally",
                            container.config.name,
                            container.id,
                            container.config.image
                        );
                    }
                    Err(error) => {
                        tracing::warn!(
                            "boot failed to start container '{}' ({}): {error}",
                            container.config.name,
                            container.id
                        );
                    }
                }
            }
        });

        if let Ok(mut guard) = self.boot_handle.try_lock() {
            *guard = Some(handle);
        }
    }

    /// Gracefully stop all active container supervisors and containers while
    /// preserving each container's `upper/` writable layer. Returns the number
    /// of stop failures.
    pub async fn shutdown(&self, timeout: Duration) -> usize {
        let _ = self.shutdown_tx.send(true);

        if let Some(mut boot) = self.boot_handle.lock().await.take()
            && tokio::time::timeout(Duration::from_secs(2), &mut boot).await.is_err()
        {
            boot.abort();
            let _ = boot.await;
        }

        let handles: Vec<(Uuid, SupervisorHandle)> =
            self.supervisors.lock().await.drain().collect();
        let wait_limit = timeout.max(DEFAULT_STOP_TIMEOUT) + Duration::from_secs(3);
        let tasks = handles.into_iter().map(|(id, sup)| async move {
            let _ = sup.stop_tx.send(true);
            let mut task = sup.task;
            if tokio::time::timeout(wait_limit, &mut task).await.is_err() {
                tracing::warn!("supervisor for container {id} timed out during shutdown; aborting");
                task.abort();
                let _ = task.await;
            }
        });
        futures::future::join_all(tasks).await;

        self.cleanup_all_native_flow_edges().await;

        // Safety net for any container not currently owned by a supervisor;
        // sweep container-owned netns/veths while skipping any container that
        // failed to stop so a stuck container does not lose its network.
        let failed_ids = self.runtime.stop_all(timeout).await;
        network::cleanup_all_stale_container_networks(&failed_ids).await;
        failed_ids.len()
    }

    fn update_lifecycle(&self, id: Uuid, f: impl FnOnce(&mut ContainerLifecycleInfo)) {
        let mut map = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        f(map.entry(id).or_default());
    }

    fn get_lifecycle(&self, id: Uuid) -> ContainerLifecycleInfo {
        self.lifecycle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
            .unwrap_or_default()
    }

    fn remove_lifecycle(&self, id: Uuid) {
        self.lifecycle.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    }

    fn build_runtime_state(
        &self,
        container: &Container,
        live: Option<&ContainerStateInfo>,
    ) -> ContainerRuntimeState {
        let info = self.get_lifecycle(container.id);
        let mut state = live.map(to_runtime_state).unwrap_or_default();
        if live.is_none() && info.restarting {
            state.status = ContainerRunStatus::Restarting;
        }
        state.restart_count = info.restart_count;
        state.last_exit_code = info.last_exit_code;
        state.last_error = info.last_error;
        state.next_restart_at = if state.status == ContainerRunStatus::Restarting {
            info.next_restart_at
        } else {
            None
        };
        if live.is_some()
            && let Some(snapshot) = info.launched.as_ref()
        {
            let current_digest = self.image_store.digest_for_reference(&container.config.image);
            state.needs_restart = snapshot.differs_from(container, current_digest.as_deref());
            state.running_image_digest = Some(snapshot.image_digest.clone());
        }
        state
    }

    // -------------------------------------------------------------------------
    // Container CRUD & Lifecycle
    // -------------------------------------------------------------------------

    pub async fn list_containers(&self) -> Result<Vec<ContainerDetail>, ContainerApiError> {
        let containers = self.container_store.list().await.map_err(|error| {
            tracing::error!("failed to list containers: {error}");
            ContainerApiError::ListFailed
        })?;
        let states = self.runtime.list_states().await.unwrap_or_default();
        let state_map: HashMap<String, ContainerStateInfo> =
            states.into_iter().map(|s| (s.id.clone(), s)).collect();

        Ok(containers
            .into_iter()
            .map(|container| {
                let live = state_map.get(&container.id.to_string());
                let runtime = self.build_runtime_state(&container, live);
                ContainerDetail { container, runtime }
            })
            .collect())
    }

    pub async fn get_container(&self, id: Uuid) -> Result<ContainerDetail, ContainerApiError> {
        let container = self
            .container_store
            .find_by_id(id)
            .await
            .map_err(|error| {
                tracing::error!("failed to query container {id}: {error}");
                ContainerApiError::ListFailed
            })?
            .ok_or(ContainerApiError::NotFound)?;

        let live = self.runtime.state(&id.to_string()).await.ok().flatten();
        let runtime = self.build_runtime_state(&container, live.as_ref());

        Ok(ContainerDetail { container, runtime })
    }

    async fn allocate_bridge_ipv4_for_container(
        &self,
        container_id: Uuid,
        network_id: Uuid,
    ) -> Result<String, ContainerApiError> {
        let net = self
            .network_store
            .find_by_id(network_id)
            .await
            .map_err(|error| {
                tracing::error!("failed to load container network {network_id}: {error}");
                ContainerApiError::NetworkFailed
            })?
            .ok_or(ContainerApiError::NetworkNotFound(network_id))?;

        let gateway: Ipv4Addr =
            net.gateway.parse().map_err(|_| ContainerApiError::InvalidConfig)?;

        let containers = self.container_store.list().await.map_err(|error| {
            tracing::error!("failed to list containers for IP allocation: {error}");
            ContainerApiError::ListFailed
        })?;

        let occupied: HashSet<Ipv4Addr> = containers
            .into_iter()
            .filter(|c| {
                c.id != container_id
                    && c.network_mode == ContainerNetworkMode::Bridge
                    && c.network_id == Some(network_id)
            })
            .filter_map(|c| c.ipv4.as_deref().and_then(|s| s.trim().parse::<Ipv4Addr>().ok()))
            .collect();

        network::allocate_bridge_ipv4(gateway, net.prefix, &occupied)
            .map(|ip| ip.to_string())
            .ok_or_else(|| {
                tracing::warn!(
                    "no available IPv4 address left in container bridge '{}' ({}/{})",
                    net.bridge_name,
                    net.gateway,
                    net.prefix
                );
                ContainerApiError::InvalidConfig
            })
    }

    pub async fn write_container(
        &self,
        mode: WriteMode,
        mut container: Container,
    ) -> Result<Container, DbError> {
        let op_lock = self.container_op_lock(container.id);
        let _guard = op_lock.lock().await;

        if !container.config.mounts.is_empty() {
            let mounts = container.config.mounts.clone();
            tokio::task::spawn_blocking(move || {
                mounts
                    .iter()
                    .try_for_each(|m| landscape_container::bundle::check_bind_source(&m.source))
            })
            .await
            .map_err(|e| DbError::Internal(e.to_string()))?
            .map_err(|err| {
                let api = match err {
                    landscape_container::ContainerError::MountSourceSymlink { path, hint } => {
                        ContainerApiError::MountSourceSymlink { path, hint }
                    }
                    _ => ContainerApiError::InvalidConfig,
                };
                DbError::Validation(api.into())
            })?;
        }

        if container.ipv4.as_deref().is_some_and(|s| s.trim().is_empty()) {
            container.ipv4 = None;
        }

        let _alloc_guard = if container.network_mode == ContainerNetworkMode::Bridge
            && container.ipv4.is_none()
            && let Some(network_id) = container.network_id
        {
            let guard = self.ip_alloc_lock.lock().await;
            let allocated = self
                .allocate_bridge_ipv4_for_container(container.id, network_id)
                .await
                .map_err(|e| DbError::Validation(e.into()))?;
            container.ipv4 = Some(allocated);
            Some(guard)
        } else {
            None
        };

        let saved = self.container_store.write(container, mode).await?.new;
        drop(_alloc_guard);

        if !saved.enable
            && let Err(error) = self.stop_supervisor_and_runtime(saved.id).await
        {
            tracing::warn!("failed to stop container {} after disabling it: {error}", saved.id);
        }
        Ok(saved)
    }

    pub async fn delete_container(&self, id: Uuid, force: bool) -> Result<(), ContainerApiError> {
        let op_lock = self.container_op_lock(id);
        let _guard = op_lock.lock().await;

        let existing = self.container_store.find_by_id(id).await.map_err(|error| {
            tracing::error!("failed to look up container {id} before delete: {error}");
            ContainerApiError::RemoveFailed
        })?;
        if existing.is_none() {
            return Err(ContainerApiError::NotFound);
        }

        let is_active = self.supervisors.lock().await.contains_key(&id)
            || self.runtime.state(&id.to_string()).await.ok().flatten().is_some();
        if is_active {
            if !force {
                return Err(ContainerApiError::RemoveFailed);
            }
            self.stop_supervisor_and_runtime(id).await.map_err(|error| {
                tracing::error!("failed to stop container {id} during force delete: {error}");
                ContainerApiError::RemoveFailed
            })?;
        }

        self.cleanup_native_flow_edge(id).await;
        self.runtime.remove(&id.to_string(), force).await.map_err(|error| {
            tracing::error!("failed to remove container runtime {id}: {error}");
            ContainerApiError::RemoveFailed
        })?;
        let _ = network::detach_container_network(&id.to_string()).await;

        self.container_store.delete_and_get(id).await.map_err(|error| {
            tracing::error!("failed to delete container {id} from db: {error}");
            ContainerApiError::RemoveFailed
        })?;
        self.remove_lifecycle(id);

        Ok(())
    }

    pub async fn start_container(
        &self,
        id: Uuid,
    ) -> Result<ContainerRuntimeState, ContainerApiError> {
        self.run_start_transaction(id, false).await
    }

    // A dropped API request must not leave a live process without its supervisor.
    async fn run_start_transaction(
        &self,
        id: Uuid,
        restart: bool,
    ) -> Result<ContainerRuntimeState, ContainerApiError> {
        let service = self.clone();
        tokio::spawn(async move {
            let op_lock = service.container_op_lock(id);
            let _guard = op_lock.lock().await;
            if restart {
                service.stop_container_locked(id, false).await?;
            }
            service.start_container_locked(id).await
        })
        .await
        .map_err(|_| ContainerApiError::StartFailed)?
    }

    async fn start_container_locked(
        &self,
        id: Uuid,
    ) -> Result<ContainerRuntimeState, ContainerApiError> {
        if *self.shutdown_tx.borrow() {
            return Err(ContainerApiError::RuntimeUnavailable);
        }

        let mut container = self
            .container_store
            .find_by_id(id)
            .await
            .map_err(|error| {
                tracing::error!("failed to load container {id} before start: {error}");
                ContainerApiError::StartFailed
            })?
            .ok_or(ContainerApiError::NotFound)?;

        if self.supervisors.lock().await.contains_key(&id) {
            if let Some(info) = self.runtime.state(&id.to_string()).await.ok().flatten() {
                if !container.enable {
                    container.enable = true;
                    if let Err(error) =
                        self.container_store.write(container.clone(), WriteMode::Update).await
                    {
                        tracing::warn!("failed to persist enable=true for container {id}: {error}");
                    }
                }
                return Ok(self.build_runtime_state(&container, Some(&info)));
            }
            // Stale supervisor entry without a live process; clean it up.
            self.stop_supervisor_and_runtime(id).await.ok();
        }

        // Manual start resets previous restart count and error state.
        self.update_lifecycle(id, |lc| {
            lc.restart_count = 0;
            lc.restarting = false;
            lc.next_restart_at = None;
            lc.last_error = None;
        });

        let started = self.launch_once(&mut container).await?;

        if !container.enable {
            container.enable = true;
            if let Err(error) =
                self.container_store.write(container.clone(), WriteMode::Update).await
            {
                tracing::warn!("failed to persist enable=true for container {id}: {error}");
            }
        }

        let runtime_state = self.build_runtime_state(&container, Some(&started.state));
        self.spawn_supervisor(id, started).await;
        Ok(runtime_state)
    }

    async fn launch_once(
        &self,
        container: &mut Container,
    ) -> Result<StartedContainer, ContainerApiError> {
        let mut launching_guard: Option<LaunchingDigestGuard> = None;
        let lifecycle_for_pin = self.lifecycle.clone();
        let container_id = container.id;
        let image = match self
            .image_store
            .load_local_with(&container.config.image, |digest| {
                // Arm the launching pin while `ImageStore::maintenance.read()`
                // is still held so concurrent GC/delete cannot slip in between
                // image resolution and pinning.
                launching_guard = Some(LaunchingDigestGuard::arm(
                    lifecycle_for_pin,
                    container_id,
                    digest.to_string(),
                ));
            })
            .await
        {
            Ok(Some(img)) => img,
            Ok(None) => {
                self.update_lifecycle(container.id, |lc| {
                    lc.last_error =
                        Some(format!("image '{}' is not pulled locally", container.config.image));
                });
                return Err(ContainerApiError::ImageNotFound);
            }
            Err(error) => {
                tracing::error!(
                    "failed to load local image '{}' for container {}: {error}",
                    container.config.image,
                    container.id
                );
                self.update_lifecycle(container.id, |lc| {
                    lc.last_error = Some(format!("failed to load image: {error}"));
                });
                return Err(ContainerApiError::StartFailed);
            }
        };

        self.cleanup_native_flow_edge(container.id).await;

        let (bridge_cfg, effective_ipv4) = match container.network_mode {
            ContainerNetworkMode::Bridge => {
                let net_id = container.network_id.ok_or(ContainerApiError::NetworkIdRequired)?;
                let net = self
                    .network_store
                    .find_by_id(net_id)
                    .await
                    .map_err(|error| {
                        tracing::error!("failed to load container network {net_id}: {error}");
                        ContainerApiError::NetworkFailed
                    })?
                    .ok_or(ContainerApiError::NetworkNotFound(net_id))?;
                if !net.enable {
                    return Err(ContainerApiError::InvalidConfig);
                }
                let ipv4 = match container.ipv4.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    Some(ip) => Some(ip.to_string()),
                    None => {
                        let _alloc_guard = self.ip_alloc_lock.lock().await;
                        let allocated =
                            self.allocate_bridge_ipv4_for_container(container.id, net_id).await?;
                        container.ipv4 = Some(allocated.clone());
                        if let Err(error) =
                            self.container_store.write(container.clone(), WriteMode::Update).await
                        {
                            tracing::warn!(
                                "failed to persist auto-allocated IPv4 {allocated} for container {}: {error}",
                                container.id
                            );
                        }
                        Some(allocated)
                    }
                };
                (Some(net.bridge_config()), ipv4)
            }
            ContainerNetworkMode::None | ContainerNetworkMode::Veth => {
                (None, container.ipv4.clone())
            }
        };

        let attachment = network::build_attachment(
            container.network_mode,
            bridge_cfg,
            effective_ipv4.as_deref(),
            container.host_ipv4.as_deref(),
            container.mac.as_deref(),
        )
        .map_err(|error| {
            tracing::error!("invalid network attachment for container {}: {error}", container.id);
            ContainerApiError::InvalidConfig
        })?;

        let flow_edge_config = container.config.flow_edge.clone().filter(|config| config.enable);
        if flow_edge_config.is_some() && container.network_mode == ContainerNetworkMode::None {
            return Err(ContainerApiError::InvalidConfig);
        }

        let id_str = container.id.to_string();
        let attached =
            network::attach_container_network(&id_str, &attachment).await.map_err(|error| {
                tracing::error!("failed to attach network for container {}: {error}", container.id);
                self.update_lifecycle(container.id, |lc| {
                    lc.last_error = Some(format!("network attach failed: {error}"));
                });
                ContainerApiError::NetworkFailed
            })?;

        let native_edge = match (&flow_edge_config, &attached) {
            (Some(config), Some(network_info)) => {
                match attach_native_flow_edge(network_info.netns_path.clone(), config.clone()).await
                {
                    Ok(handle) => Some(handle),
                    Err(error) => {
                        tracing::error!(
                            "failed to attach native flow edge for container {}: {error}",
                            container.id
                        );
                        let _ = network::detach_container_network(&id_str).await;
                        return Err(ContainerApiError::StartFailed);
                    }
                }
            }
            (Some(_), None) => {
                let _ = network::detach_container_network(&id_str).await;
                return Err(ContainerApiError::InvalidConfig);
            }
            (None, _) => None,
        };

        let mut sysctls = BTreeMap::new();
        let ipv6_available =
            std::path::Path::new("/proc/sys/net/ipv6/conf/all/disable_ipv6").exists();
        if attached.is_some() && ipv6_available {
            if container.config.enable_ipv6 {
                sysctls.insert("net.ipv6.conf.eth0.disable_ipv6".to_string(), "0".to_string());
                sysctls.insert("net.ipv6.conf.eth0.accept_ra".to_string(), "2".to_string());
                sysctls.insert("net.ipv6.conf.eth0.autoconf".to_string(), "1".to_string());
            } else {
                sysctls.insert("net.ipv6.conf.eth0.accept_ra".to_string(), "0".to_string());
                sysctls.insert("net.ipv6.conf.eth0.autoconf".to_string(), "0".to_string());
            }
        }
        if let Some(ref flow_edge) = flow_edge_config {
            match flow_edge.mode {
                ContainerFlowEdgeMode::Tproxy | ContainerFlowEdgeMode::MultipleTproxy => {
                    sysctls.insert("net.ipv4.conf.lo.accept_local".to_string(), "1".to_string());
                }
                ContainerFlowEdgeMode::Route => {
                    sysctls.insert("net.ipv4.ip_forward".to_string(), "1".to_string());
                    if ipv6_available
                        && std::path::Path::new("/proc/sys/net/ipv6/conf/all/forwarding").exists()
                    {
                        sysctls.insert("net.ipv6.conf.all.forwarding".to_string(), "1".to_string());
                    }
                }
            }
        }
        let options = BundleOptions {
            netns_path: attached.as_ref().map(|a| a.netns_path.clone()),
            dns_server: attached.as_ref().and_then(|a| a.dns_server.clone()),
            sysctls,
            ..Default::default()
        };

        match self.runtime.start(&id_str, &image, &container.config, &options).await {
            Ok(started) => {
                let snapshot = ContainerLaunchSnapshot::from_container(
                    container,
                    image.manifest_digest,
                    started.mount_identities.clone(),
                );
                self.update_lifecycle(container.id, |lc| {
                    lc.restarting = false;
                    lc.next_restart_at = None;
                    lc.last_error = None;
                    lc.launching_image_digest = None;
                    lc.launched = Some(snapshot);
                });
                if let Some(ref mut guard) = launching_guard {
                    guard.disarm();
                }
                if let (Some(handle), Some(network_info)) = (native_edge, attached.as_ref()) {
                    self.register_native_flow_edge(
                        container.id,
                        network_info.host_ifindex,
                        &network_info.host_veth,
                        handle,
                    )
                    .await;
                }
                Ok(started)
            }
            Err(error) => {
                if let Some(handle) = native_edge {
                    let _ = handle.detach().await;
                }
                let _ = network::detach_container_network(&id_str).await;
                tracing::error!("failed to start container {}: {error}", container.id);
                // Do NOT clear `lc.launched` here: if an earlier stop failed to
                // confirm teardown, retaining `lc.launched` keeps the previously
                // mounted image layers protected from GC until teardown succeeds.
                self.update_lifecycle(container.id, |lc| {
                    lc.launching_image_digest = None;
                    lc.last_error = Some(error.to_string());
                });
                if let Some(ref mut guard) = launching_guard {
                    guard.disarm();
                }
                Err(ContainerApiError::StartFailed)
            }
        }
    }

    /// Spawn and register an event-driven supervisor for a newly started container.
    ///
    /// Listens on `exit_rx` (no polling!) and enforces `RestartPolicy`:
    /// - `No`: exits immediately after container exit.
    /// - `OnFailure`: restarts with exponential backoff **only if `exit_code != 0`**.
    /// - `Always`: restarts with exponential backoff on any exit unless stopped.
    async fn spawn_supervisor(&self, id: Uuid, initial: StartedContainer) {
        let service = self.clone();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let stop_tx_check = stop_tx.clone();

        // Hold `supervisors` lock while spawning and inserting so the task's
        // exit cleanup can never run before the handle is registered.
        let mut supervisors = self.supervisors.lock().await;

        let task = spawn_task(task_label::task::CONTAINER_RECONCILER, async move {
            let mut current_exit_rx: Option<watch::Receiver<Option<i32>>> = Some(initial.exit_rx);
            let mut started_at: Option<Instant> = Some(Instant::now());
            let mut failures: u32 = 0;
            let mut teardown_confirmed = false;

            loop {
                if *stop_rx.borrow() || *shutdown_rx.borrow() {
                    service.cleanup_native_flow_edge(id).await;
                    match service.runtime.stop(&id.to_string(), DEFAULT_STOP_TIMEOUT).await {
                        Ok(()) => {
                            teardown_confirmed = true;
                            let _ = network::detach_container_network(&id.to_string()).await;
                        }
                        Err(error) => {
                            tracing::warn!("supervisor failed to stop container {id}: {error}");
                        }
                    }
                    break;
                }

                let observed_exit = if let Some(ref mut exit_rx) = current_exit_rx {
                    if let Some(code) = *exit_rx.borrow() {
                        Some(code)
                    } else {
                        tokio::select! {
                            _ = stop_rx.changed() => {
                                if *stop_rx.borrow() {
                                    service.cleanup_native_flow_edge(id).await;
                                    match service.runtime.stop(&id.to_string(), DEFAULT_STOP_TIMEOUT).await {
                                        Ok(()) => {
                                            teardown_confirmed = true;
                                            let _ = network::detach_container_network(&id.to_string()).await;
                                        }
                                        Err(error) => {
                                            tracing::warn!("supervisor failed to stop container {id}: {error}");
                                        }
                                    }
                                    break;
                                }
                                continue;
                            }
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    service.cleanup_native_flow_edge(id).await;
                                    match service.runtime.stop(&id.to_string(), DEFAULT_STOP_TIMEOUT).await {
                                        Ok(()) => {
                                            teardown_confirmed = true;
                                            let _ = network::detach_container_network(&id.to_string()).await;
                                        }
                                        Err(error) => {
                                            tracing::warn!("supervisor failed to stop container {id}: {error}");
                                        }
                                    }
                                    break;
                                }
                                continue;
                            }
                            res = exit_rx.changed() => {
                                match res {
                                    Ok(()) => match *exit_rx.borrow() {
                                        Some(code) => Some(code),
                                        None => continue,
                                    },
                                    Err(_) => None,
                                }
                            }
                        }
                    }
                } else {
                    None
                };
                if current_exit_rx.take().is_some() {
                    // A watcher notification alone also covers shim crashes and wait errors.
                    if let Err(error) =
                        service.runtime.stop(&id.to_string(), DEFAULT_STOP_TIMEOUT).await
                    {
                        tracing::error!("unconfirmed teardown for {id}: {error}");
                        service.update_lifecycle(id, |lc| lc.last_error = Some(error.to_string()));
                        break;
                    }
                }
                teardown_confirmed = true;
                service.update_lifecycle(id, |lc| {
                    if let Some(code) = observed_exit {
                        lc.last_exit_code = Some(code);
                    }
                    lc.launched = None;
                });
                // Tear down the flow edge and container netns/veth now that it has exited.
                service.cleanup_native_flow_edge(id).await;
                let _ = network::detach_container_network(&id.to_string()).await;

                if *stop_rx.borrow() || *shutdown_rx.borrow() {
                    break;
                }

                // Reload latest config to honour updated `enable` / `restart` policy.
                let container = match service.container_store.find_by_id(id).await {
                    Ok(Some(c)) if c.enable => c,
                    _ => break,
                };

                let should_restart = restart_allowed(&container.config.restart, observed_exit);
                if !should_restart {
                    tracing::info!(
                        "container '{}' ({id}) exited with code {:?}; not restarting ({:?})",
                        container.config.name,
                        observed_exit,
                        container.config.restart
                    );
                    break;
                }

                if started_at.take().is_some_and(|t| t.elapsed() >= HEALTHY_UPTIME_RESET) {
                    failures = 0;
                }
                let delay_secs = BASE_RESTART_BACKOFF_SECS
                    .saturating_mul(1u64 << failures.min(4))
                    .min(MAX_RESTART_BACKOFF_SECS);
                failures = failures.saturating_add(1);

                let next_at = (chrono::Utc::now() + chrono::Duration::seconds(delay_secs as i64))
                    .to_rfc3339();
                service.update_lifecycle(id, |lc| {
                    lc.restarting = true;

                    lc.next_restart_at = Some(next_at);
                });

                tracing::info!(
                    "container '{}' ({id}) exited with code {:?}; restarting in {delay_secs}s",
                    container.config.name,
                    observed_exit
                );

                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(delay_secs)) => {}
                }

                if *stop_rx.borrow() || *shutdown_rx.borrow() {
                    break;
                }

                let mut latest = match service.container_store.find_by_id(id).await {
                    Ok(Some(c)) if c.enable => c,
                    _ => break,
                };

                if *stop_rx.borrow()
                    || *shutdown_rx.borrow()
                    || !restart_allowed(&latest.config.restart, observed_exit)
                {
                    break;
                }
                service.update_lifecycle(id, |lc| {
                    lc.restart_count = lc.restart_count.saturating_add(1)
                });
                match service.launch_once(&mut latest).await {
                    Ok(restarted) => {
                        teardown_confirmed = false;
                        current_exit_rx = Some(restarted.exit_rx);
                        started_at = Some(Instant::now());
                    }
                    Err(error) => {
                        tracing::warn!(
                            "supervisor failed to restart container '{}' ({id}): {error}",
                            latest.config.name
                        );
                    }
                }
            }

            service.update_lifecycle(id, |lc| lc.finish_supervisor(teardown_confirmed));

            let mut map = service.supervisors.lock().await;
            if map.get(&id).is_some_and(|entry| entry.stop_tx.same_channel(&stop_tx_check)) {
                map.remove(&id);
            }
        });

        supervisors.insert(id, SupervisorHandle { stop_tx, task });
    }

    async fn stop_supervisor_and_runtime(&self, id: Uuid) -> Result<(), ContainerApiError> {
        let sup = self.supervisors.lock().await.remove(&id);
        if let Some(sup) = sup {
            let _ = sup.stop_tx.send(true);
            let mut task = sup.task;
            if tokio::time::timeout(DEFAULT_STOP_TIMEOUT + Duration::from_secs(4), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        self.cleanup_native_flow_edge(id).await;
        let stop_res =
            self.runtime.stop(&id.to_string(), DEFAULT_STOP_TIMEOUT).await.map_err(|error| {
                tracing::error!("failed to stop container {id}: {error}");
                ContainerApiError::StopFailed
            });
        if stop_res.is_ok() {
            let _ = network::detach_container_network(&id.to_string()).await;
            self.update_lifecycle(id, |lc| {
                lc.restarting = false;
                lc.next_restart_at = None;
                lc.launched = None;
            });
        }
        stop_res
    }

    pub async fn stop_container(&self, id: Uuid) -> Result<(), ContainerApiError> {
        let op_lock = self.container_op_lock(id);
        let _guard = op_lock.lock().await;
        self.stop_container_locked(id, true).await
    }

    async fn stop_container_locked(
        &self,
        id: Uuid,
        persist_disabled: bool,
    ) -> Result<(), ContainerApiError> {
        let mut container = self
            .container_store
            .find_by_id(id)
            .await
            .map_err(|error| {
                tracing::error!("failed to look up container {id} before stop: {error}");
                ContainerApiError::StopFailed
            })?
            .ok_or(ContainerApiError::NotFound)?;

        self.stop_supervisor_and_runtime(id).await?;

        if persist_disabled && container.enable {
            container.enable = false;
            if let Err(error) = self.container_store.write(container, WriteMode::Update).await {
                tracing::warn!("failed to persist enable=false for container {id}: {error}");
            }
        }

        Ok(())
    }

    pub async fn restart_container(
        &self,
        id: Uuid,
    ) -> Result<ContainerRuntimeState, ContainerApiError> {
        self.run_start_transaction(id, true).await
    }

    /// Stop the container (if active), wipe its persistent writable overlay
    /// (`upper/` and `work/`), and optionally start it again. Persisted config,
    /// bind mounts, and logs are preserved.
    pub async fn reset_container_rootfs(
        &self,
        id: Uuid,
        restart: bool,
    ) -> Result<ContainerRuntimeState, ContainerApiError> {
        let service = self.clone();
        tokio::spawn(async move { service.reset_rootfs_transaction(id, restart).await })
            .await
            .map_err(|_| ContainerApiError::RemoveFailed)?
    }

    async fn reset_rootfs_transaction(
        &self,
        id: Uuid,
        restart: bool,
    ) -> Result<ContainerRuntimeState, ContainerApiError> {
        let op_lock = self.container_op_lock(id);
        let _guard = op_lock.lock().await;

        let container = self
            .container_store
            .find_by_id(id)
            .await
            .map_err(|error| {
                tracing::error!("failed to look up container {id} before reset-rootfs: {error}");
                ContainerApiError::StopFailed
            })?
            .ok_or(ContainerApiError::NotFound)?;

        self.stop_supervisor_and_runtime(id).await?;
        self.runtime.reset_rootfs(&id.to_string()).await.map_err(|error| {
            tracing::error!("failed to reset writable rootfs for container {id}: {error}");
            ContainerApiError::RemoveFailed
        })?;
        self.update_lifecycle(id, |lc| {
            lc.restart_count = 0;
            lc.last_exit_code = None;
            lc.last_error = None;
            lc.restarting = false;
            lc.next_restart_at = None;
            lc.launched = None;
        });

        if restart {
            self.start_container_locked(id).await
        } else {
            // A stopped container can still be enabled for the next boot.
            Ok(self.build_runtime_state(&container, None))
        }
    }

    pub async fn container_logs(
        &self,
        id: Uuid,
        tail_bytes: Option<usize>,
    ) -> Result<String, ContainerApiError> {
        let exists = self
            .container_store
            .find_by_id(id)
            .await
            .map_err(|error| {
                tracing::error!("failed to look up container {id} for logs: {error}");
                ContainerApiError::ListFailed
            })?
            .is_some();
        if !exists {
            return Err(ContainerApiError::NotFound);
        }

        let limit = tail_bytes.unwrap_or(DEFAULT_HTTP_LOG_TAIL_BYTES).min(MAX_HTTP_LOG_TAIL_BYTES);
        Ok(self.runtime.logs(&id.to_string(), Some(limit)).await)
    }

    pub async fn inspect_container(&self, id: Uuid) -> Result<ContainerInspect, ContainerApiError> {
        let detail = self.get_container(id).await?;
        let id_str = id.to_string();

        let (bridge_name, network_name) =
            match (detail.container.network_mode, detail.container.network_id) {
                (ContainerNetworkMode::Bridge, Some(net_id)) => {
                    match self.network_store.find_by_id(net_id).await {
                        Ok(Some(net)) => (Some(net.bridge_name), Some(net.name)),
                        _ => (None, None),
                    }
                }
                _ => (None, None),
            };

        let is_running = detail.runtime.status == ContainerRunStatus::Running;
        let live_net = if detail.container.network_mode != ContainerNetworkMode::None && is_running
        {
            network::inspect_container_network(&id_str).await
        } else {
            None
        };

        let host_veth = if detail.container.network_mode != ContainerNetworkMode::None && is_running
        {
            Some(network::host_veth_name_for(&id_str))
        } else {
            None
        };

        let network = ContainerInspectNetwork {
            host_veth,
            bridge_name,
            network_name,
            mac: live_net.as_ref().and_then(|n| n.mac.clone()),
            ipv4_addrs: live_net.as_ref().map(|n| n.ipv4_addrs.clone()).unwrap_or_default(),
            ipv6_addrs: live_net.as_ref().map(|n| n.ipv6_addrs.clone()).unwrap_or_default(),
            ipv4_gateway: live_net.as_ref().and_then(|n| n.ipv4_gateway.clone()),
            ipv6_gateway: live_net.as_ref().and_then(|n| n.ipv6_gateway.clone()),
        };

        let resources = if is_running {
            self.runtime.inspect_cgroup_stats(&id_str).await.map(|s| ContainerInspectResources {
                memory_current_bytes: s.memory_current_bytes,
                memory_limit_bytes: s.memory_limit_bytes,
                pids_current: s.pids_current,
                pids_limit: s.pids_limit,
                cpu_usage_usec: s.cpu_usage_usec,
            })
        } else {
            None
        };

        let flow_edge_active = self.flow_edges.lock().await.contains_key(&id);
        let upper_size_bytes = self.runtime.upper_size_bytes(&id_str).await;

        Ok(ContainerInspect {
            container: detail.container,
            runtime: detail.runtime,
            network,
            resources,
            flow_edge_active,
            upper_size_bytes,
        })
    }

    pub async fn exec_container(
        &self,
        id: Uuid,
        shell: String,
        size: LandscapePtySize,
    ) -> Result<(LandscapePtySession, SessionChannel), ContainerApiError> {
        let detail = self.get_container(id).await?;
        if detail.runtime.status != ContainerRunStatus::Running {
            return Err(ContainerApiError::InvalidConfig);
        }

        let shell = {
            let trimmed = shell.trim();
            if trimmed.is_empty() { "/bin/sh".to_string() } else { trimmed.to_string() }
        };

        let (helper_exe, helper_args) =
            self.runtime.exec_helper_command(&id.to_string(), &shell).map_err(|error| {
                tracing::error!("failed to build exec helper command for container {id}: {error}");
                ContainerApiError::StartFailed
            })?;

        let mut cmd = PtyCommand::new(helper_exe);
        cmd.args(helper_args);
        cmd.env("TERM", "xterm-256color");

        LandscapePtySession::new_with_command_channel(cmd, size).map_err(|error| {
            tracing::error!("failed to open exec PTY for container {id}: {error}");
            ContainerApiError::StartFailed
        })
    }

    // -------------------------------------------------------------------------
    // Container Filesystem Explorer (Read-Only)
    // -------------------------------------------------------------------------

    async fn build_container_fs_view(
        &self,
        id: Uuid,
    ) -> Result<ContainerFsView, ContainerApiError> {
        let container = self
            .container_store
            .find_by_id(id)
            .await
            .map_err(|error| {
                tracing::error!("failed to look up container {id} for file access: {error}");
                ContainerApiError::ListFailed
            })?
            .ok_or(ContainerApiError::NotFound)?;

        // Prefer the running container's launched snapshot (image digest, mounts,
        // timezone, and captured mount-root identities) so pending unapplied edits
        // or mutable tag updates do not expose mismatched files or host mounts.
        let launched = self.get_lifecycle(id).launched;
        let is_running = launched.is_some();
        let (image_ref, effective_mounts, tmpfs, sync_timezone, mount_identities) = match launched {
            Some(snap) => (
                snap.image_digest,
                snap.config.mounts,
                snap.config.tmpfs,
                snap.config.sync_timezone,
                snap.mount_identities,
            ),
            None => (
                container.config.image.clone(),
                container.config.mounts.clone(),
                container.config.tmpfs.clone(),
                container.config.sync_timezone,
                HashMap::new(),
            ),
        };
        let image_layers = match self.image_store.load_local(&image_ref).await {
            Ok(Some(img)) => img.layers,
            _ => Vec::new(),
        };

        let upper_dir = self
            .runtime
            .bundle_dir(&id.to_string())
            .map_err(|_| ContainerApiError::FileAccessFailed)?
            .join("upper");

        let mut mounts: Vec<ContainerMountPoint> = Vec::new();
        let mut has_localtime = false;
        for m in &effective_mounts {
            let (src, dst) = landscape_container::bundle::validate_bind_mount(&m.source, &m.target)
                .map_err(|_| ContainerApiError::FileAccessFailed)?;
            if dst == std::path::Path::new("/etc/localtime") {
                has_localtime = true;
            }
            let policy = if is_running {
                match mount_identities.get(&dst).copied() {
                    Some((dev, ino)) => MountRootPolicy::Pinned { dev, ino },
                    None => MountRootPolicy::UnverifiedFailClosed,
                }
            } else {
                MountRootPolicy::StoppedNoFollow
            };
            mounts.push(ContainerMountPoint { source: src, target: dst, policy });
        }
        for m in tmpfs {
            let target = landscape_container::bundle::validate_mount_target(&m.target)
                .map_err(|_| ContainerApiError::FileAccessFailed)?;
            mounts.push(ContainerMountPoint {
                source: PathBuf::new(),
                target,
                policy: MountRootPolicy::UnverifiedFailClosed,
            });
        }
        if sync_timezone && !has_localtime && std::path::Path::new("/etc/localtime").exists() {
            let dst = PathBuf::from("/etc/localtime");
            let policy = if is_running {
                match mount_identities.get(&dst).copied() {
                    Some((dev, ino)) => MountRootPolicy::Pinned { dev, ino },
                    None => MountRootPolicy::UnverifiedFailClosed,
                }
            } else {
                MountRootPolicy::StoppedSystemTimezone
            };
            mounts.push(ContainerMountPoint {
                source: if is_running {
                    dst.canonicalize().map_err(|_| ContainerApiError::FileAccessFailed)?
                } else {
                    dst.clone()
                },
                target: dst,
                policy,
            });
        }

        Ok(ContainerFsView { upper_dir, image_layers, mounts })
    }

    pub async fn list_container_files(
        &self,
        id: Uuid,
        path: &str,
        changes_only: bool,
    ) -> Result<ContainerFileListResp, ContainerApiError> {
        let view = self.build_container_fs_view(id).await?;
        let path_owned = path.to_string();
        tokio::task::spawn_blocking(move || view.list_dir(&path_owned, changes_only))
            .await
            .map_err(|_| ContainerApiError::FileAccessFailed)?
            .map_err(map_file_error)
    }

    pub async fn preview_container_file(
        &self,
        id: Uuid,
        path: &str,
    ) -> Result<ContainerFilePreviewResp, ContainerApiError> {
        let view = self.build_container_fs_view(id).await?;
        let path_owned = path.to_string();
        tokio::task::spawn_blocking(move || view.preview_file(&path_owned))
            .await
            .map_err(|_| ContainerApiError::FileAccessFailed)?
            .map_err(map_file_error)
    }

    pub async fn open_container_file(
        &self,
        id: Uuid,
        path: &str,
    ) -> Result<OpenedContainerFile, ContainerApiError> {
        let view = self.build_container_fs_view(id).await?;
        let path_owned = path.to_string();
        tokio::task::spawn_blocking(move || view.open_file(&path_owned))
            .await
            .map_err(|_| ContainerApiError::FileAccessFailed)?
            .map_err(map_file_error)
    }

    // -------------------------------------------------------------------------
    // Container Network CRUD
    // -------------------------------------------------------------------------

    pub async fn list_networks(&self) -> Result<Vec<ContainerNetwork>, ContainerApiError> {
        self.network_store.list().await.map_err(|error| {
            tracing::error!("failed to list container networks: {error}");
            ContainerApiError::ListNetworksFailed
        })
    }

    pub async fn get_network(&self, id: Uuid) -> Result<ContainerNetwork, ContainerApiError> {
        self.network_store
            .find_by_id(id)
            .await
            .map_err(|error| {
                tracing::error!("failed to query container network {id}: {error}");
                ContainerApiError::ListNetworksFailed
            })?
            .ok_or(ContainerApiError::NetworkNotFound(id))
    }

    fn container_network_route_key(id: Uuid) -> String {
        format!("container-net-{id}")
    }

    async fn sync_network_lan_route(&self, net: &ContainerNetwork) {
        let route_key = Self::container_network_route_key(net.id);
        if !net.enable {
            self.route_service.remove_ipv4_lan_route(&route_key).await;
            return;
        }
        let Ok(gateway) = net.gateway.parse::<Ipv4Addr>() else {
            tracing::warn!(
                "container network '{}' has invalid gateway '{}', skipping LAN route registration",
                net.name,
                net.gateway
            );
            return;
        };
        let Some(iface) = crate::get_iface_by_name(&net.bridge_name).await else {
            tracing::warn!(
                "container bridge '{}' not found when registering LAN route",
                net.bridge_name
            );
            return;
        };
        let info = LanRouteInfo {
            vid: None,
            ifindex: iface.index,
            iface_name: net.bridge_name.clone(),
            mac: crate::netlink::lan_switch::lan_gateway_mac(&iface.dev_type, iface.mac),
            iface_ip: IpAddr::V4(gateway),
            prefix: net.prefix,
            mode: LanRouteMode::Reachable,
        };
        self.route_service.insert_ipv4_lan_route(&route_key, info).await;
    }

    async fn remove_network_lan_route(&self, id: Uuid) {
        self.route_service.remove_ipv4_lan_route(&Self::container_network_route_key(id)).await;
    }

    /// Materialize all enabled container bridges and register their IPv4 LAN routes.
    /// Safe to call idempotently before LAN topology reconciliation on boot.
    pub async fn materialize_enabled_networks(&self) -> Vec<ContainerNetwork> {
        let Ok(networks) = self.network_store.list().await else {
            return Vec::new();
        };
        let mut enabled = Vec::new();
        for net in networks {
            if !net.enable {
                continue;
            }
            if let Err(error) = network::ensure_bridge(&net.bridge_config()).await {
                tracing::warn!(
                    "failed to materialize container bridge '{}': {error}",
                    net.bridge_name
                );
            } else {
                self.sync_network_lan_route(&net).await;
                enabled.push(net);
            }
        }
        enabled
    }

    pub async fn write_network(
        &self,
        mode: WriteMode,
        network: ContainerNetwork,
    ) -> Result<Change<ContainerNetwork>, DbError> {
        // Guard against colliding with an existing host kernel interface
        // (e.g. physical NIC, docker0, tp-br, or a non-bridge device).
        let is_new_bridge_name = match mode {
            WriteMode::Insert => true,
            WriteMode::Update => self
                .network_store
                .find_by_id(network.id)
                .await?
                .is_none_or(|old| old.bridge_name != network.bridge_name),
        };
        if let Some(existing_iface) = crate::get_iface_by_name(&network.bridge_name).await
            && (is_new_bridge_name || !matches!(existing_iface.dev_kind, DeviceKind::Bridge))
        {
            return Err(DbError::Validation(
                ContainerApiError::BridgeNameAlreadyExists(network.bridge_name).into(),
            ));
        }

        let change = self.network_store.write(network, mode).await?;
        let saved = change.new.clone();

        // `ensure_bridge` declaratively converges the bridge's IPv4 address
        // (handling both gateway and prefix changes). Create/converge the new
        // bridge before deleting a replaced old bridge.
        let mut new_bridge_ready = true;
        if saved.enable {
            if let Err(error) = network::ensure_bridge(&saved.bridge_config()).await {
                new_bridge_ready = false;
                tracing::warn!(
                    "failed to materialize container bridge '{}': {error}",
                    saved.bridge_name
                );
            } else {
                self.sync_network_lan_route(&saved).await;
            }
        } else {
            self.remove_network_lan_route(saved.id).await;
        }

        if let Some(old) = &change.old {
            let should_delete_old =
                !saved.enable || (old.bridge_name != saved.bridge_name && new_bridge_ready);
            if should_delete_old && let Err(error) = network::delete_bridge(&old.bridge_name).await
            {
                tracing::warn!(
                    "failed to remove replaced/disabled container bridge '{}': {error}",
                    old.bridge_name
                );
            }
        }
        Ok(change)
    }

    pub async fn delete_network(&self, id: Uuid) -> Result<ContainerNetwork, DbError> {
        let deleted = self.network_store.delete_and_get(id).await?;
        let Some(deleted) = deleted else {
            return Err(DbError::Validation(ContainerApiError::NetworkNotFound(id).into()));
        };
        self.remove_network_lan_route(deleted.id).await;
        if let Err(error) = network::delete_bridge(&deleted.bridge_name).await {
            tracing::warn!("failed to remove container bridge '{}': {error}", deleted.bridge_name);
        }
        Ok(deleted)
    }

    // -------------------------------------------------------------------------
    // Container Registries
    // -------------------------------------------------------------------------

    pub async fn list_registries(&self) -> Result<Vec<ContainerRegistry>, DbError> {
        let mut list = self.registry_store.list().await?;
        list.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(list.into_iter().map(ContainerRegistry::into_public).collect())
    }

    pub async fn get_registry(&self, id: Uuid) -> Result<ContainerRegistry, DbError> {
        let Some(registry) = self.registry_store.find_by_id(id).await? else {
            return Err(DbError::Validation(ContainerApiError::RegistryNotFound(id).into()));
        };
        Ok(registry.into_public())
    }

    pub async fn write_registry(
        &self,
        mode: WriteMode,
        registry: ContainerRegistry,
    ) -> Result<ContainerRegistry, DbError> {
        let change = self.registry_store.write(registry, mode).await?;
        Ok(change.new.into_public())
    }

    pub async fn delete_registry(&self, id: Uuid) -> Result<(), DbError> {
        let deleted = self.registry_store.delete_and_get(id).await?;
        if deleted.is_none() {
            return Err(DbError::Validation(ContainerApiError::RegistryNotFound(id).into()));
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Container Images
    // -------------------------------------------------------------------------

    pub async fn pull_image(&self, req: ContainerImagePullReq) -> Result<Uuid, ContainerApiError> {
        let registries = self.registry_store.list().await.map_err(|error| {
            tracing::error!("failed to load container registries before pull: {error}");
            ContainerApiError::RegistryFailed
        })?;
        self.pull_manager.pull_img(req, self.image_store.clone(), registries).await
    }

    /// Collect all image digests currently mounted by running containers or
    /// pinned by an in-progress launch, keyed by container ID.
    fn active_image_digests(&self) -> HashMap<Uuid, Vec<String>> {
        let guard = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: HashMap<Uuid, Vec<String>> = HashMap::new();
        for (&id, info) in guard.iter() {
            let mut digests = Vec::new();
            if let Some(ref snap) = info.launched {
                digests.push(snap.image_digest.clone());
            }
            if let Some(ref launching) = info.launching_image_digest
                && !digests.contains(launching)
            {
                digests.push(launching.clone());
            }
            if !digests.is_empty() {
                out.insert(id, digests);
            }
        }
        out
    }

    pub async fn list_images(&self) -> Result<Vec<ContainerImageSummary>, ContainerApiError> {
        let containers = self.container_store.list().await.map_err(|error| {
            tracing::error!("failed to list container configs while listing images: {error}");
            ContainerApiError::ListImagesFailed
        })?;
        let active_digests = self.active_image_digests();

        let store = self.image_store.clone();
        tokio::task::spawn_blocking(move || {
            let mut images = store.list()?;
            let mut usage: HashMap<String, Vec<ContainerImageContainerRef>> = HashMap::new();
            let mut push_ref =
                |digest: String, id: Uuid, name: &str, display_name: Option<&str>| {
                    let entry = usage.entry(digest).or_default();
                    if !entry.iter().any(|r| r.id == id) {
                        entry.push(ContainerImageContainerRef {
                            id,
                            name: name.to_string(),
                            display_name: display_name.map(str::to_string),
                        });
                    }
                };
            for container in containers {
                if let Some(digest) = store.digest_for_reference(&container.config.image) {
                    push_ref(
                        digest,
                        container.id,
                        &container.config.name,
                        container.display_name.as_deref(),
                    );
                }
                if let Some(active) = active_digests.get(&container.id) {
                    for digest in active {
                        push_ref(
                            digest.clone(),
                            container.id,
                            &container.config.name,
                            container.display_name.as_deref(),
                        );
                    }
                }
            }
            for image in &mut images {
                if let Some(mut refs) = usage.remove(&image.id) {
                    refs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
                    image.used_by = refs;
                }
            }
            images.sort_by(|a, b| {
                let a_ref = a.references.first().map(String::as_str).unwrap_or("");
                let b_ref = b.references.first().map(String::as_str).unwrap_or("");
                a_ref.cmp(b_ref).then_with(|| a.id.cmp(&b.id))
            });
            Ok::<Vec<ContainerImageSummary>, landscape_container::ContainerError>(images)
        })
        .await
        .map_err(|_| ContainerApiError::ListImagesFailed)?
        .map_err(|error| {
            tracing::error!("failed to list container images: {error}");
            ContainerApiError::ListImagesFailed
        })
    }

    /// Import one or more images from a local OCI Image Layout or Docker
    /// `docker save` tar archive.
    pub async fn import_image_tar(
        &self,
        archive_path: &std::path::Path,
    ) -> Result<Vec<ContainerImageSummary>, ContainerApiError> {
        let mut imported = self.image_store.import_tar(archive_path).await.map_err(|error| {
            tracing::error!("failed to import container image archive: {error}");
            ContainerApiError::ImportImageFailed
        })?;

        if let Ok(containers) = self.container_store.list().await {
            let active_digests = self.active_image_digests();
            let store = self.image_store.clone();
            let usage = tokio::task::spawn_blocking(move || {
                let mut map: HashMap<String, Vec<ContainerImageContainerRef>> = HashMap::new();
                let mut push_ref =
                    |digest: String, id: Uuid, name: &str, display_name: Option<&str>| {
                        let entry = map.entry(digest).or_default();
                        if !entry.iter().any(|r| r.id == id) {
                            entry.push(ContainerImageContainerRef {
                                id,
                                name: name.to_string(),
                                display_name: display_name.map(str::to_string),
                            });
                        }
                    };
                for container in containers {
                    if let Some(digest) = store.digest_for_reference(&container.config.image) {
                        push_ref(
                            digest,
                            container.id,
                            &container.config.name,
                            container.display_name.as_deref(),
                        );
                    }
                    if let Some(active) = active_digests.get(&container.id) {
                        for digest in active {
                            push_ref(
                                digest.clone(),
                                container.id,
                                &container.config.name,
                                container.display_name.as_deref(),
                            );
                        }
                    }
                }
                map
            })
            .await
            .unwrap_or_default();

            for image in &mut imported {
                if let Some(mut refs) = usage.get(&image.id).cloned() {
                    refs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
                    image.used_by = refs;
                }
            }
        }

        Ok(imported)
    }

    /// Remove an image by tag/reference **or** manifest ID.
    pub async fn remove_image(&self, reference_or_id: &str) -> Result<(), ContainerApiError> {
        let store = self.image_store.clone();
        let ref_owned = reference_or_id.to_string();
        let digest = tokio::task::spawn_blocking(move || store.digest_for_reference(&ref_owned))
            .await
            .map_err(|_| ContainerApiError::DeleteImageFailed)?
            .ok_or(ContainerApiError::ImageNotFound)?;

        enum RemoveErr {
            Api(ContainerApiError),
            Store(landscape_container::ContainerError),
        }
        impl From<landscape_container::ContainerError> for RemoveErr {
            fn from(err: landscape_container::ContainerError) -> Self {
                Self::Store(err)
            }
        }

        let this = self.clone();
        let result: Result<(), RemoveErr> = self
            .image_store
            .remove_if(&digest, |resolved_digest| {
                let resolved_digest = resolved_digest.to_string();
                async move {
                    if this.image_is_referenced(&resolved_digest).await.map_err(RemoveErr::Api)? {
                        return Err(RemoveErr::Api(ContainerApiError::ImageInUse));
                    }
                    Ok(true)
                }
            })
            .await;

        result.map_err(|err| match err {
            RemoveErr::Api(api) => api,
            RemoveErr::Store(error) => {
                tracing::error!("failed to remove container image {digest}: {error}");
                ContainerApiError::DeleteImageFailed
            }
        })
    }

    /// Explicit image GC. Never runs implicitly from [`Self::remove_image`].
    pub async fn gc_images(&self, all_unused: bool) -> Result<usize, ContainerApiError> {
        enum GcErr {
            Api(ContainerApiError),
            Store(landscape_container::ContainerError),
        }
        impl From<landscape_container::ContainerError> for GcErr {
            fn from(err: landscape_container::ContainerError) -> Self {
                Self::Store(err)
            }
        }

        let this = self.clone();
        let result: Result<usize, GcErr> = self
            .image_store
            .gc_with_keep_resolver(all_unused, move || async move {
                let containers = this.container_store.list().await.map_err(|error| {
                    tracing::error!("failed to list container configs before image gc: {error}");
                    GcErr::Api(ContainerApiError::ListFailed)
                })?;
                let active_digests = this.active_image_digests();

                let store = this.image_store.clone();
                let keep = tokio::task::spawn_blocking(move || {
                    let mut keep = HashSet::new();
                    for container in containers {
                        if let Some(digest) = store.digest_for_reference(&container.config.image) {
                            keep.insert(digest);
                        }
                    }
                    for digests in active_digests.into_values() {
                        keep.extend(digests);
                    }
                    keep
                })
                .await
                .map_err(|_| GcErr::Api(ContainerApiError::DeleteImageFailed))?;

                Ok(keep)
            })
            .await;

        result.map_err(|err| match err {
            GcErr::Api(api) => api,
            GcErr::Store(error) => {
                tracing::error!("container image gc failed: {error}");
                ContainerApiError::DeleteImageFailed
            }
        })
    }

    async fn image_is_referenced(&self, manifest_digest: &str) -> Result<bool, ContainerApiError> {
        if self
            .active_image_digests()
            .values()
            .any(|digests| digests.iter().any(|d| d == manifest_digest))
        {
            return Ok(true);
        }

        let containers = self.container_store.list().await.map_err(|error| {
            tracing::error!("failed to list container configs before image delete: {error}");
            ContainerApiError::ListFailed
        })?;

        let store = self.image_store.clone();
        let target = manifest_digest.to_string();
        tokio::task::spawn_blocking(move || {
            containers.iter().any(|container| {
                store.digest_for_reference(&container.config.image).as_deref()
                    == Some(target.as_str())
            })
        })
        .await
        .map_err(|_| ContainerApiError::ListFailed)
    }
}

fn restart_allowed(policy: &RestartPolicy, exit: Option<i32>) -> bool {
    match policy {
        RestartPolicy::No => false,
        RestartPolicy::Always => true,
        RestartPolicy::OnFailure => exit != Some(0),
    }
}

fn map_file_error(error: landscape_container::ContainerError) -> ContainerApiError {
    match &error {
        landscape_container::ContainerError::Io(io_err)
            if io_err.kind() == std::io::ErrorKind::NotFound =>
        {
            ContainerApiError::FileNotFound
        }
        _ => {
            tracing::debug!("container file access error: {error}");
            ContainerApiError::FileAccessFailed
        }
    }
}

fn to_runtime_state(info: &ContainerStateInfo) -> ContainerRuntimeState {
    let status = match info.status {
        ContainerStatus::Creating => ContainerRunStatus::Creating,
        ContainerStatus::Created => ContainerRunStatus::Created,
        ContainerStatus::Running => ContainerRunStatus::Running,
        ContainerStatus::Stopped => ContainerRunStatus::Stopped,
        ContainerStatus::Paused => ContainerRunStatus::Paused,
    };
    ContainerRuntimeState {
        status,
        pid: info.pid,
        created: info.created.clone(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::ContainerLaunchSnapshot;
    use landscape_common::system::container::{Container, ContainerConfig};

    async fn service_with_enabled_container()
    -> (tempfile::TempDir, super::LandscapeContainerService, uuid::Uuid) {
        use super::*;
        use landscape_common::route::dataplane::NoopRouteTableDataplane;
        let home = tempfile::tempdir().unwrap();
        let uploads = home.path().join(LANDSCAPE_CONTAINER_DIR_NAME).join("uploads");
        std::fs::create_dir_all(&uploads).unwrap();
        let stale = uploads.join(format!("upload-{}.tar", Uuid::new_v4()));
        std::fs::write(&stale, b"partial").unwrap();
        let db = landscape_database::provider::LandscapeDBServiceProvider::mem_test_db().await;
        let service = LandscapeContainerService::new(
            home.path().into(),
            db.container_store(),
            db.container_network_store(),
            db.container_registry_store(),
            IpRouteService::new(Arc::new(NoopRouteTableDataplane)),
        )
        .unwrap();
        assert!(!stale.exists());
        let item: Container = serde_json::from_value(serde_json::json!({
            "enable": true,
            "config": {"name": "demo", "image": "registry.example.com/app:latest"}
        }))
        .unwrap();
        let id = item.id;
        service.container_store.write(item, WriteMode::Insert).await.unwrap();
        (home, service, id)
    }

    #[tokio::test]
    async fn save_rejects_symlink_mount_sources_before_persisting() {
        use super::*;
        use landscape_common::error::LdApiErrorInfo;
        use landscape_common::system::container::MountSpec;

        let (home, service, id) = service_with_enabled_container().await;
        let real = home.path().join("run");
        let alias = home.path().join("alias");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let mut item = service.get_container(id).await.unwrap().container;
        item.config.mounts.push(MountSpec {
            source: alias.join("data").display().to_string(),
            target: "/data".into(),
            readonly: false,
            create_source: true,
        });
        let err = service.write_container(WriteMode::Update, item.clone()).await.unwrap_err();
        assert_eq!(err.error_id(), "container.mount_source_symlink");
        assert!(err.to_public_message().contains(&real.join("data").display().to_string()));
        assert!(service.get_container(id).await.unwrap().container.config.mounts.is_empty());
        item.config.mounts[0].source = real.join("data").display().to_string();
        service.write_container(WriteMode::Update, item).await.unwrap();
        assert!(!real.join("data").exists(), "saving must not create host directories");
    }

    #[tokio::test]
    async fn disconnected_start_and_restart_still_run_after_lock_release() {
        let (_home, service, id) = service_with_enabled_container().await;
        for restart in [false, true] {
            service.update_lifecycle(id, |lc| lc.last_error = None);
            let lock = service.container_op_lock(id);
            let guard = lock.lock().await;
            // Drop the API future while its transaction is waiting to start.
            tokio::select! {
                biased;
                result = service.run_start_transaction(id, restart) => panic!("unexpected completion {result:?}"),
                _ = std::future::ready(()) => {}
            }
            drop(guard);
            // The missing image gives us an observable outcome without starting a shim.
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while service.get_lifecycle(id).last_error.is_none() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(service.get_lifecycle(id).last_error.unwrap().contains("not pulled locally"));
        }
    }

    #[tokio::test]
    async fn reset_without_restart_preserves_enabled_startup_policy() {
        use landscape_common::database::store::ConfigStore;
        let (_home, service, id) = service_with_enabled_container().await;
        service.update_lifecycle(id, |lc| {
            lc.restarting = true;
            lc.next_restart_at = Some("pending".into());
        });
        service.reset_container_rootfs(id, false).await.unwrap();
        assert!(service.container_store.find_by_id(id).await.unwrap().unwrap().enable);
        let lifecycle = service.lifecycle.lock().unwrap();
        assert!(!lifecycle[&id].restarting);
        assert!(lifecycle[&id].next_restart_at.is_none());
    }

    #[test]
    fn restart_rechecks_policy_after_backoff() {
        use super::{RestartPolicy, restart_allowed};
        assert!(restart_allowed(&RestartPolicy::Always, Some(0)));
        assert!(!restart_allowed(&RestartPolicy::OnFailure, Some(0)));
        assert!(!restart_allowed(&RestartPolicy::No, Some(1)));
    }

    #[test]
    fn launch_snapshot_ignores_remark_but_detects_config_and_image_digest_drift() {
        let mut container = Container {
            id: uuid::Uuid::new_v4(),
            enable: true,
            display_name: Some("演示容器".to_string()),
            config: ContainerConfig {
                name: "demo".to_string(),
                image: "alpine:latest".to_string(),
                ..Default::default()
            },
            network_mode: landscape_common::system::container::ContainerNetworkMode::None,
            network_id: None,
            ipv4: None,
            host_ipv4: None,
            mac: None,
            remark: "old".to_string(),
            update_at: 0.0,
        };
        let digest_v1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let digest_v2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        let snap = ContainerLaunchSnapshot::from_container(
            &container,
            digest_v1.to_string(),
            std::collections::HashMap::new(),
        );

        let mut lifecycle =
            super::ContainerLifecycleInfo { launched: Some(snap.clone()), ..Default::default() };
        lifecycle.finish_supervisor(false);
        assert_eq!(lifecycle.launched.as_ref(), Some(&snap));
        lifecycle.finish_supervisor(true);
        assert!(lifecycle.launched.is_none());
        assert!(!snap.differs_from(&container, Some(digest_v1)));

        // Non-runtime metadata change must not trigger needs_restart.
        container.remark = "updated remark".to_string();
        assert!(!snap.differs_from(&container, Some(digest_v1)));

        // Image tag updated to a newer digest triggers needs_restart.
        assert!(snap.differs_from(&container, Some(digest_v2)));

        // Runtime config change triggers needs_restart.
        container.config.env.insert("FOO".to_string(), "bar".to_string());
        assert!(snap.differs_from(&container, Some(digest_v1)));
    }
}
