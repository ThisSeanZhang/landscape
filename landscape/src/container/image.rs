//! In-memory progress tracking and cancellation for native container image pulls.
//!
//! Mirrors the Docker [`crate::docker::image::PullManager`] surface, but drives
//! the native [`ImageStore`] and exposes the shared `ContainerImage*` DTOs.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::system::container::{
    ContainerImageEvent, ContainerImagePullReq, ContainerImageTask, ContainerImageTaskItem,
    ContainerRegistry, error::ContainerApiError,
};
use landscape_container::ContainerError;
use landscape_container::image::{ImageStore, PullOptions, resolve_pull_plan};
use tokio::sync::{RwLock, broadcast};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const PROGRESS_THROTTLE: Duration = Duration::from_millis(100);

#[cfg(debug_assertions)]
const TASK_MAX_SIZE: usize = 4;

#[cfg(not(debug_assertions))]
const TASK_MAX_SIZE: usize = 64;

type TaskHandle = Arc<Mutex<ContainerImageTask>>;

#[derive(Clone)]
struct ManagedTask {
    state: TaskHandle,
    cancel: CancellationToken,
}

#[derive(Clone)]
pub struct ContainerImagePullManager {
    sock_tx: broadcast::Sender<ContainerImageEvent>,
    tasks: Arc<RwLock<VecDeque<ManagedTask>>>,
}

impl Default for ContainerImagePullManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ContainerImagePullManager {
    pub fn new() -> Self {
        let (sock_tx, _) = broadcast::channel(2048);
        Self {
            sock_tx,
            tasks: Arc::new(RwLock::new(VecDeque::new())),
        }
    }

    pub async fn get_info(&self) -> Vec<ContainerImageTask> {
        let inners: Vec<_> = { self.tasks.read().await.iter().map(|t| t.state.clone()).collect() };

        inners
            .into_iter()
            .rev()
            .filter_map(|task| task.lock().ok().map(|task| task.clone()))
            .collect()
    }

    pub fn get_event_sock(&self) -> broadcast::Receiver<ContainerImageEvent> {
        self.sock_tx.subscribe()
    }

    /// Admit `task` into the queue, evicting the oldest *completed* task when
    /// the queue is full.
    ///
    /// Admission and insertion happen under one write lock so concurrent pull
    /// requests can never exceed [`TASK_MAX_SIZE`]. Returns `false` only when
    /// every slot is occupied by an actively running task.
    async fn push_task(&self, task: ManagedTask) -> bool {
        let mut tasks = self.tasks.write().await;
        if tasks.len() >= TASK_MAX_SIZE {
            let completed_idx =
                tasks.iter().position(|entry| entry.state.lock().ok().is_some_and(|t| t.complete));
            let Some(idx) = completed_idx else {
                return false;
            };
            tasks.remove(idx);
        }
        tasks.push_back(task);
        true
    }

    /// Cancel an in-flight image pull task by ID.
    ///
    /// Returns [`ContainerApiError::ImageTaskNotFound`] if the task ID is
    /// unknown. Calling cancel on an already-completed task is a no-op.
    pub async fn cancel_task(&self, task_id: Uuid) -> Result<(), ContainerApiError> {
        let cancel = {
            let tasks = self.tasks.read().await;
            tasks
                .iter()
                .find(|entry| entry.state.lock().ok().is_some_and(|t| t.id == task_id))
                .map(|entry| entry.cancel.clone())
        };
        let Some(cancel) = cancel else {
            return Err(ContainerApiError::ImageTaskNotFound);
        };
        cancel.cancel();
        Ok(())
    }

    /// Validate and enqueue an image pull. Returns the created task ID on
    /// acceptance; actual pull failures are reported through the task + event
    /// stream.
    pub async fn pull_img(
        &self,
        req: ContainerImagePullReq,
        store: ImageStore,
        registries: Vec<ContainerRegistry>,
    ) -> Result<Uuid, ContainerApiError> {
        let raw_reference = compose_image_reference(&req.image_name, req.tag.as_deref());
        if raw_reference.is_empty() {
            return Err(ContainerApiError::InvalidConfig);
        }

        let selected = if req.direct {
            None
        } else if let Some(registry_id) = req.registry_id {
            let found = registries
                .iter()
                .find(|r| r.id == registry_id)
                .ok_or(ContainerApiError::RegistryNotFound(registry_id))?;
            Some(found)
        } else {
            None
        };

        let auth_override = req.auth.and_then(|auth| {
            let username = auth.username.trim().to_string();
            if username.is_empty() && auth.password.is_empty() {
                None
            } else {
                Some((username, auth.password))
            }
        });

        let plan =
            resolve_pull_plan(&raw_reference, &registries, selected, req.direct, auth_override)
                .map_err(|e| {
                    tracing::warn!("invalid container image pull request {raw_reference:?}: {e}");
                    ContainerApiError::InvalidConfig
                })?;
        let reference = plan.canonical_reference;

        let task_id = Uuid::new_v4();
        let cancel = CancellationToken::new();
        let task = Arc::new(Mutex::new(ContainerImageTask {
            id: task_id,
            image_name: reference.clone(),
            complete: false,
            cancelled: false,
            digest: None,
            error: None,
            layers: HashMap::new(),
        }));
        if !self.push_task(ManagedTask { state: task.clone(), cancel: cancel.clone() }).await {
            tracing::warn!("container image pull queue is full, rejecting request for {reference}");
            return Err(ContainerApiError::TooManyTasks);
        }

        let options = PullOptions {
            targets: plan.targets,
            cancel: Some(cancel),
            check_remote: true,
        };

        let sock_tx = self.sock_tx.clone();
        spawn_task(task_label::task::CONTAINER_IMAGE_OP, async move {
            let progress_task = task.clone();
            let progress_sock = sock_tx.clone();
            let progress_name = reference.clone();
            let mut last_emit: HashMap<String, Instant> = HashMap::new();
            let result = store
                .pull_with_options(&reference, options, move |layer_id, current, total| {
                    let is_terminal = current.is_some() && current == total;
                    let is_start = current == Some(0);
                    let now = Instant::now();
                    let should_emit = is_start
                        || is_terminal
                        || last_emit
                            .get(layer_id)
                            .is_none_or(|prev| now.duration_since(*prev) >= PROGRESS_THROTTLE);
                    if !should_emit {
                        return;
                    }
                    last_emit.insert(layer_id.to_string(), now);

                    let item = ContainerImageTaskItem { id: layer_id.to_string(), current, total };
                    if let Ok(mut task) = progress_task.lock() {
                        task.layers.insert(layer_id.to_string(), item);
                    }
                    let _ = progress_sock.send(ContainerImageEvent {
                        task_id,
                        image_name: progress_name.clone(),
                        id: layer_id.to_string(),
                        current,
                        total,
                        complete: false,
                        cancelled: false,
                        error: None,
                    });
                })
                .await;

            let (digest, cancelled, error) = match result {
                Ok(image) => (Some(image.manifest_digest), false, None),
                Err(ContainerError::Cancelled) => {
                    tracing::info!("container image pull cancelled for {reference} ({task_id})");
                    (None, true, None)
                }
                Err(error) => {
                    tracing::error!("container image pull failed for {reference}: {error}");
                    let public_msg = match error {
                        ContainerError::Unsupported(_) => {
                            ContainerApiError::PlatformUnsupported.to_string()
                        }
                        _ => ContainerApiError::PullImageFailed.to_string(),
                    };
                    (None, false, Some(public_msg))
                }
            };

            if let Ok(mut task) = task.lock() {
                task.complete = true;
                task.cancelled = cancelled;
                task.digest = digest.clone();
                task.error = error.clone();
            }

            let _ = sock_tx.send(ContainerImageEvent {
                task_id,
                image_name: reference,
                id: digest.unwrap_or_default(),
                current: None,
                total: None,
                complete: true,
                cancelled,
                error,
            });
        });

        Ok(task_id)
    }
}

/// Combine an image name and optional tag into a single reference.
///
/// A tag is appended only when the name does not already carry a tag or digest,
/// so `debian` + `bookworm-slim` -> `debian:bookworm-slim` while
/// `debian:bookworm-slim` + `latest` stays untouched.
fn compose_image_reference(image_name: &str, tag: Option<&str>) -> String {
    let image_name = image_name.trim();
    let Some(tag) = tag.map(str::trim).filter(|tag| !tag.is_empty()) else {
        return image_name.to_string();
    };

    let last = image_name.rsplit('/').next().unwrap_or(image_name);
    if image_name.contains('@') || last.contains(':') {
        image_name.to_string()
    } else {
        format!("{image_name}:{tag}")
    }
}

#[cfg(test)]
mod tests {
    use super::{ContainerImagePullManager, ManagedTask, compose_image_reference};
    use landscape_common::system::container::{ContainerImageTask, error::ContainerApiError};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    #[test]
    fn composes_reference_with_tag() {
        assert_eq!(
            compose_image_reference("debian", Some("bookworm-slim")),
            "debian:bookworm-slim"
        );
        assert_eq!(
            compose_image_reference("docker.io/library/debian", Some("latest")),
            "docker.io/library/debian:latest"
        );
    }

    #[test]
    fn keeps_existing_tag_or_digest() {
        assert_eq!(compose_image_reference("debian:bookworm", Some("latest")), "debian:bookworm");
        assert_eq!(
            compose_image_reference("debian@sha256:abc", Some("latest")),
            "debian@sha256:abc"
        );
        assert_eq!(compose_image_reference("debian", None), "debian");
    }

    #[tokio::test]
    async fn cancel_task_triggers_token_and_rejects_unknown_id() {
        let mgr = ContainerImagePullManager::new();
        assert!(matches!(
            mgr.cancel_task(Uuid::new_v4()).await,
            Err(ContainerApiError::ImageTaskNotFound)
        ));

        let id = Uuid::new_v4();
        let cancel = CancellationToken::new();
        let state = Arc::new(Mutex::new(ContainerImageTask {
            id,
            image_name: "docker.io/library/alpine:latest".to_string(),
            complete: false,
            cancelled: false,
            digest: None,
            error: None,
            layers: HashMap::new(),
        }));
        assert!(mgr.push_task(ManagedTask { state, cancel: cancel.clone() }).await);
        assert!(!cancel.is_cancelled());

        mgr.cancel_task(id).await.unwrap();
        assert!(cancel.is_cancelled());
    }
}
