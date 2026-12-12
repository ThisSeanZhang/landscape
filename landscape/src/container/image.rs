//! In-memory progress tracking for native container image pulls.
//!
//! Mirrors the Docker [`crate::docker::image::PullManager`] surface, but drives
//! the native [`ImageStore`] and exposes the shared `ContainerImage*` DTOs.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::system::container::{
    ContainerImageEvent, ContainerImagePullReq, ContainerImageTask, ContainerImageTaskItem,
    error::ContainerApiError,
};
use landscape_container::image::{ImageStore, validate_image_reference};
use tokio::sync::{RwLock, broadcast};
use uuid::Uuid;

#[cfg(debug_assertions)]
const TASK_MAX_SIZE: usize = 4;

#[cfg(not(debug_assertions))]
const TASK_MAX_SIZE: usize = 64;

type TaskHandle = Arc<Mutex<ContainerImageTask>>;

#[derive(Clone)]
pub struct ContainerImagePullManager {
    sock_tx: broadcast::Sender<ContainerImageEvent>,
    tasks: Arc<RwLock<VecDeque<TaskHandle>>>,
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
        let inners: Vec<_> = { self.tasks.read().await.iter().cloned().collect() };

        inners
            .into_iter()
            .rev()
            .filter_map(|task| task.lock().ok().map(|task| task.clone()))
            .collect()
    }

    pub fn get_event_sock(&self) -> broadcast::Receiver<ContainerImageEvent> {
        self.sock_tx.subscribe()
    }

    /// Admit `task` into the queue, replacing the oldest completed task when the
    /// queue is full.
    ///
    /// Admission and insertion happen under one write lock so concurrent pull
    /// requests can never exceed [`TASK_MAX_SIZE`]. Returns `false` when the
    /// queue is full and the oldest task is still running.
    async fn push_task(&self, task: TaskHandle) -> bool {
        let mut tasks = self.tasks.write().await;
        if tasks.len() >= TASK_MAX_SIZE {
            let front_complete =
                tasks.front().and_then(|front| front.lock().ok().map(|front| front.complete));
            if front_complete != Some(true) {
                return false;
            }
            tasks.pop_front();
        }
        tasks.push_back(task);
        true
    }

    /// Validate and enqueue an image pull. Returns an error only for requests
    /// that can be rejected synchronously (bad reference / empty name / a full
    /// queue); actual pull failures are reported through the task + event
    /// stream.
    pub async fn pull_img(
        &self,
        req: ContainerImagePullReq,
        store: ImageStore,
    ) -> Result<(), ContainerApiError> {
        let reference = compose_image_reference(&req.image_name, req.tag.as_deref());
        if reference.is_empty() {
            return Err(ContainerApiError::InvalidConfig);
        }
        validate_image_reference(&reference).map_err(|e| {
            tracing::warn!("invalid container image reference {reference:?}: {e}");
            ContainerApiError::InvalidConfig
        })?;

        let task_id = Uuid::new_v4();
        let task = Arc::new(Mutex::new(ContainerImageTask {
            id: task_id,
            image_name: reference.clone(),
            complete: false,
            digest: None,
            error: None,
            layers: HashMap::new(),
        }));
        if !self.push_task(task.clone()).await {
            tracing::warn!("container image pull queue is full, rejecting request for {reference}");
            return Err(ContainerApiError::TooManyTasks);
        }

        let sock_tx = self.sock_tx.clone();
        spawn_task(task_label::task::CONTAINER_IMAGE_OP, async move {
            let progress_task = task.clone();
            let progress_sock = sock_tx.clone();
            let progress_name = reference.clone();
            let result = store
                .pull_with_progress(&reference, move |layer_id, current, total| {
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
                        error: None,
                    });
                })
                .await;

            let (digest, error) = match result {
                Ok(image) => (Some(image.manifest_digest), None),
                Err(error) => {
                    tracing::error!("container image pull failed for {reference}: {error}");
                    (None, Some(error.to_string()))
                }
            };

            if let Ok(mut task) = task.lock() {
                task.complete = true;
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
                error,
            });
        });

        Ok(())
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
    use super::compose_image_reference;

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
}
