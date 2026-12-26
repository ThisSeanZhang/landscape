use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use bollard::Docker;
use bollard::models::CreateImageInfo;
use bollard::query_parameters::CreateImageOptions;
use tokio::sync::{RwLock, broadcast};

use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::system::docker::DockerError;
use landscape_common::system::docker::image::{ImgPullEvent, PullImgTask, PullImgTaskItem};
use tokio_stream::{Stream, StreamExt};
use uuid::Uuid;

pub type ARwLock<T> = Arc<RwLock<T>>;

#[cfg(debug_assertions)]
const TASK_MAX_SIZE: usize = 4;

#[cfg(not(debug_assertions))]
const TASK_MAX_SIZE: usize = 64;

type TaskHandle = Arc<Mutex<PullImgTask>>;

// Created at admission, before spawning: even dropping an unpolled worker
// releases its slot. `complete` means the worker is no longer running.
struct ActivePull(TaskHandle);

impl Drop for ActivePull {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).complete = true;
    }
}

impl ActivePull {
    async fn run(
        self,
        mut stream: impl Stream<Item = Result<CreateImageInfo, bollard::errors::Error>> + Unpin,
        sock_tx: broadcast::Sender<ImgPullEvent>,
    ) {
        while let Some(result) = stream.next().await {
            let frame = match result {
                Ok(frame) => frame,
                Err(error) => {
                    let task_id = self.0.lock().unwrap_or_else(|e| e.into_inner()).id;
                    tracing::warn!(%task_id, %error, "Docker image pull failed");
                    return;
                }
            };
            // Docker may send several status lines (including a digest) before EOF.
            let CreateImageInfo {
                id: Some(id),
                status: Some(_),
                progress_detail: Some(progress),
                ..
            } = frame
            else {
                continue;
            };
            let mut task = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let item = PullImgTaskItem {
                id: id.clone(),
                current: progress.current,
                total: progress.total,
            };
            task.layer_current_info.insert(id.clone(), item);
            let event = ImgPullEvent {
                task_id: task.id,
                img_name: task.img_name.clone(),
                id,
                current: progress.current,
                total: progress.total,
            };
            drop(task);
            let _ = sock_tx.send(event);
        }
    }
}

#[derive(Clone)]
pub struct PullManager {
    sock_tx: broadcast::Sender<ImgPullEvent>,
    tasks: ARwLock<VecDeque<TaskHandle>>,
}

impl Default for PullManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PullManager {
    pub fn new() -> Self {
        let (sock_tx, _) = broadcast::channel(2048);

        Self {
            sock_tx,
            tasks: Arc::new(RwLock::new(VecDeque::new())),
        }
    }

    pub async fn get_info(&self) -> Vec<PullImgTask> {
        let tasks: Vec<_> = self.tasks.read().await.iter().rev().cloned().collect();
        tasks.iter().map(|task| task.lock().unwrap_or_else(|e| e.into_inner()).clone()).collect()
    }

    pub fn get_event_sock(&self) -> broadcast::Receiver<ImgPullEvent> {
        self.sock_tx.subscribe()
    }

    async fn push_task(&self, image_name: String) -> Result<ActivePull, DockerError> {
        let mut tasks = self.tasks.write().await;
        if tasks.len() >= TASK_MAX_SIZE {
            let index = tasks
                .iter()
                .position(|task| task.lock().unwrap_or_else(|e| e.into_inner()).complete)
                .ok_or(DockerError::PullQueueFull)?;
            tasks.remove(index);
        }
        let task = Arc::new(Mutex::new(PullImgTask {
            id: Uuid::new_v4(),
            img_name: image_name,
            layer_current_info: HashMap::new(),
            complete: false,
        }));
        tasks.push_back(task.clone());
        Ok(ActivePull(task))
    }

    pub async fn pull_img(
        &self,
        image_name: String,
        docker_client: Option<Docker>,
    ) -> Result<(), DockerError> {
        let docker = docker_client.ok_or(DockerError::DockerClientNotAvailable)?;
        let (split_image_name, image_tag) = if let Some((name, tag)) = image_name.split_once(':') {
            (name.to_string(), tag.to_string())
        } else {
            (image_name.to_string(), "latest".to_string())
        };

        let options = CreateImageOptions {
            from_image: Some(split_image_name),
            tag: Some(image_tag),
            ..Default::default()
        };

        let task = self.push_task(image_name).await?;
        let sock_tx = self.sock_tx.clone();
        spawn_task(task_label::task::DOCKER_IMAGE_OP, async move {
            task.run(docker.create_image(Some(options), None, None), sock_tx).await;
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bollard::errors::Error;
    use bollard::models::ProgressDetail;
    use futures::{FutureExt, stream};

    fn client() -> Docker {
        // These tests never poll a real Docker request.
        Docker::connect_with_http("http://127.0.0.1:0", 1, bollard::API_DEFAULT_VERSION).unwrap()
    }

    #[test]
    fn cancelled_before_first_poll_releases_slot() {
        let manager = PullManager::new();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            manager.pull_img("test".into(), Some(client())).await.unwrap();
            assert!(!manager.get_info().await[0].complete);
        });
        // The current-thread runtime has never polled the spawned worker.
        drop(runtime);
        assert!(futures::executor::block_on(manager.get_info())[0].complete);
    }

    #[tokio::test]
    async fn a_status_line_does_not_finish_a_live_pull() {
        let manager = PullManager::new();
        let mut events = manager.get_event_sock();
        let task = manager.push_task("test".into()).await.unwrap();
        let frames = stream::iter([
            Ok(CreateImageInfo {
                status: Some("Digest: ...".into()),
                ..Default::default()
            }),
            Ok(CreateImageInfo {
                id: Some("layer".into()),
                status: Some("Downloading".into()),
                progress_detail: Some(ProgressDetail { current: Some(1), total: Some(2) }),
                ..Default::default()
            }),
        ]);
        {
            let pull = task.run(frames.chain(stream::pending()), manager.sock_tx.clone());
            tokio::pin!(pull);
            assert!(futures::poll!(&mut pull).is_pending());
            let info = manager.get_info().await;
            assert!(!info[0].complete);
            assert_eq!(info[0].layer_current_info["layer"].current, Some(1));
            assert_eq!(events.try_recv().unwrap().task_id, info[0].id);
        }
        assert!(manager.get_info().await[0].complete);
    }

    #[tokio::test]
    async fn error_success_and_early_eof_all_finish_the_pull() {
        let manager = PullManager::new();
        let task = manager.push_task("failure".into()).await.unwrap();
        let failure = Err(Error::DockerStreamError { error: "failed".into() });
        let stream = stream::iter([failure]).chain(stream::pending());
        assert!(task.run(stream, manager.sock_tx.clone()).now_or_never().is_some());

        let task = manager.push_task("success".into()).await.unwrap();
        let status = CreateImageInfo { status: Some("Done".into()), ..Default::default() };
        task.run(stream::iter([Ok(status)]), manager.sock_tx.clone()).await;
        let task = manager.push_task("empty".into()).await.unwrap();
        task.run(stream::empty(), manager.sock_tx.clone()).await;
        assert!(manager.get_info().await.iter().all(|task| task.complete));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_admission_only_evicts_finished_tasks() {
        let manager = PullManager::new();
        let mut active = Vec::new();
        for i in 0..TASK_MAX_SIZE {
            active.push(manager.push_task(format!("initial-{i}")).await.unwrap());
        }
        assert!(matches!(
            manager.pull_img("full".into(), Some(client())).await,
            Err(DockerError::PullQueueFull)
        ));

        // Finish in reverse order. The earlier admission must be evicted first.
        drop(active.remove(2));
        drop(active.remove(1));
        let replacement = manager.push_task("replacement".into()).await.unwrap();
        let info = manager.get_info().await;
        assert!(info.iter().any(|task| task.img_name == "initial-2" && task.complete));
        drop(replacement);

        // All contenders race for the same two slots. Keep successful pulls alive.
        let attempts = TASK_MAX_SIZE * 2;
        let start = Arc::new(tokio::sync::Barrier::new(attempts + 1));
        let mut pulls = tokio::task::JoinSet::new();
        for i in 0..attempts {
            let manager = manager.clone();
            let start = start.clone();
            pulls.spawn(async move {
                start.wait().await;
                manager.push_task(i.to_string()).await
            });
        }
        start.wait().await;
        while let Some(result) = pulls.join_next().await {
            match result.unwrap() {
                Ok(task) => active.push(task),
                Err(DockerError::PullQueueFull) => {}
                Err(err) => panic!("unexpected admission error: {err}"),
            }
        }
        assert_eq!(active.len(), TASK_MAX_SIZE);
        let info = manager.get_info().await;
        assert_eq!(info.len(), TASK_MAX_SIZE);
        assert_eq!(info.last().unwrap().img_name, "initial-0");
        assert!(info.iter().all(|task| !task.complete));
    }
}
