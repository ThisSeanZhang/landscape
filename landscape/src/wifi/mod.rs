use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::database::store::ConfigStore;
use landscape_common::{
    LANDSCAPE_HOSTAPD_TMP_DIR,
    cli::web::LAND_HOME_PATH,
    concurrency::task_label,
    domain::lan::wifi::WifiServiceConfig,
    service::{
        ServiceHandle, ServiceStatus,
        controller::ConfigStoreServiceController,
        manager::{ServiceManager, ServiceStarterTrait},
    },
};
use landscape_database::{
    provider::LandscapeDBServiceProvider, wifi::repository::WifiServiceRepository,
};
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tokio::process::{Child, Command};
use tokio_util::sync::CancellationToken;

use crate::get_iface_by_name;

#[derive(Clone, Default)]
pub struct WifiService;

#[async_trait::async_trait]
impl ServiceStarterTrait for WifiService {
    type Config = WifiServiceConfig;

    async fn start(&self, config: WifiServiceConfig) -> ServiceHandle {
        let service_status = ServiceHandle::new();

        if config.enable {
            if get_iface_by_name(&config.iface_name).await.is_some() {
                service_status.just_change_status(ServiceStatus::Staring);
                let iface_name = config.iface_name.clone();
                let spawn_status = service_status.clone();
                let task_status = service_status.clone();
                spawn_status.spawn_task_with_resource(
                    task_label::task::WIFI_RUN,
                    iface_name.clone(),
                    async move {
                        create_wifi_service(config.iface_name, config.config, task_status).await
                    },
                );
            } else {
                tracing::error!("Interface {} not found", config.iface_name);
                service_status.just_change_status(ServiceStatus::Staring);
                service_status.just_change_status(ServiceStatus::Failed);
            }
        } else {
            service_status.just_change_status(ServiceStatus::Disabled);
        }

        service_status
    }
}

pub async fn create_wifi_service(
    iface_name: String,
    config: String,
    service_status: ServiceHandle,
) {
    run_hostapd(
        &iface_name,
        &config,
        &service_status,
        &LAND_HOME_PATH.join(LANDSCAPE_HOSTAPD_TMP_DIR),
        &mut Command::new("hostapd"),
    )
    .await;
}

async fn run_hostapd(
    iface_name: &str,
    config: &str,
    service_status: &ServiceHandle,
    dir: &Path,
    command: &mut Command,
) {
    service_status.just_change_status(ServiceStatus::Staring);

    let stop = service_status.stop_token();
    if stop.is_cancelled() {
        service_status.just_change_status(ServiceStatus::Stop);
        return;
    }

    let config_file = match write_config(dir, |file| file.write_all(config.as_bytes())) {
        Ok(file) => file,
        Err(error) => {
            tracing::error!(%iface_name, %error, "failed to write hostapd config");
            service_status.just_change_status(ServiceStatus::Failed);
            return;
        }
    };

    let status = match spawn_hostapd(command.arg("-i").arg(iface_name).arg(&config_file.0)) {
        Ok(mut child) => {
            let pid = child.id();
            service_status.just_change_status(ServiceStatus::Running);
            match wait_for_hostapd(&mut child, &stop).await {
                Ok(exit) if stop.is_cancelled() || exit.success() => {
                    tracing::info!(%iface_name, ?pid, %exit, "hostapd exited");
                    ServiceStatus::Stop
                }
                Ok(exit) => {
                    tracing::error!(%iface_name, ?pid, %exit, "hostapd exited unexpectedly");
                    ServiceStatus::Failed
                }
                Err(error) => {
                    if error.kind() == io::ErrorKind::TimedOut {
                        tracing::error!(%iface_name, ?pid, "timed out waiting for hostapd to stop");
                    } else {
                        tracing::error!(%iface_name, ?pid, %error, "failed to wait for hostapd");
                    }
                    ServiceStatus::Failed
                }
            }
        }
        Err(error) => {
            tracing::error!(%iface_name, %error, "failed to start hostapd");
            ServiceStatus::Failed
        }
    };
    drop(config_file);
    service_status.just_change_status(status);
}

fn spawn_hostapd(command: &mut Command) -> io::Result<Child> {
    command.stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn()
}

async fn wait_for_hostapd(child: &mut Child, stop: &CancellationToken) -> io::Result<ExitStatus> {
    tokio::select! {
        status = child.wait() => status,
        _ = stop.cancelled() => {
            // The child can exit between cancellation and the signal. Reap it
            // even if signalling fails, but don't hang service shutdown.
            if let Err(error) = child.start_kill() {
                tracing::warn!(pid = ?child.id(), %error, "failed to signal hostapd");
            }
            tokio::time::timeout(Duration::from_secs(5), child.wait()).await?
        }
    }
}

struct HostapdConfig(PathBuf);

impl Drop for HostapdConfig {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(&self.0) {
            tracing::warn!(path = %self.0.display(), %error, "failed to remove hostapd config");
        }
    }
}

fn write_config(
    dir: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<HostapdConfig> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let path = dir.join(format!("{}.conf", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
    // Own only the file we created, including when the write fails partway through.
    let config = HostapdConfig(path);
    write(&mut file)?;
    Ok(config)
}

#[derive(Clone)]
pub struct WifiServiceManagerService {
    store: WifiServiceRepository,
    service: ServiceManager<WifiService>,
}

#[async_trait::async_trait]
impl ConfigStoreController for WifiServiceManagerService {
    type Id = String;
    type Config = WifiServiceConfig;
    type Store = WifiServiceRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(_id: Self::Id) -> landscape_common::database::ServiceConfigError {
        landscape_common::database::ServiceConfigError::NotFound { service_name: "Wifi" }
    }
}

impl ConfigStoreServiceController for WifiServiceManagerService {
    type H = WifiService;

    fn get_service(&self) -> &ServiceManager<Self::H> {
        &self.service
    }
}

impl WifiServiceManagerService {
    pub async fn new(store_service: LandscapeDBServiceProvider) -> Result<Self, DbError> {
        let store = store_service.wifi_service_store();
        let service = ServiceManager::init(store.list().await?, Default::default()).await;

        // let service_clone = service.clone();
        // tokio::spawn(async move {
        //     while let Ok(msg) = dev_observer.recv().await {
        //         match msg {
        //             IfaceObserverAction::Up(iface_name) => {
        //                 tracing::info!("restart {iface_name} Wifi service");
        //                 let service_config = if let Some(service_config) =
        //                     store.find_by_iface_name(iface_name.clone()).await.unwrap()
        //                 {
        //                     service_config
        //                 } else {
        //                     continue;
        //                 };

        //                 let _ = service_clone.update_service(service_config).await;
        //             }
        //             IfaceObserverAction::Down(_) => {}
        //         }
        //     }
        // });

        let store = store_service.wifi_service_store();
        Ok(Self { service, store })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test]
    async fn hostapd_unexpected_exit_marks_service_failed() {
        let dir = tempfile::tempdir().unwrap();
        let status = ServiceHandle::new();
        run_hostapd(
            "test0",
            "test",
            &status,
            dir.path(),
            Command::new("sh").args(["-c", "exit 7"]),
        )
        .await;
        assert_eq!(status.current(), ServiceStatus::Failed);
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }

    #[tokio::test]
    async fn hostapd_config_directory_error_marks_service_failed() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let status = ServiceHandle::new();
        run_hostapd("test0", "test", &status, file.path(), &mut Command::new("true")).await;
        assert_eq!(status.current(), ServiceStatus::Failed);
    }

    #[test]
    fn hostapd_partial_write_removes_config() {
        let dir = tempfile::tempdir().unwrap();
        let result = write_config(dir.path(), |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("write failed"))
        });
        assert!(result.is_err());
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }

    #[tokio::test]
    async fn hostapd_spawn_failure_removes_config() {
        let dir = tempfile::tempdir().unwrap();
        let status = ServiceHandle::new();
        let mut missing = Command::new(dir.path().join("missing"));
        run_hostapd("test0", "test", &status, dir.path(), &mut missing).await;
        assert_eq!(status.current(), ServiceStatus::Failed);
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }

    #[tokio::test]
    async fn hostapd_clean_exit_stops_service() {
        let dir = tempfile::tempdir().unwrap();
        let status = ServiceHandle::new();
        run_hostapd("test0", "test", &status, dir.path(), &mut Command::new("true")).await;
        assert_eq!(status.current(), ServiceStatus::Stop);
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }

    #[tokio::test]
    async fn hostapd_dropped_task_removes_private_config() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let status = ServiceHandle::new();
        {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", "exec sleep 30"]);
            let task = run_hostapd("test0", "test", &status, dir.path(), &mut cmd);
            tokio::pin!(task);
            assert!(futures::poll!(task.as_mut()).is_pending());
            assert_eq!(status.current(), ServiceStatus::Running);
            let entry = dir.path().read_dir().unwrap().next().unwrap().unwrap();
            assert_eq!(entry.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }

    #[tokio::test]
    async fn hostapd_service_reaps_before_immediate_restart() {
        let dir = tempfile::tempdir().unwrap();
        let configs = dir.path().join("configs");
        for run in 0..2 {
            let status = ServiceHandle::new();
            let worker = status.clone();
            let pid_file = dir.path().join(format!("pid-{run}"));
            let mut cmd = Command::new("sh");
            cmd.env("PID_FILE", &pid_file).args(["-c", r#"echo $$ > "$PID_FILE"; exec sleep 30"#]);
            let path = configs.clone();
            status.spawn_task(task_label::task::WIFI_RUN, async move {
                run_hostapd("test0", "test", &worker, &path, &mut cmd).await;
            });

            let pid = timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(pid) = std::fs::read_to_string(&pid_file)
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok())
                    {
                        break pid;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(status.current(), ServiceStatus::Running);
            timeout(Duration::from_secs(2), status.wait_stop()).await.unwrap();
            assert_eq!(status.current(), ServiceStatus::Stop);
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
            assert!(configs.read_dir().unwrap().next().is_none());
        }
    }

    #[tokio::test]
    async fn hostapd_does_not_leave_unread_output_pipes() {
        let mut child =
            spawn_hostapd(Command::new("sh").args([
                "-c",
                "head -c 4194304 /dev/zero && head -c 4194304 /dev/zero >&2 && exit 7",
            ]))
            .unwrap();
        assert!(child.stdout.is_none() && child.stderr.is_none());
        let status = timeout(
            Duration::from_secs(5),
            wait_for_hostapd(&mut child, &CancellationToken::new()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(status.code(), Some(7));
        assert!(child.id().is_none());
    }

    #[tokio::test]
    async fn hostapd_stop_reaps_before_returning() {
        let mut child = spawn_hostapd(Command::new("sleep").arg("30")).unwrap();
        let pid = child.id().unwrap();
        let stop = CancellationToken::new();
        let (result, ()) = tokio::join!(
            timeout(Duration::from_secs(2), wait_for_hostapd(&mut child, &stop)),
            async {
                tokio::task::yield_now().await;
                stop.cancel();
            }
        );
        assert!(!result.unwrap().unwrap().success());
        assert!(child.id().is_none());
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    }
}
