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
    fs::OpenOptions,
    io::{self, Write},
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
    service_status.just_change_status(ServiceStatus::Staring);

    let stop = service_status.stop_token();
    if stop.is_cancelled() {
        service_status.just_change_status(ServiceStatus::Stop);
        return;
    }

    let Ok(config_path) = write_config(&iface_name, &config) else {
        tracing::error!("hostapd 配置写入失败");
        service_status.just_change_status(ServiceStatus::Stop);
        return;
    };

    let result =
        match spawn_hostapd(Command::new("hostapd").arg("-i").arg(&iface_name).arg(&config_path)) {
            Ok(mut child) => {
                service_status.just_change_status(ServiceStatus::Running);
                wait_for_hostapd(&mut child, &stop).await
            }
            Err(error) => Err(error),
        };
    delete_config(&iface_name);
    match result {
        Ok(status) => {
            if !stop.is_cancelled() {
                tracing::warn!(%iface_name, %status, "hostapd exited");
            }
            service_status.just_change_status(ServiceStatus::Stop);
        }
        Err(error) => {
            tracing::error!(%iface_name, %error, "failed to start or reap hostapd");
            service_status.just_change_status(ServiceStatus::Failed);
        }
    }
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
                tracing::warn!(%error, "failed to signal hostapd");
            }
            tokio::time::timeout(Duration::from_secs(5), child.wait()).await?
        }
    }
}

fn write_config(iface_name: &str, config: &str) -> Result<String, ()> {
    let file_dir = LAND_HOME_PATH.join(LANDSCAPE_HOSTAPD_TMP_DIR);
    if !file_dir.exists() {
        std::fs::create_dir_all(&file_dir).unwrap();
    } else {
        if !file_dir.is_dir() {
            tracing::error!("{:?} is not a dir", file_dir);
            return Err(());
        }
    }

    let file_path = file_dir.join(format!("{}.conf", iface_name));
    let path_str = format!("{}", file_path.display());
    tracing::debug!("write config into: {}", path_str);
    let file = OpenOptions::new()
        .write(true) // 打开文件以进行写入
        .truncate(true) // 文件存在时会被截断
        .create(true) // 如果文件不存在，则会创建
        .open(&path_str);

    let mut file = match file {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("打开文件错误: {:?}", e);
            return Err(());
        }
    };

    tracing::debug!("write config: {:?}", config);
    let Ok(_) = file.write_all(config.as_bytes()) else {
        return Err(());
    };

    Ok(path_str)
}
fn delete_config(iface_name: &str) {
    let _ = std::fs::remove_file(
        LAND_HOME_PATH.join(LANDSCAPE_HOSTAPD_TMP_DIR).join(format!("{}.conf", iface_name)),
    );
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
