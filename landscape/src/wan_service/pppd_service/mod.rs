mod env;
mod supervisor;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use arc_swap::ArcSwap;
use landscape_common::domain::wan::link::{WanLinkStateHandle, WanSessionStatus, swap_if_changed};
use landscape_common::domain::wan::pppd::PPPDConfig;
use landscape_common::service::ServiceHandle;
use landscape_common::service::ServiceStatus;

use env::{PppdEnv, PppdTimings, SystemPppdEnv};
use supervisor::run_pppd_supervisor;

/// Abstraction over writing/deleting the `/etc/ppp/peers/<ppp_iface>` config file,
/// so the service lifecycle can be exercised with a test double.
pub(crate) trait PppdConfigStore: Send + Sync {
    fn write(
        &self,
        conf: &PPPDConfig,
        attach_iface_name: &str,
        ppp_iface_name: &str,
    ) -> Result<(), ()>;
    fn delete(&self, conf: &PPPDConfig, ppp_iface_name: &str);
}

pub(crate) struct SystemPppdConfigStore;

impl PppdConfigStore for SystemPppdConfigStore {
    fn write(
        &self,
        conf: &PPPDConfig,
        attach_iface_name: &str,
        ppp_iface_name: &str,
    ) -> Result<(), ()> {
        conf.write_config(attach_iface_name, ppp_iface_name)
    }

    fn delete(&self, conf: &PPPDConfig, ppp_iface_name: &str) {
        conf.delete_config(ppp_iface_name);
    }
}

pub(crate) async fn create_pppd_thread(
    attach_iface_name: String,
    ppp_iface_name: String,
    pppd_conf: PPPDConfig,
    service_status: ServiceHandle,
    env: Arc<dyn PppdEnv>,
    config_store: Arc<dyn PppdConfigStore>,
    session_runtime: Arc<ArcSwap<WanSessionStatus>>,
) {
    service_status.just_change_status(ServiceStatus::Staring);
    service_status.just_change_status(ServiceStatus::Running);

    let Ok(_) = config_store.write(&pppd_conf, &attach_iface_name, &ppp_iface_name) else {
        tracing::error!("pppd config write error");
        swap_if_changed(&session_runtime, WanSessionStatus::Stopped);
        service_status.just_change_status(ServiceStatus::Failed);
        return;
    };
    tracing::info!("PPPD config written successfully");

    let graceful = run_pppd_supervisor(
        ppp_iface_name.clone(),
        service_status.clone(),
        env,
        PppdTimings::default(),
        session_runtime.clone(),
    )
    .await;

    tracing::info!("PPPD worker thread exited");
    config_store.delete(&pppd_conf, &ppp_iface_name);
    swap_if_changed(&session_runtime, WanSessionStatus::Stopped);
    service_status.just_change_status(if !graceful {
        ServiceStatus::Failed
    } else {
        ServiceStatus::Stop
    });
}

pub(crate) async fn run_pppd_for_link(
    attach_iface_name: String,
    ppp_iface_name: String,
    pppd_config: PPPDConfig,
    service_status: ServiceHandle,
    session: WanLinkStateHandle,
    session_runtime: Arc<ArcSwap<WanSessionStatus>>,
) {
    let env: Arc<dyn PppdEnv> = Arc::new(SystemPppdEnv { session });
    let config_store: Arc<dyn PppdConfigStore> = Arc::new(SystemPppdConfigStore);
    create_pppd_thread(
        attach_iface_name,
        ppp_iface_name,
        pppd_config,
        service_status,
        env,
        config_store,
        session_runtime,
    )
    .await
}
