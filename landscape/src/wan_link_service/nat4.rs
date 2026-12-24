use std::net::Ipv4Addr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use landscape_common::domain::static_nat::config4::RuntimeStaticNatMappingV4Config;
use landscape_common::domain::wan::link::{RuntimeWanLinkNatConfig, SessionIface, swap_if_changed};
use landscape_common::domain::wan::nat::config::NatConfig;
use landscape_common::service::{ServiceHandle, ServiceStatus};
use landscape_database::static_nat_mapping_v4::repository::StaticNatMappingV4Repository;
use landscape_ebpf::chain::wan_link::WanLinkDataplane;
use tokio::sync::broadcast;

use crate::config_service::PendingResync;

async fn load_static_mappings(
    iface_name: &str,
    store: &StaticNatMappingV4Repository,
    events: &mut broadcast::Receiver<()>,
) -> Vec<RuntimeStaticNatMappingV4Config> {
    let mut pending = PendingResync::default();
    loop {
        *events = events.resubscribe();
        match store.list_runtime_configs_v4().await {
            Ok(configs) => return configs,
            Err(error) => pending.record(iface_name, Err(error)),
        }
        pending.retry().await;
    }
}

/// The v4 NAT section. The lease address and static mappings are baked into
/// the NAT objects at attach time. Static configuration changes are observed
/// outside the stage; the section re-reads the repository and restarts NAT so
/// its array and queues are rebuilt from the latest database state.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    iface: SessionIface,
    config: RuntimeWanLinkNatConfig,
    wan_addr: Ipv4Addr,
    service_status: ServiceHandle,
    dataplane: Arc<WanLinkDataplane>,
    runtime: Arc<ArcSwap<ServiceStatus>>,
    static_nat4_store: StaticNatMappingV4Repository,
    mut static_events: broadcast::Receiver<()>,
) {
    let nat_config = NatConfig {
        tcp_range: config.tcp_range,
        udp_range: config.udp_range,
        icmp_in_range: config.icmp_in_range,
    };
    let stop_token = service_status.stop_token();
    let mut attached = None;

    loop {
        let configs = tokio::select! {
            biased;
            _ = stop_token.cancelled() => break,
            configs = load_static_mappings(&iface.iface_name, &static_nat4_store, &mut static_events) => configs,
        };

        // Keep the live attachment during a read outage. Rebuilding it with
        // empty/stale mappings would also discard its active translations.
        drop(attached.take());
        let nat = match dataplane.attach_nat4(
            iface.ifindex,
            iface.has_eth_header(),
            &nat_config,
            wan_addr,
            &configs,
        ) {
            Ok(handle) => handle,
            Err(err) => {
                tracing::error!("failed to start nat4 for {}: {err}", iface.iface_name);
                service_status.just_change_status(ServiceStatus::Failed);
                swap_if_changed(&runtime, ServiceStatus::Failed);
                return;
            }
        };
        attached = Some(nat);

        service_status.just_change_status(ServiceStatus::Running);
        swap_if_changed(&runtime, ServiceStatus::Running);

        tokio::select! {
            _ = stop_token.cancelled() => break,
            event = static_events.recv() => {
                match event {
                    Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    drop(attached);
    service_status.just_change_status(ServiceStatus::Stop);
    swap_if_changed(&runtime, ServiceStatus::Stop);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_service::observer_test_support::retry_lagged_read;
    use landscape_database::provider::LandscapeDBServiceProvider;

    #[tokio::test]
    async fn wan_nat4_retries_a_failed_reload_after_lag_without_another_notification() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.static_nat_mapping_v4_store();
        let (tx, mut events) = broadcast::channel(1);
        tx.send(()).unwrap();
        tx.send(()).unwrap();
        assert!(matches!(events.recv().await, Err(broadcast::error::RecvError::Lagged(_))));
        let task = retry_lagged_read(&store, "static_nat_mapping_v4_configs", |conn| async move {
            let store = StaticNatMappingV4Repository::new(conn);
            assert!(load_static_mappings("test", &store, &mut events).await.is_empty());
            assert!(events.is_empty());
        })
        .await;
        task.await.unwrap();
    }
}
