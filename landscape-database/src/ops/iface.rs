use landscape_common::database::error::DbError;
use landscape_common::database::store::Change;
use landscape_common::database::validator::ValidatableConfig;
use landscape_common::domain::iface::NetworkIfaceConfig;
use landscape_common::domain::lan::dhcpv4::config::DHCPv4ServiceConfig;
use landscape_common::domain::lan::ipv6::LanIPv6ServiceConfigV2;
use landscape_common::domain::lan::route::RouteLanServiceConfig;
use landscape_common::domain::lan::wifi::WifiServiceConfig;
use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
use landscape_common::domain::wan::route::RouteWanServiceConfig;
use sea_orm::{DatabaseConnection, DatabaseTransaction, EntityTrait};

use crate::dhcp_v4_server::entity::DHCPv4ServiceConfigEntity;
use crate::dhcp_v4_server::repository::DHCPv4ServerRepository;
use crate::iface::entity::NetIfaceConfigEntity;
use crate::iface::repository::NetIfaceRepository;
use crate::lan_ipv6_v2::entity::LanIPv6ServiceConfigV2Entity;
use crate::lan_ipv6_v2::repository::LanIPv6V2ServiceRepository;
use crate::provider::LandscapeDBServiceProvider;
use crate::route_lan::entity::RouteLanServiceConfigEntity;
use crate::route_lan::repository::RouteLanServiceRepository;
use crate::route_wan::entity::RouteWanServiceConfigEntity;
use crate::route_wan::repository::RouteWanServiceRepository;
use crate::wan_link::entity::WanLinkConfigEntity;
use crate::wan_link::repository::WanLinkRepository;
use crate::wifi::entity::WifiServiceConfigEntity;
use crate::wifi::repository::WifiServiceRepository;
use crate::writer::{StoreWriter, UpsertErr, txn_retry_loop};

/// All dependent service configurations removed atomically alongside an
/// interface zone change or deletion, returned so upper layers can perform
/// post-commit runtime cleanup (stopping services, releasing kernel state).
#[derive(Debug, Default, Clone)]
pub struct IfaceCascadeDeleted {
    pub wan_links: Vec<WanLinkConfig>,
    pub ppp_ifaces: Vec<NetworkIfaceConfig>,
    pub route_wan: Option<RouteWanServiceConfig>,
    pub dhcp_v4: Option<DHCPv4ServiceConfig>,
    pub lan_ipv6: Option<LanIPv6ServiceConfigV2>,
    pub route_lan: Option<RouteLanServiceConfig>,
    pub wifi: Option<WifiServiceConfig>,
}

/// Composite transactional operations coordinating interface mutations with
/// all zone-dependent service tables in a single SQLite write transaction.
#[derive(Clone)]
pub struct IfaceCascadeOps {
    db: DatabaseConnection,
}

impl IfaceCascadeOps {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// Atomically removes all zone-dependent services attached to `config.name`
    /// and updates the interface configuration (with optimistic-lock checking)
    /// inside one write transaction.
    pub async fn change_zone_cascade(
        &self,
        config: NetworkIfaceConfig,
    ) -> Result<(Change<NetworkIfaceConfig>, IfaceCascadeDeleted), DbError> {
        <NetworkIfaceConfig as ValidatableConfig>::validate(&config)?;
        let config_ref = &config;
        let iface_repo = &NetIfaceRepository::new(self.db.clone());
        let wan_link_repo = &WanLinkRepository::new(self.db.clone());
        let route_wan_repo = &RouteWanServiceRepository::new(self.db.clone());
        let dhcp_v4_repo = &DHCPv4ServerRepository::new(self.db.clone());
        let lan_ipv6_repo = &LanIPv6V2ServiceRepository::new(self.db.clone());
        let route_lan_repo = &RouteLanServiceRepository::new(self.db.clone());
        let wifi_repo = &WifiServiceRepository::new(self.db.clone());

        txn_retry_loop!(self, |txn| async move {
            let deleted = delete_attached_services_in_tx(
                txn,
                &config_ref.name,
                iface_repo,
                wan_link_repo,
                route_wan_repo,
                dhcp_v4_repo,
                lan_ipv6_repo,
                route_lan_repo,
                wifi_repo,
            )
            .await?;

            let change =
                StoreWriter::<NetIfaceConfigEntity, NetworkIfaceConfig>::checked_upsert_in_tx(
                    txn,
                    iface_repo,
                    config_ref.clone(),
                )
                .await?;

            Ok::<_, UpsertErr>((change, deleted))
        })
    }

    /// Atomically removes all zone-dependent services attached to `iface_name`
    /// and deletes the interface row itself inside one write transaction.
    pub async fn delete_iface_cascade(
        &self,
        iface_name: String,
    ) -> Result<(Option<NetworkIfaceConfig>, IfaceCascadeDeleted), DbError> {
        let iface_name_ref = &iface_name;
        let iface_repo = &NetIfaceRepository::new(self.db.clone());
        let wan_link_repo = &WanLinkRepository::new(self.db.clone());
        let route_wan_repo = &RouteWanServiceRepository::new(self.db.clone());
        let dhcp_v4_repo = &DHCPv4ServerRepository::new(self.db.clone());
        let lan_ipv6_repo = &LanIPv6V2ServiceRepository::new(self.db.clone());
        let route_lan_repo = &RouteLanServiceRepository::new(self.db.clone());
        let wifi_repo = &WifiServiceRepository::new(self.db.clone());

        txn_retry_loop!(self, |txn| async move {
            let deleted = delete_attached_services_in_tx(
                txn,
                iface_name_ref,
                iface_repo,
                wan_link_repo,
                route_wan_repo,
                dhcp_v4_repo,
                lan_ipv6_repo,
                route_lan_repo,
                wifi_repo,
            )
            .await?;

            let deleted_iface =
                StoreWriter::<NetIfaceConfigEntity, NetworkIfaceConfig>::delete_and_get_in_tx(
                    txn,
                    iface_repo,
                    iface_name_ref.clone(),
                )
                .await?;

            Ok::<_, UpsertErr>((deleted_iface, deleted))
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn delete_attached_services_in_tx(
    txn: &DatabaseTransaction,
    iface_name: &str,
    iface_repo: &NetIfaceRepository,
    wan_link_repo: &WanLinkRepository,
    route_wan_repo: &RouteWanServiceRepository,
    dhcp_v4_repo: &DHCPv4ServerRepository,
    lan_ipv6_repo: &LanIPv6V2ServiceRepository,
    route_lan_repo: &RouteLanServiceRepository,
    wifi_repo: &WifiServiceRepository,
) -> Result<IfaceCascadeDeleted, UpsertErr> {
    let mut deleted = IfaceCascadeDeleted::default();

    use crate::repository::TryFromModel;
    let all_links: Vec<WanLinkConfig> = WanLinkConfigEntity::find()
        .all(txn)
        .await?
        .into_iter()
        .map(WanLinkConfig::try_from_model)
        .collect::<Result<Vec<_>, _>>()?;
    for link in all_links {
        if link.attach_iface_name != iface_name {
            continue;
        }
        if let Some(removed_link) =
            StoreWriter::<WanLinkConfigEntity, WanLinkConfig>::delete_and_get_in_tx(
                txn,
                wan_link_repo,
                link.id,
            )
            .await?
        {
            if let WanLinkKind::Pppd { ppp_iface_name, .. } = &removed_link.kind
                && let Some(removed_ppp) =
                    StoreWriter::<NetIfaceConfigEntity, NetworkIfaceConfig>::delete_and_get_in_tx(
                        txn,
                        iface_repo,
                        ppp_iface_name.clone(),
                    )
                    .await?
            {
                deleted.ppp_ifaces.push(removed_ppp);
            }
            deleted.wan_links.push(removed_link);
        }
    }

    deleted.route_wan =
        StoreWriter::<RouteWanServiceConfigEntity, RouteWanServiceConfig>::delete_and_get_in_tx(
            txn,
            route_wan_repo,
            iface_name.to_string(),
        )
        .await?;

    deleted.dhcp_v4 =
        StoreWriter::<DHCPv4ServiceConfigEntity, DHCPv4ServiceConfig>::delete_and_get_in_tx(
            txn,
            dhcp_v4_repo,
            iface_name.to_string(),
        )
        .await?;

    deleted.lan_ipv6 =
        StoreWriter::<LanIPv6ServiceConfigV2Entity, LanIPv6ServiceConfigV2>::delete_and_get_in_tx(
            txn,
            lan_ipv6_repo,
            iface_name.to_string(),
        )
        .await?;

    deleted.route_lan =
        StoreWriter::<RouteLanServiceConfigEntity, RouteLanServiceConfig>::delete_and_get_in_tx(
            txn,
            route_lan_repo,
            iface_name.to_string(),
        )
        .await?;

    deleted.wifi = StoreWriter::<WifiServiceConfigEntity, WifiServiceConfig>::delete_and_get_in_tx(
        txn,
        wifi_repo,
        iface_name.to_string(),
    )
    .await?;

    Ok(deleted)
}

impl LandscapeDBServiceProvider {
    pub fn iface_ops(&self) -> IfaceCascadeOps {
        IfaceCascadeOps::new(self.database.clone())
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::error::DbError;
    use landscape_common::database::repository::LandscapeDBStore;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::domain::iface::{IfaceZoneType, NetworkIfaceConfig};
    use landscape_common::domain::lan::dhcpv4::config::DHCPv4ServiceConfig;
    use landscape_common::domain::lan::route::RouteLanServiceConfig;
    use landscape_common::domain::lan::wifi::WifiServiceConfig;
    use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
    use landscape_common::domain::wan::route::RouteWanServiceConfig;
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    fn pppd_link(attach: &str, ppp: &str) -> WanLinkConfig {
        WanLinkConfig {
            id: Uuid::new_v4(),
            name: "pppoe".to_string(),
            attach_iface_name: attach.to_string(),
            link_chain_id: 0,
            kind: WanLinkKind::Pppd {
                ppp_iface_name: ppp.to_string(),
                peer_id: "peer".to_string(),
                password: "pass".to_string(),
                ac: None,
                plugin: Default::default(),
            },
            vlan: Default::default(),
            v4: Default::default(),
            pd: Default::default(),
            nat: Default::default(),
            firewall: Default::default(),
            mss: Default::default(),
            health_check: Default::default(),
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn change_zone_cascade_atomically_deletes_services_and_updates_iface() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let iface = provider
            .iface_store()
            .upsert(NetworkIfaceConfig::crate_bridge("br0".to_string(), Some(IfaceZoneType::Wan)))
            .await
            .unwrap()
            .new;
        provider
            .iface_store()
            .upsert(NetworkIfaceConfig::crate_bridge(
                "ppp-br0".to_string(),
                Some(IfaceZoneType::Wan),
            ))
            .await
            .unwrap();
        let link = provider.wan_link_store().upsert(pppd_link("br0", "ppp-br0")).await.unwrap().new;
        provider
            .route_wan_service_store()
            .upsert(RouteWanServiceConfig {
                iface_name: "br0".to_string(),
                enable: true,
                update_at: 0.0,
            })
            .await
            .unwrap();
        provider
            .dhcp_v4_server_store()
            .upsert(DHCPv4ServiceConfig {
                iface_name: "br0".to_string(),
                enable: true,
                config: Default::default(),
                update_at: 0.0,
            })
            .await
            .unwrap();
        provider
            .route_lan_service_store()
            .upsert(RouteLanServiceConfig {
                iface_name: "br0".to_string(),
                enable: true,
                static_routes: None,
                update_at: 0.0,
            })
            .await
            .unwrap();
        provider
            .wifi_service_store()
            .upsert(WifiServiceConfig {
                iface_name: "br0".to_string(),
                enable: true,
                config: String::new(),
                update_at: 0.0,
            })
            .await
            .unwrap();

        let mut updated = iface.clone();
        updated.zone_type = IfaceZoneType::Lan;
        let (change, deleted) = provider.iface_ops().change_zone_cascade(updated).await.unwrap();

        assert_eq!(change.new.zone_type, IfaceZoneType::Lan);
        assert_eq!(deleted.wan_links.len(), 1);
        assert_eq!(deleted.wan_links[0].id, link.id);
        assert_eq!(deleted.ppp_ifaces.len(), 1);
        assert_eq!(deleted.ppp_ifaces[0].name, "ppp-br0");
        assert!(deleted.route_wan.is_some());
        assert!(deleted.dhcp_v4.is_some());
        assert!(deleted.route_lan.is_some());
        assert!(deleted.wifi.is_some());

        assert!(provider.wan_link_store().list().await.unwrap().is_empty());
        assert!(provider.iface_store().find_by_id("ppp-br0".to_string()).await.unwrap().is_none());
        assert!(provider.route_wan_service_store().list().await.unwrap().is_empty());
        assert!(provider.dhcp_v4_server_store().list().await.unwrap().is_empty());
        assert!(provider.route_lan_service_store().list().await.unwrap().is_empty());
        assert!(provider.wifi_service_store().list().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn change_zone_cascade_rolls_back_all_child_deletes_on_iface_conflict() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let iface = provider
            .iface_store()
            .upsert(NetworkIfaceConfig::crate_bridge("br0".to_string(), Some(IfaceZoneType::Lan)))
            .await
            .unwrap()
            .new;
        provider
            .dhcp_v4_server_store()
            .upsert(DHCPv4ServiceConfig {
                iface_name: "br0".to_string(),
                enable: true,
                config: Default::default(),
                update_at: 0.0,
            })
            .await
            .unwrap();

        // Stale update_at causes checked_upsert_in_tx to fail with Conflict;
        // the child DHCPv4 row deleted earlier in the same txn must roll back.
        let mut stale = iface.clone();
        stale.zone_type = IfaceZoneType::Wan;
        stale.set_update_at(iface.get_update_at() - 1.0);
        let result = provider.iface_ops().change_zone_cascade(stale).await;

        assert!(matches!(result, Err(DbError::Conflict)));
        assert_eq!(
            provider.iface_store().find_by_id("br0".to_string()).await.unwrap().unwrap().zone_type,
            IfaceZoneType::Lan
        );
        assert!(
            provider.dhcp_v4_server_store().find_by_id("br0".to_string()).await.unwrap().is_some(),
            "child service delete must roll back when iface update conflicts"
        );
    }

    #[tokio::test]
    async fn delete_iface_cascade_removes_iface_and_attached_services_atomically() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider
            .iface_store()
            .upsert(NetworkIfaceConfig::crate_bridge("br0".to_string(), Some(IfaceZoneType::Lan)))
            .await
            .unwrap();
        provider
            .route_lan_service_store()
            .upsert(RouteLanServiceConfig {
                iface_name: "br0".to_string(),
                enable: true,
                static_routes: None,
                update_at: 0.0,
            })
            .await
            .unwrap();

        let (deleted_iface, deleted) =
            provider.iface_ops().delete_iface_cascade("br0".to_string()).await.unwrap();

        assert_eq!(deleted_iface.unwrap().name, "br0");
        assert!(deleted.route_lan.is_some());
        assert!(provider.iface_store().find_by_id("br0".to_string()).await.unwrap().is_none());
        assert!(provider.route_lan_service_store().list().await.unwrap().is_empty());
    }
}
