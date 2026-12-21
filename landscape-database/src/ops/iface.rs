use landscape_common::database::error::DbError;
use landscape_common::database::store::Change;
use landscape_common::database::validator::ValidatableConfig;
use landscape_common::domain::iface::NetworkIfaceConfig;
use landscape_common::domain::lan::wifi::WifiServiceConfig;
use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
use landscape_common::domain::wan::route::RouteWanServiceConfig;
use sea_orm::{DatabaseConnection, DatabaseTransaction, EntityTrait};

use crate::iface::entity::NetIfaceConfigEntity;
use crate::iface::repository::NetIfaceRepository;
use crate::provider::LandscapeDBServiceProvider;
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

    /// Undo only our own newly saved VLAN if netlink could not create it.
    /// A concurrent edit or LAN assignment takes precedence over cleanup.
    pub async fn rollback_vlan_create(&self, saved: &NetworkIfaceConfig) -> Result<(), DbError> {
        use crate::repository::TryFromModel;
        use landscape_common::domain::iface::CreateDevType;
        let iface_repo = &NetIfaceRepository::new(self.db.clone());
        txn_retry_loop!(self, |txn| async move {
            if let Some(row) = NetIfaceConfigEntity::find_by_id(saved.name.clone()).one(txn).await?
            {
                let current = NetworkIfaceConfig::try_from_model(row)?;
                if current.update_at == saved.update_at
                    && matches!(current.create_dev_type, CreateDevType::Vlan { .. })
                    && current.create_dev_type == saved.create_dev_type
                {
                    StoreWriter::<NetIfaceConfigEntity, NetworkIfaceConfig>::delete_and_get_in_tx(
                        txn,
                        iface_repo,
                        saved.name.clone(),
                    )
                    .await?;
                }
            }
            Ok::<_, UpsertErr>(())
        })
    }

    /// Drop only the management record. External direct bindings survive this operation.
    pub async fn unmanage(&self, name: &str) -> Result<(), DbError> {
        use crate::validator::reject;
        use landscape_common::domain::iface::IfaceConfigError;
        use sea_orm::{ColumnTrait, QueryFilter};
        txn_retry_loop!(self, |txn| async move {
            crate::lan_network::repository::check_iface_release(txn, name, true).await?;
            if NetIfaceConfigEntity::find_by_id(name)
                .one(txn)
                .await?
                .is_some_and(|iface| iface.controller_name.is_some())
                || WanLinkConfigEntity::find()
                    .filter(crate::wan_link::entity::Column::AttachIfaceName.eq(name))
                    .one(txn)
                    .await?
                    .is_some()
                || RouteWanServiceConfigEntity::find_by_id(name).one(txn).await?.is_some()
                || WifiServiceConfigEntity::find_by_id(name).one(txn).await?.is_some()
                || NetIfaceConfigEntity::find()
                    .filter(crate::iface::entity::Column::ControllerName.eq(name))
                    .one(txn)
                    .await?
                    .is_some()
            {
                return Err(UpsertErr::Database(reject(IfaceConfigError::InUse {
                    name: name.into(),
                })));
            }
            NetIfaceConfigEntity::delete_by_id(name).exec(txn).await?;
            Ok::<_, UpsertErr>(())
        })
    }

    /// A concurrent release must not turn a property edit into a new adoption.
    pub async fn update_managed(&self, config: NetworkIfaceConfig) -> Result<(), DbError> {
        config.validate()?;
        let repo = &NetIfaceRepository::new(self.db.clone());
        let config = &config;
        txn_retry_loop!(self, |txn| async move {
            let change =
                StoreWriter::<NetIfaceConfigEntity, NetworkIfaceConfig>::checked_upsert_in_tx(
                    txn,
                    repo,
                    config.clone(),
                )
                .await?;
            if change.old.is_none() {
                return Err(UpsertErr::Conflict);
            }
            Ok::<_, UpsertErr>(())
        })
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
        let wifi_repo = &WifiServiceRepository::new(self.db.clone());

        txn_retry_loop!(self, |txn| async move {
            use crate::repository::TryFromModel;
            if let Some(row) =
                NetIfaceConfigEntity::find_by_id(config_ref.name.clone()).one(txn).await?
            {
                let current = NetworkIfaceConfig::try_from_model(row)?;
                if current.zone_type == config_ref.zone_type {
                    return Ok::<_, UpsertErr>((
                        Change { old: Some(current.clone()), new: current },
                        IfaceCascadeDeleted::default(),
                    ));
                }
            } else {
                return Err(UpsertErr::Conflict);
            }
            let deleted = delete_attached_services_in_tx(
                txn,
                &config_ref.name,
                wan_link_repo,
                route_wan_repo,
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
        let wifi_repo = &WifiServiceRepository::new(self.db.clone());

        txn_retry_loop!(self, |txn| async move {
            let deleted = delete_attached_services_in_tx(
                txn,
                iface_name_ref,
                wan_link_repo,
                route_wan_repo,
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

async fn delete_attached_services_in_tx(
    txn: &DatabaseTransaction,
    iface_name: &str,
    wan_link_repo: &WanLinkRepository,
    route_wan_repo: &RouteWanServiceRepository,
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
        let ppp_iface_before_delete =
            if let WanLinkKind::Pppd { ppp_iface_name, .. } = &link.session.kind {
                NetIfaceConfigEntity::find_by_id(ppp_iface_name.clone())
                    .one(txn)
                    .await?
                    .map(NetworkIfaceConfig::try_from_model)
                    .transpose()?
            } else {
                None
            };
        if let Some(removed_link) =
            StoreWriter::<WanLinkConfigEntity, WanLinkConfig>::delete_and_get_in_tx(
                txn,
                wan_link_repo,
                link.id,
            )
            .await?
        {
            if let Some(removed_ppp) = ppp_iface_before_delete {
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
    use landscape_common::domain::lan::route::StaticRouteConfig;
    use landscape_common::domain::lan::wifi::WifiServiceConfig;
    use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
    use landscape_common::domain::wan::route::RouteWanServiceConfig;
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    async fn independent_network(provider: &LandscapeDBServiceProvider) -> Uuid {
        provider
            .lan_network_store()
            .checked_upsert(
                serde_json::from_value(
                    serde_json::json!({"mode":{"t":"vlan_filtering","vid":1},"name":"br0"}),
                )
                .unwrap(),
            )
            .await
            .unwrap()
            .new
            .id
    }

    fn pppd_link(attach: &str, ppp: &str) -> WanLinkConfig {
        WanLinkConfig {
            id: Uuid::new_v4(),
            name: "pppoe".to_string(),
            attach_iface_name: attach.to_string(),
            link_chain_id: 0,
            session: landscape_common::domain::wan::link::WanSessionConfig {
                kind: WanLinkKind::Pppd {
                    ppp_iface_name: ppp.to_string(),
                    peer_id: "peer".to_string(),
                    password: "pass".to_string(),
                    ac: None,
                    plugin: Default::default(),
                },
                v4: Default::default(),
                pd: Default::default(),
            },
            vlan: Default::default(),
            nat: Default::default(),
            firewall: Default::default(),
            mss: Default::default(),
            health_check: Default::default(),
            update_at: 0.0,
        }
    }

    #[tokio::test]
    async fn unmanage_never_cascades_and_stale_writes_cannot_readopt() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let iface = db.iface_store().checked_upsert(trunk(IfaceZoneType::Wan)).await.unwrap().new;
        let link =
            db.wan_link_store().checked_upsert(pppd_link("uplink", "ppp0")).await.unwrap().new;
        let ops = db.iface_ops();
        assert!(ops.unmanage("uplink").await.is_err());
        assert_eq!(db.wan_link_store().list().await.unwrap().len(), 1);
        db.wan_link_store().delete_and_get(link.id).await.unwrap();
        ops.unmanage("uplink").await.unwrap();
        assert!(ops.update_managed(iface.clone()).await.is_err());
        assert!(ops.change_zone_cascade(iface).await.is_err());
        assert!(db.iface_store().list().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn unmanage_requires_releasing_both_ends_of_a_configured_controller() {
        use landscape_common::database::ServiceConfigError;
        use landscape_common::domain::iface::IfaceConfigError;
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.iface_store();
        store
            .checked_upsert(NetworkIfaceConfig::crate_bridge("br-own".into(), None))
            .await
            .unwrap();
        let mut port = trunk(IfaceZoneType::Undefined);
        port.controller_name = Some("br-own".into());
        let mut saved = store.checked_upsert(port).await.unwrap().new;
        for name in ["uplink", "br-own"] {
            assert!(matches!(
                db.iface_ops().unmanage(name).await,
                Err(DbError::Validation(ServiceConfigError::Iface(IfaceConfigError::InUse { .. })))
            ));
        }
        assert_eq!(store.list().await.unwrap().len(), 2);
        saved.controller_name = None;
        db.iface_ops().update_managed(saved).await.unwrap();
        db.iface_ops().unmanage("uplink").await.unwrap();
        db.iface_ops().unmanage("br-own").await.unwrap();
    }

    #[tokio::test]
    async fn unmanage_keeps_direct_lan_and_rejects_member_ports() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        db.iface_store().checked_upsert(trunk(IfaceZoneType::Lan)).await.unwrap();
        let networks = db.lan_network_store();
        let network = networks
            .checked_upsert(
                serde_json::from_value(serde_json::json!({
                    "name":"office","mode":{"t":"vlan_filtering","vid":22}
                }))
                .unwrap(),
            )
            .await
            .unwrap()
            .new;
        let members = db.lan_network_member_store();
        members.save_member(network.id, "uplink".into(), false, None).await.unwrap();
        assert!(db.iface_ops().unmanage("uplink").await.is_err());
        members.delete_and_get((network.id, "uplink".into())).await.unwrap();
        networks
            .checked_upsert(
                serde_json::from_value(serde_json::json!({
                    "mode":{"t":"interface","iface_name":"uplink","create_bridge":false}
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        db.iface_ops().unmanage("uplink").await.unwrap();
        assert!(networks.has_direct_binding("uplink").await.unwrap());
        assert!(db.iface_store().list().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn unchanged_zone_preserves_all_links_and_version() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let iface = db
            .iface_store()
            .upsert(NetworkIfaceConfig::crate_bridge("br0".into(), Some(IfaceZoneType::Wan)))
            .await
            .unwrap()
            .new;
        let store = db.wan_link_store();
        store.upsert(pppd_link("br0", "ppp0")).await.unwrap();
        let mut second = pppd_link("br0", "ppp1");
        second.session.kind = WanLinkKind::Ethernet;
        store.upsert(second).await.unwrap();
        let (change, deleted) = db.iface_ops().change_zone_cascade(iface.clone()).await.unwrap();
        assert_eq!(change.new.update_at, iface.update_at);
        assert!(deleted.wan_links.is_empty());
        assert_eq!(store.list().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn rollback_removes_only_the_original_vlan_version() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.iface_store();
        let vlan = NetworkIfaceConfig::create_vlan("eth0.41".into(), "eth0".into(), 41, None);
        let original = store.checked_upsert(vlan).await.unwrap().new;
        let mut edit = original.clone();
        edit.enable_in_boot = false;
        let changed = store.checked_upsert(edit).await.unwrap().new;
        db.iface_ops().rollback_vlan_create(&original).await.unwrap();
        assert!(store.find_by_id(original.name.clone()).await.unwrap().is_some());
        db.iface_ops().rollback_vlan_create(&changed).await.unwrap();
        assert!(store.find_by_id(original.name).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn duplicate_vlan_is_rejected_only_on_the_same_parent() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.iface_store();
        let vlan = |name: &str, parent: &str| {
            NetworkIfaceConfig::create_vlan(name.into(), parent.into(), 41, None)
        };
        store.checked_upsert(vlan("eth0.41", "eth0")).await.unwrap();
        assert!(store.checked_upsert(vlan("extra", "eth0")).await.is_err());
        store.checked_upsert(vlan("eth1.41", "eth1")).await.unwrap();
    }

    fn trunk(zone: IfaceZoneType) -> NetworkIfaceConfig {
        let mut nic = NetworkIfaceConfig::crate_bridge("uplink".into(), Some(zone));
        nic.create_dev_type = landscape_common::domain::iface::CreateDevType::NoNeedToCreate;
        nic.lifecycle = landscape_common::domain::iface::IfaceLifecycle::External;
        nic
    }

    #[tokio::test]
    async fn vlan_parent_can_switch_between_lan_and_unassigned_but_not_wan() {
        use landscape_common::database::ServiceConfigError;
        use landscape_common::domain::iface::IfaceConfigError;
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.iface_store();
        let parent = store.checked_upsert(trunk(IfaceZoneType::Undefined)).await.unwrap().new;
        for (name, vid, zone) in
            [("internet", 41, IfaceZoneType::Wan), ("home", 85, IfaceZoneType::Lan)]
        {
            let child =
                NetworkIfaceConfig::create_vlan(name.into(), parent.name.clone(), vid, Some(zone));
            store.checked_upsert(child).await.unwrap();
        }
        let mut next = parent;
        for zone in [IfaceZoneType::Lan, IfaceZoneType::Undefined] {
            next.zone_type = zone;
            let (change, _) = db.iface_ops().change_zone_cascade(next).await.unwrap();
            next = change.new;
            next.zone_type = IfaceZoneType::Wan;
            assert!(matches!(
                db.iface_ops().change_zone_cascade(next.clone()).await,
                Err(DbError::Validation(ServiceConfigError::Iface(
                    IfaceConfigError::HasVlanChildren { .. }
                )))
            ));
        }
        store.delete_and_get("internet".into()).await.unwrap();
        assert!(db.iface_ops().change_zone_cascade(next.clone()).await.is_err());
        store.delete_and_get("home".into()).await.unwrap();
        db.iface_ops().change_zone_cascade(next).await.unwrap();
    }

    #[tokio::test]
    async fn legacy_vlan_can_be_retired_without_clearing_its_wan_parent() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.iface_store();
        store.upsert(trunk(IfaceZoneType::Wan)).await.unwrap();
        let links = db.wan_link_store();
        let wan = links.checked_upsert(pppd_link("uplink", "ppp0")).await.unwrap().new;
        let mut child = store
            .upsert(NetworkIfaceConfig::create_vlan(
                "office".into(),
                "uplink".into(),
                41,
                Some(IfaceZoneType::Lan),
            ))
            .await
            .unwrap()
            .new;
        child.zone_type = IfaceZoneType::Undefined;
        db.iface_ops().change_zone_cascade(child).await.unwrap();
        db.iface_ops().delete_iface_cascade("office".into()).await.unwrap();
        assert_eq!(links.list().await.unwrap(), vec![wan]);
    }

    #[tokio::test]
    async fn vlan_parent_zone_rules_match_on_create_and_import() {
        use landscape_common::domain::init::InitConfig;
        let child = NetworkIfaceConfig::create_vlan("office".into(), "uplink".into(), 41, None);
        for zone in [IfaceZoneType::Wan, IfaceZoneType::Lan] {
            let db = LandscapeDBServiceProvider::mem_test_db().await;
            let store = db.iface_store();
            store.checked_upsert(trunk(zone.clone())).await.unwrap();
            let allowed = zone == IfaceZoneType::Lan;
            assert_eq!(store.checked_upsert(child.clone()).await.is_ok(), allowed);
            assert_eq!(store.find_by_id(child.name.clone()).await.unwrap().is_some(), allowed);
            for ifaces in
                [vec![child.clone(), trunk(zone.clone())], vec![trunk(zone.clone()), child.clone()]]
            {
                let cfg = InitConfig { ifaces, ..Default::default() };
                assert_eq!(db.truncate_and_fit_from(Some(cfg)).await.is_ok(), allowed);
            }
            assert_eq!(store.list().await.unwrap().len(), if allowed { 2 } else { 1 });
        }
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let mut snapshot = InitConfig {
            ifaces: vec![child, trunk(IfaceZoneType::Undefined)],
            ..Default::default()
        };
        db.truncate_and_fit_from(Some(snapshot.clone())).await.unwrap();
        snapshot.route_wans.push(RouteWanServiceConfig {
            iface_name: "uplink".into(),
            enable: true,
            update_at: 0.0,
        });
        assert!(db.truncate_and_fit_from(Some(snapshot)).await.is_err());
    }

    #[tokio::test]
    async fn standalone_vlan_cannot_have_another_vlan_parent_in_either_order() {
        use landscape_common::domain::init::InitConfig;

        let parent = NetworkIfaceConfig::create_vlan("guest".into(), "eth0".into(), 100, None);
        let child = NetworkIfaceConfig::create_vlan("extra".into(), "guest".into(), 41, None);
        for (first, second) in [(&parent, &child), (&child, &parent)] {
            let db = LandscapeDBServiceProvider::mem_test_db().await;
            let store = db.iface_store();
            store.checked_upsert(first.clone()).await.unwrap();
            assert!(store.checked_upsert(second.clone()).await.is_err());
            let cfg = InitConfig {
                ifaces: vec![first.clone(), second.clone()],
                ..Default::default()
            };
            assert!(
                LandscapeDBServiceProvider::validate_init_config_can_import(cfg).await.is_err()
            );
        }
    }

    #[tokio::test]
    async fn change_zone_cascade_atomically_deletes_services_and_updates_iface() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let lan_network_id = independent_network(&provider).await;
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
            .checked_upsert(DHCPv4ServiceConfig {
                lan_network_id,
                enable: true,
                config: Default::default(),
                update_at: 0.0,
            })
            .await
            .unwrap();
        provider
            .static_route_store()
            .checked_upsert(StaticRouteConfig {
                id: Uuid::new_v4(),
                lan_network_id: Some(lan_network_id),
                enable: true,
                next_hop: "10.0.0.1".parse().unwrap(),
                subnet: "10.1.0.0".parse().unwrap(),
                sub_prefix: 16,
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
        assert!(deleted.wifi.is_some());

        assert!(provider.wan_link_store().list().await.unwrap().is_empty());
        assert!(provider.iface_store().find_by_id("ppp-br0".to_string()).await.unwrap().is_none());
        assert!(provider.route_wan_service_store().list().await.unwrap().is_empty());
        assert_eq!(provider.dhcp_v4_server_store().list().await.unwrap().len(), 1);
        assert_eq!(provider.static_route_store().list().await.unwrap().len(), 1);
        assert!(provider.wifi_service_store().list().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn change_zone_cascade_rolls_back_all_child_deletes_on_iface_conflict() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let lan_network_id = independent_network(&provider).await;
        let iface = provider
            .iface_store()
            .upsert(NetworkIfaceConfig::crate_bridge("br0".to_string(), Some(IfaceZoneType::Lan)))
            .await
            .unwrap()
            .new;
        provider
            .dhcp_v4_server_store()
            .checked_upsert(DHCPv4ServiceConfig {
                lan_network_id,
                enable: true,
                config: Default::default(),
                update_at: 0.0,
            })
            .await
            .unwrap();

        // Stale update_at causes checked_upsert_in_tx to fail with Conflict;
        // LAN services belong to the network even when the device has the same name.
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
            provider.dhcp_v4_server_store().find_by_id(lan_network_id).await.unwrap().is_some(),
            "interface changes must leave network services untouched"
        );
    }

    #[tokio::test]
    async fn delete_iface_cascade_removes_iface_and_attached_services_atomically() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let lan_network_id = independent_network(&provider).await;
        provider
            .iface_store()
            .upsert(NetworkIfaceConfig::crate_bridge("br0".to_string(), Some(IfaceZoneType::Lan)))
            .await
            .unwrap();
        provider
            .static_route_store()
            .checked_upsert(StaticRouteConfig {
                id: Uuid::new_v4(),
                lan_network_id: Some(lan_network_id),
                enable: true,
                next_hop: "10.0.0.1".parse().unwrap(),
                subnet: "10.1.0.0".parse().unwrap(),
                sub_prefix: 16,
                update_at: 0.0,
            })
            .await
            .unwrap();

        let (deleted_iface, _deleted) =
            provider.iface_ops().delete_iface_cascade("br0".to_string()).await.unwrap();

        assert_eq!(deleted_iface.unwrap().name, "br0");
        assert!(provider.iface_store().find_by_id("br0".to_string()).await.unwrap().is_none());
        assert_eq!(provider.static_route_store().list().await.unwrap().len(), 1);
    }
}
