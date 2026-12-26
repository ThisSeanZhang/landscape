use std::collections::{HashMap, HashSet};

use landscape_common::database::error::DbError;
use landscape_common::domain::iface::CreateDevType;
use landscape_common::domain::static_nat::config4::StaticNatMappingV4Config;
use landscape_common::domain::static_nat::error::StaticNatConfigError;
use landscape_common::domain::wan::link::{
    WanLinkConfig, WanLinkConfigError, WanLinkKind, WanLinkRuntimeConfig, WanSessionConfig,
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    QueryFilter, QuerySelect,
};

use super::entity::{WanLinkConfigActiveModel, WanLinkConfigEntity, WanLinkConfigModel};
use crate::DBId;
use crate::dhcp_v4_server::entity as dhcp;
use crate::iface::entity::NetIfaceConfigEntity;
use crate::provider::SnapshotError;
use crate::repository::{TryFromModel, decode_json};
use crate::static_nat_mapping_v4::entity::StaticNatMappingV4ConfigEntity;
use crate::validator::{RepoValidator, reject};

#[derive(Clone)]
pub struct WanLinkRepository {
    db: DatabaseConnection,
}

impl WanLinkRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// Check before detaching a controller or stopping a device. The deletion
    /// transaction checks again to cover concurrent changes to references.
    pub async fn ensure_iface_links_deletable(&self, iface: &str) -> Result<(), DbError> {
        let links = WanLinkConfigEntity::find()
            .filter(super::entity::Column::AttachIfaceName.eq(iface))
            .all(&self.db)
            .await
            .map_err(DbError::database)?;
        for row in links {
            check_references(&self.db, &WanLinkConfig::try_from_model(row)?).await?;
        }
        Ok(())
    }
}

async fn check_references(db: &impl ConnectionTrait, link: &WanLinkConfig) -> Result<(), DbError> {
    use crate::ddns::entity::DdnsJobEntity;
    use crate::flow_rule::entity::FlowConfigEntity;
    use crate::static_nat_mapping_v4::entity as nat4;
    use crate::static_nat_mapping_v6::entity as nat6;
    use landscape_common::domain::ddns::{DdnsJob, DdnsSource};
    use landscape_common::domain::flow::{FlowTarget, config::FlowConfig};

    // Disabled rules still reference the UUID and must remain editable.
    let mut references = crate::lan_network::repository::pd_parent_references(db, link.id).await?;
    for row in FlowConfigEntity::find().all(db).await.map_err(DbError::database)? {
        let flow = FlowConfig::try_from_model(row)?;
        if flow.flow_targets.iter().any(|entry| {
            matches!(entry.target, FlowTarget::Interface { link_id, .. } if link_id == link.id)
        }) {
            references.push(format!("Flow #{} {}", flow.flow_id, flow.name));
        }
    }
    for row in DdnsJobEntity::find().all(db).await.map_err(DbError::database)? {
        let job = DdnsJob::try_from_model(row)?;
        if job.sources.iter().any(|source| match source {
            DdnsSource::LocalWan { link_id, .. } => *link_id == link.id,
            DdnsSource::EnrolledDevice { wan_pd_link_id, .. } => *wan_pd_link_id == link.id,
        }) {
            references.push(format!("DDNS {}", job.name));
        }
    }
    for row in nat4::Entity::find()
        .filter(nat4::Column::WanLinkId.eq(link.id))
        .all(db)
        .await
        .map_err(DbError::database)?
    {
        references.push(format!(
            "NAT IPv4 {}",
            row.name.filter(|s| !s.is_empty()).unwrap_or_else(|| row.id.to_string())
        ));
    }
    for row in nat6::Entity::find()
        .filter(nat6::Column::WanLinkId.eq(link.id))
        .all(db)
        .await
        .map_err(DbError::database)?
    {
        references.push(format!(
            "NAT IPv6 {}",
            row.name.filter(|s| !s.is_empty()).unwrap_or_else(|| row.id.to_string())
        ));
    }
    if !references.is_empty() {
        return Err(reject(WanLinkConfigError::InUse {
            link: if link.name.is_empty() {
                link.section_iface_name().to_owned()
            } else {
                link.name.clone()
            },
            references: references.join(", "),
        }));
    }
    Ok(())
}

/// Maps every stored link's uuid to its net iface name (see
/// [`WanLinkConfig::section_iface_name`]); callers resolve references
/// strictly through [`resolve_wan_link_name`].
pub(crate) async fn net_iface_map<C: ConnectionTrait>(
    db: &C,
) -> Result<HashMap<DBId, String>, DbError> {
    let links: Vec<WanLinkConfig> = WanLinkConfigEntity::find()
        .all(db)
        .await
        .map_err(DbError::database)?
        .into_iter()
        .map(WanLinkConfig::try_from_model)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(links.into_iter().map(|link| (link.id, link.section_iface_name().to_string())).collect())
}

/// Strict wan-link reference resolution: the link must exist, otherwise
/// [`WanLinkConfigError::UnknownReference`] (healing already happened in the
/// migration). Returns the net iface name to mirror back.
pub(crate) fn resolve_wan_link_name<'a>(
    map: &'a HashMap<DBId, String>,
    link_id: DBId,
    _ref_desc: &str,
) -> Result<&'a str, DbError> {
    map.get(&link_id)
        .map(String::as_str)
        .ok_or_else(|| reject(WanLinkConfigError::UnknownReference { link_id }))
}

/// Optional-binding variant for the static NAT mappings: resolves
/// `wan_link_id` and dual-writes the `wan_iface_name` mirror;
/// `None` = unbound and clears the mirror.
pub(crate) async fn resolve_wan_link_binding<C: ConnectionTrait>(
    db: &C,
    wan_link_id: &mut Option<DBId>,
    wan_iface_name: &mut Option<String>,
) -> Result<(), DbError> {
    match *wan_link_id {
        None => {
            if wan_iface_name.is_some() {
                *wan_iface_name = None;
            }
            Ok(())
        }
        Some(link_id) => {
            let links = net_iface_map(db).await?;
            let iface = resolve_wan_link_name(&links, link_id, "static NAT mapping WAN binding")?;
            if wan_iface_name.as_deref() != Some(iface) {
                *wan_iface_name = Some(iface.to_string());
            }
            Ok(())
        }
    }
}

crate::impl_repository!(
    WanLinkRepository,
    WanLinkConfigModel,
    WanLinkConfigEntity,
    WanLinkConfigActiveModel,
    WanLinkConfig,
    DBId
);

pub(crate) async fn sessions(txn: &DatabaseTransaction) -> Result<Vec<WanSessionConfig>, DbError> {
    WanLinkConfigEntity::find()
        .select_only()
        .column(super::entity::Column::Session)
        .into_tuple::<crate::DBJson>()
        .all(txn)
        .await
        .map_err(DbError::database)?
        .into_iter()
        .map(|json| decode_json(json, "session"))
        .collect()
}

fn check_carrier_pair(a: &WanLinkConfig, b: &WanLinkConfig) -> Result<(), DbError> {
    use WanLinkKind::{Ethernet, Pppd, PppoeNative};

    // Either side can be the newly added link. Snapshot order is arbitrary.
    for (owner, other) in [(a, b), (b, a)] {
        if let Pppd { ppp_iface_name, .. } = &owner.session.kind {
            if ppp_iface_name == &other.attach_iface_name {
                return Err(reject(WanLinkConfigError::AttachIfaceIsPppDevice {
                    iface_name: ppp_iface_name.clone(),
                }));
            }
            if matches!(&other.session.kind, Pppd { ppp_iface_name: name, .. } if name == ppp_iface_name)
            {
                return Err(reject(WanLinkConfigError::PppIfaceInUse {
                    ppp_iface_name: ppp_iface_name.clone(),
                }));
            }
        }
    }

    if a.attach_iface_name != b.attach_iface_name {
        return Ok(());
    }
    match (&a.session.kind, &b.session.kind) {
        (Pppd { .. }, PppoeNative { .. }) | (PppoeNative { .. }, Pppd { .. }) => {
            Err(reject(WanLinkConfigError::PppoeModeConflict {
                iface_name: a.attach_iface_name.clone(),
            }))
        }
        (Pppd { .. }, _) | (_, Pppd { .. }) => Ok(()),
        // Discovery is per chain and established sessions dispatch by VLAN and SID.
        (PppoeNative { .. }, PppoeNative { .. }) => Ok(()),
        (Ethernet, Ethernet) if a.vlan.ingress_vids() != b.vlan.ingress_vids() => Ok(()),
        _ => Err(reject(WanLinkConfigError::DuplicateEthernetLink {
            iface_name: a.attach_iface_name.clone(),
        })),
    }
}

pub(crate) fn validate_carrier_bindings(
    links: &[WanLinkConfig],
    vlan_ifaces: &HashSet<&str>,
) -> Result<(), SnapshotError> {
    for (i, link) in links.iter().enumerate() {
        let at = |e| SnapshotError::item("wan_links", i, e);
        link.validate_vlan_carrier(vlan_ifaces.contains(link.attach_iface_name.as_str()))
            .map_err(reject)
            .map_err(at)?;
        for other in &links[..i] {
            check_carrier_pair(link, other).map_err(at)?;
        }
    }
    Ok(())
}

#[async_trait::async_trait]
impl RepoValidator<WanLinkConfig> for WanLinkRepository {
    fn missing(&self, config: &WanLinkConfig) -> DbError {
        reject(WanLinkConfigError::NotFound(config.id))
    }

    async fn check_zone(
        &self,
        txn: &DatabaseTransaction,
        config: &WanLinkConfig,
    ) -> Result<(), DbError> {
        let iface = crate::validator::check_managed_zone(txn, config).await?;
        config
            .validate_vlan_carrier(matches!(iface.create_dev_type, CreateDevType::Vlan { .. }))
            .map_err(reject)
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &WanLinkConfig,
    ) -> Result<(), DbError> {
        crate::portal_profile::repository::validate_binding(txn, &config.portal).await?;
        if let Some(ip) = config.session.active_static_ipv4()
            && dhcp::Entity::find()
                .filter(dhcp::Column::Enable.eq(true))
                .filter(dhcp::Column::ServerIpAddr.eq(ip.to_string()))
                .one(txn)
                .await
                .map_err(DbError::database)?
                .is_some()
        {
            return Err(reject(WanLinkConfigError::LanAddressConflict { ip }));
        }
        Ok(())
    }

    /// Cross-link rules (same-table old rows + the iface table) and
    /// `link_chain_id` normalization inside the write transaction.
    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut WanLinkConfig,
    ) -> Result<(), DbError> {
        for vid in config.vlan.ingress_vids().into_iter().flatten() {
            crate::lan_network::repository::check_lan_vid(txn, vid, None).await?;
        }
        let all_links: Vec<WanLinkConfig> = WanLinkConfigEntity::find()
            .all(txn)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(WanLinkConfig::try_from_model)
            .collect::<Result<Vec<_>, _>>()?;
        let mut existing_self: Option<WanLinkConfig> = None;
        let mut others = Vec::with_capacity(all_links.len());
        for link in all_links {
            if link.id == config.id {
                existing_self = Some(link);
            } else {
                others.push(link);
            }
        }

        // Preserve stored chain_id on update; reset to 0 on insert so
        // `before_save` allocates a fresh slot (retrying via `txn_retry_loop!`
        // on concurrent unique-index clash).
        config.link_chain_id = existing_self.as_ref().map_or(0, |old| old.link_chain_id);

        for link in &others {
            check_carrier_pair(config, link)?;
        }

        // A new ppp device must not collide with a managed iface row. An
        // unchanged ppp_iface_name is skipped: the row belongs to the link's
        // own ppp device (the store keeps an iface config row for it).
        if let WanLinkKind::Pppd { ppp_iface_name, .. } = &config.session.kind {
            crate::lan_network::repository::check_iface_release(txn, ppp_iface_name, false).await?;
            let unchanged_name = existing_self.as_ref().is_some_and(|old| {
                matches!(&old.session.kind, WanLinkKind::Pppd { ppp_iface_name: n, .. } if n == ppp_iface_name)
            });
            let existing_pppd = others.iter().any(|link| {
                matches!(&link.session.kind, WanLinkKind::Pppd { ppp_iface_name: n, .. } if n == ppp_iface_name)
            });
            let managed_iface_exists = NetIfaceConfigEntity::find_by_id(ppp_iface_name.clone())
                .one(txn)
                .await
                .map_err(DbError::database)?
                .is_some();
            if !existing_pppd && !unchanged_name && managed_iface_exists {
                return Err(reject(WanLinkConfigError::PppIfaceConflictsWithExisting {
                    ppp_iface_name: ppp_iface_name.clone(),
                }));
            }
        }

        // Dynamic NAT ranges (None → runtime defaults) must not cover an
        // enabled static mapping's wan_port.
        if config.nat.enable {
            let nat = WanLinkRuntimeConfig::from_config(config).nat;
            let mappings = StaticNatMappingV4ConfigEntity::find()
                .all(txn)
                .await
                .map_err(DbError::database)?
                .into_iter()
                .map(StaticNatMappingV4Config::try_from_model)
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .filter(|mapping| mapping.enable)
                .collect::<Vec<_>>();
            for (proto, range) in [(6u8, &nat.tcp_range), (17u8, &nat.udp_range)] {
                for mapping in &mappings {
                    if !mapping.l4_protocols.contains(&proto) {
                        continue;
                    }
                    for pair in &mapping.mapping_pair_ports {
                        if pair.wan_port >= range.start && pair.wan_port <= range.end {
                            return Err(reject(StaticNatConfigError::PortInDynamicRange {
                                mapping_id: mapping.id,
                                port: pair.wan_port,
                                protocol: proto,
                                start: range.start,
                                end: range.end,
                            }));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn before_delete(
        &self,
        txn: &DatabaseTransaction,
        old: &WanLinkConfig,
    ) -> Result<(), DbError> {
        check_references(txn, old).await?;
        if let WanLinkKind::Pppd { ppp_iface_name, .. } = &old.session.kind {
            NetIfaceConfigEntity::delete_by_id(ppp_iface_name.clone())
                .exec(txn)
                .await
                .map_err(DbError::database)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::ServiceConfigError;
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::iface::{
        CreateDevType, IfaceZoneType, NetworkIfaceConfig, WifiMode,
    };
    use landscape_common::domain::static_nat::config::StaticMapPair;
    use landscape_common::domain::static_nat::config4::{
        StaticNatMappingV4Config, StaticNatV4Target,
    };
    use landscape_common::domain::wan::link::{
        WanLinkConfig, WanLinkConfigError, WanLinkKind, WanLinkNatConfig,
    };
    use sea_orm::prelude::Uuid;
    use sea_orm::{ConnectionTrait, Database, DbErr};

    use crate::provider::LandscapeDBServiceProvider;

    fn iface(name: &str, zone: IfaceZoneType) -> NetworkIfaceConfig {
        NetworkIfaceConfig {
            name: name.to_string(),
            lifecycle: landscape_common::domain::iface::IfaceLifecycle::External,
            create_dev_type: CreateDevType::NoNeedToCreate,
            controller_name: None,
            zone_type: zone,
            enable_in_boot: true,
            wifi_mode: WifiMode::default(),
            xps_rps: None,
            update_at: 0.0,
        }
    }

    fn pppd(ppp: &str) -> WanLinkKind {
        WanLinkKind::Pppd {
            ppp_iface_name: ppp.to_string(),
            peer_id: "peer".to_string(),
            password: "pass".to_string(),
            ac: None,
            plugin: Default::default(),
        }
    }

    fn link(id: Uuid, attach: &str, kind: WanLinkKind) -> WanLinkConfig {
        WanLinkConfig {
            id,
            name: String::new(),
            attach_iface_name: attach.to_string(),
            link_chain_id: 0,
            session: landscape_common::domain::wan::link::WanSessionConfig {
                kind,
                v4: Default::default(),
                pd: Default::default(),
            },
            vlan: Default::default(),
            nat: Default::default(),
            firewall: Default::default(),
            mss: Default::default(),
            health_check: Default::default(),
            portal: Default::default(),
            update_at: 0.0,
        }
    }

    fn nat_link(
        id: Uuid,
        nat_enable: bool,
        tcp_range: Option<(u16, u16)>,
        udp_range: Option<(u16, u16)>,
    ) -> WanLinkConfig {
        let mut config = link(id, "eth0", WanLinkKind::Ethernet);
        config.nat = WanLinkNatConfig {
            enable: nat_enable,
            tcp_range: tcp_range.map(|(start, end)| start..end),
            udp_range: udp_range.map(|(start, end)| start..end),
            icmp_in_range: None,
        };
        config
    }

    async fn insert_enabled_mapping(
        provider: &LandscapeDBServiceProvider,
        wan_port: u16,
        proto: u8,
    ) {
        provider
            .static_nat_mapping_v4_store()
            .upsert_unchecked(StaticNatMappingV4Config {
                id: Uuid::new_v4(),
                name: None,
                enable: true,
                remark: String::new(),
                wan_link_id: None,
                wan_iface_name: None,
                mapping_pair_ports: vec![StaticMapPair { wan_port, lan_port: 80 }],
                lan_target: Some(StaticNatV4Target::address(std::net::Ipv4Addr::new(
                    192, 168, 1, 100,
                ))),
                l4_protocols: vec![proto],
                update_at: 0.0,
            })
            .await
            .unwrap();
    }

    async fn setup() -> LandscapeDBServiceProvider {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.iface_store().upsert_unchecked(iface("eth0", IfaceZoneType::Wan)).await.unwrap();
        provider.iface_store().upsert_unchecked(iface("eth1", IfaceZoneType::Wan)).await.unwrap();
        provider
    }

    use landscape_common::domain::wan::link::{PortalProfile, PortalProfileConfig};
    use landscape_common::error::LdApiErrorInfo;
    use serde_json::json;

    fn portal_profile() -> PortalProfile {
        serde_json::from_value(json!({
            "name": " Shared ",
            "config": {
                "t": "http",
                "probe": {
                    "request":{"method":"GET","url":"http://probe.test/"},
                    "online":{"t":"status","code":204},
                    "login_required":{"t":"status","code":302}
                },
                "login":[{"name":"login","request":{"method":"POST","url":"https://portal.test/login"}}]
            }
        }))
        .unwrap()
    }

    fn assert_conflict(error: DbError, id: &str) {
        assert_eq!(error.http_status_code(), 409);
        assert_eq!(error.error_id(), id);
    }

    #[tokio::test]
    async fn portal_workflow_requires_the_confirmed_set_of_link_ids() {
        let provider = setup().await;
        let profiles = provider.portal_profile_store();
        let links = provider.wan_link_store();
        let mut profile = profiles.insert(portal_profile()).await.unwrap().new;
        let mut first = link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet);
        first.portal.profile_id = Some(profile.id);
        first.portal.enable = true;
        let first = links.insert(first).await.unwrap().new;
        profile.expected_linked_wan_ids = Some(vec![first.id]);
        let PortalProfileConfig::Http { login, .. } = &mut profile.config else { unreachable!() };
        login[0].request.url = "https://portal.test/new".into();

        // A second (disabled) link appeared after opening the confirmation dialog.
        let mut second = link(Uuid::new_v4(), "eth1", WanLinkKind::Ethernet);
        second.portal.profile_id = Some(profile.id);
        let second = links.insert(second).await.unwrap().new;
        assert_conflict(
            profiles.update(profile.clone()).await.unwrap_err(),
            "wan_link.portal.bindings_changed",
        );
        let stored = profiles.find_by_id(profile.id).await.unwrap().unwrap();
        assert_ne!(stored.config, profile.config);
        profile.expected_linked_wan_ids = Some(vec![second.id, first.id, second.id]);
        let mut saved = profiles.update(profile).await.unwrap().new;
        assert_eq!(saved.expected_linked_wan_ids, None);
        assert!(serde_json::to_value(&saved).unwrap().get("expected_linked_wan_ids").is_none());
        saved.name = "Renamed".into();
        saved.expected_linked_wan_ids = Some(vec![]);
        profiles.update(saved).await.unwrap();
    }

    #[tokio::test]
    async fn portal_rollback_requires_the_created_version_and_no_references() {
        let provider = setup().await;
        let profiles = provider.portal_profile_store();
        let mut profile = profiles.insert(portal_profile()).await.unwrap().new;
        let created = profile.update_at;
        profile.name = "Edited".into();
        let saved = profiles.update(profile).await.unwrap().new;
        assert_conflict(
            profiles.delete_if_version(saved.id, created).await.unwrap_err(),
            "wan_link.portal.profile_version_conflict",
        );
        assert_eq!(profiles.find_by_id(saved.id).await.unwrap().unwrap(), saved);

        let links = provider.wan_link_store();
        let mut linked = link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet);
        linked.portal.profile_id = Some(saved.id);
        let linked = links.insert(linked).await.unwrap().new;
        assert_conflict(
            profiles.delete_if_version(saved.id, saved.update_at).await.unwrap_err(),
            "wan_link.portal_profile_in_use",
        );
        links.delete_and_get(linked.id).await.unwrap();
        assert_eq!(profiles.delete_if_version(saved.id, saved.update_at).await.unwrap(), saved);
        assert!(profiles.find_by_id(saved.id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn portal_profiles_are_shared_validated_and_protected_until_detached() {
        use landscape_common::domain::init::InitConfig;

        let provider = setup().await;
        let profiles = provider.portal_profile_store();
        let links = provider.wan_link_store();
        let mut first = link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet);
        first.portal.enable = true;
        assert!(links.insert(first.clone()).await.is_err());
        let profile = portal_profile();
        first.portal.profile_id = Some(profile.id);
        assert!(matches!(
            links.insert(first.clone()).await,
            Err(DbError::Validation(ServiceConfigError::WanLink(
                WanLinkConfigError::PortalProfileNotFound { .. }
            )))
        ));
        let profile = profiles.insert(profile).await.unwrap().new;
        assert_eq!(profile.name, "Shared");
        let mut duplicate = profile.clone();
        duplicate.id = Uuid::new_v4();
        assert!(profiles.insert(duplicate).await.is_err());

        first.portal.expected_profile_update_at = Some(profile.update_at - 1.0);
        assert_conflict(
            links.insert(first.clone()).await.unwrap_err(),
            "wan_link.portal.profile_version_conflict",
        );
        first.portal.expected_profile_update_at = Some(profile.update_at);
        let mut first = links.insert(first).await.unwrap().new;
        assert_eq!(first.portal.expected_profile_update_at, None);
        let mut second = link(Uuid::new_v4(), "eth1", WanLinkKind::Ethernet);
        second.portal.profile_id = Some(profile.id);
        let mut second = links.insert(second).await.unwrap().new;
        let mut needs_password = profile.clone();
        let PortalProfileConfig::Http { login, .. } = &mut needs_password.config else {
            unreachable!()
        };
        login[0].request.headers.insert("x-key".into(), "${password}".into());
        assert!(profiles.update(needs_password.clone()).await.is_err());
        first.portal.credentials.password = Some("one".into());
        first = links.update(first).await.unwrap().new;
        let saved = profiles.update(needs_password).await.unwrap().new;
        let mut stale = first.clone();
        stale.portal.expected_profile_update_at = Some(profile.update_at);
        stale.portal.credentials.password = Some("changed".into());
        assert_conflict(
            links.update(stale.clone()).await.unwrap_err(),
            "wan_link.portal.profile_version_conflict",
        );
        stale.portal.expected_profile_update_at = Some(saved.update_at);
        stale.update_at -= 1.0;
        assert_conflict(links.update(stale).await.unwrap_err(), "config.conflict");
        assert!(profiles.update(profile).await.is_err(), "stale profile");
        assert_eq!(profiles.find_by_id(saved.id).await.unwrap().unwrap(), saved);
        second.portal.enable = true;
        assert!(links.update(second.clone()).await.is_err());
        second.portal.credentials.password = Some("two".into());
        second = links.update(second).await.unwrap().new;

        let (portal_profiles, wan_links) = provider.wan_portal_snapshot().await.unwrap();
        assert!(wan_links.iter().all(|link| link.portal.expected_profile_update_at.is_none()));
        let mut snapshot = InitConfig {
            ifaces: provider.iface_store().list().await.unwrap(),
            portal_profiles,
            wan_links,
            ..Default::default()
        };
        let restored = LandscapeDBServiceProvider::mem_test_db().await;
        restored.truncate_and_fit_from(Some(snapshot.clone())).await.unwrap();
        assert_eq!(restored.portal_profile_store().list().await.unwrap(), vec![saved.clone()]);
        assert_eq!(restored.wan_link_store().list().await.unwrap().len(), 2);
        snapshot.portal_profiles.clear();
        assert!(restored.truncate_and_fit_from(Some(snapshot)).await.is_err());
        assert_eq!(restored.portal_profile_store().list().await.unwrap().len(), 1);

        first.portal = Default::default();
        links.update(first).await.unwrap();
        second.portal.enable = false;
        second = links.update(second).await.unwrap().new;
        assert!(matches!(
            profiles.delete_and_get(saved.id).await,
            Err(DbError::Validation(ServiceConfigError::WanLink(
                WanLinkConfigError::PortalProfileInUse { .. }
            )))
        ));
        second.portal.profile_id = None;
        links.update(second).await.unwrap();
        assert!(profiles.delete_and_get(saved.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn second_ethernet_class_link_on_same_iface_rejected() {
        let provider = setup().await;
        let repo = provider.wan_link_store();
        repo.upsert_unchecked(link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet)).await.unwrap();

        let result = repo.insert(link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet)).await;
        assert!(result.is_err(), "two ethernet-class links on one attach iface");
    }

    #[tokio::test]
    async fn pppd_stacks_alongside_ethernet_link() {
        let provider = setup().await;
        let repo = provider.wan_link_store();
        repo.upsert_unchecked(link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet)).await.unwrap();

        let result = repo.insert(link(Uuid::new_v4(), "eth0", pppd("ppp0"))).await;
        assert!(result.is_ok(), "PPPD may stack alongside an ethernet-class link");
    }

    fn native_pppoe() -> WanLinkKind {
        WanLinkKind::PppoeNative {
            username: "u".to_string(),
            password: "p".to_string(),
            requested_mru: 1480,
            ac_name: None,
            lcp_echo_interval: None,
            redial_backoff_base_secs: None,
        }
    }

    #[tokio::test]
    async fn vlan_carriers_only_accept_direct_wan_links_on_create_and_update() {
        use landscape_common::domain::wan::link::WanLinkVlanConfig::{QinQ, Single};

        for kind in [WanLinkKind::Ethernet, native_pppoe(), pppd("ppp0")] {
            let provider = setup().await;
            // The VLAN device has a custom name. Its type determines the rule.
            let vlan = NetworkIfaceConfig::create_vlan(
                "guest".into(),
                "trunk".into(),
                100,
                Some(IfaceZoneType::Wan),
            );
            provider.iface_store().insert(vlan).await.unwrap();
            let repo = provider.wan_link_store();
            let direct = link(Uuid::new_v4(), "guest", kind);
            let single = Single { vid: 41, pcp: 3 };
            let qinq = QinQ {
                outer_tpid: 0x88a8,
                s_vid: 80,
                s_pcp: 0,
                c_vid: 41,
                c_pcp: 0,
            };
            for tags in [single, qinq] {
                let mut nested = direct.clone();
                nested.vlan = tags;
                assert!(matches!(
                    repo.insert(nested).await,
                    Err(DbError::Validation(ServiceConfigError::WanLink(
                        WanLinkConfigError::NestedVlan { .. }
                            | WanLinkConfigError::VlanUnsupportedForPppd
                    )))
                ));
            }
            let saved = repo.insert(direct).await.unwrap().new;
            for tags in [single, qinq] {
                let mut update = saved.clone();
                update.vlan = tags;
                assert!(repo.update(update).await.is_err());
            }
            assert_eq!(repo.find_by_id(saved.id).await.unwrap().unwrap(), saved);
        }
    }

    #[tokio::test]
    async fn importing_wan_links_checks_the_attached_device_type() {
        use landscape_common::domain::init::InitConfig;
        use landscape_common::domain::wan::link::WanLinkVlanConfig::Single;

        let mut config = InitConfig {
            ifaces: vec![
                iface("trunk", IfaceZoneType::Undefined),
                NetworkIfaceConfig::create_vlan(
                    "guest".into(),
                    "trunk".into(),
                    100,
                    Some(IfaceZoneType::Wan),
                ),
            ],
            wan_links: vec![link(Uuid::new_v4(), "guest", WanLinkKind::Ethernet)],
            ..Default::default()
        };
        config.wan_links[0].link_chain_id = 1;
        LandscapeDBServiceProvider::validate_init_config_can_import(config.clone()).await.unwrap();
        config.wan_links[0].vlan = Single { vid: 41, pcp: 0 };
        assert!(matches!(
            LandscapeDBServiceProvider::validate_init_config_can_import(config).await,
            Err(DbError::Validation(ServiceConfigError::WanLink(
                WanLinkConfigError::NestedVlan { .. }
            )))
        ));
    }

    #[tokio::test]
    async fn native_pppoe_rejects_ethernet_and_pppd_on_the_same_carrier() {
        use landscape_common::domain::wan::link::WanLinkVlanConfig::Single;
        let provider = setup().await;
        let repo = provider.wan_link_store();
        let mut native = link(Uuid::new_v4(), "eth0", native_pppoe());
        native.vlan = Single { vid: 41, pcp: 0 };
        repo.insert(native).await.unwrap();
        let mut other = link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet);
        other.vlan = Single { vid: 42, pcp: 0 };
        assert!(matches!(
            repo.insert(other).await,
            Err(DbError::Validation(ServiceConfigError::WanLink(
                WanLinkConfigError::DuplicateEthernetLink { .. }
            )))
        ));
        for (iface, kind) in [("eth0", pppd("ppp0")), ("eth1", native_pppoe())] {
            if iface == "eth1" {
                repo.insert(link(Uuid::new_v4(), iface, pppd("ppp1"))).await.unwrap();
            }
            assert!(matches!(
                repo.insert(link(Uuid::new_v4(), iface, kind)).await,
                Err(DbError::Validation(ServiceConfigError::WanLink(
                    WanLinkConfigError::PppoeModeConflict { .. }
                )))
            ));
        }
    }

    #[tokio::test]
    async fn native_pppoe_sessions_can_share_a_carrier_and_vlan() {
        use landscape_common::domain::init::InitConfig;
        use landscape_common::domain::wan::link::{WanLinkV4Model, WanLinkVlanConfig};
        let provider = setup().await;
        let repo = provider.wan_link_store();
        let mut links = Vec::new();
        let mut chains = std::collections::HashSet::new();
        for vid in [None, None, Some(41), Some(41), Some(42)] {
            let mut config = link(Uuid::new_v4(), "eth0", native_pppoe());
            if let Some(vid) = vid {
                config.vlan = WanLinkVlanConfig::Single { vid, pcp: 0 };
            }
            config.session.v4.enable = true;
            config.session.v4.model = WanLinkV4Model::Ipcp { default_router: false };
            let saved = repo.insert(config).await.unwrap().new;
            assert_ne!(saved.link_chain_id, 0);
            assert!(chains.insert(saved.link_chain_id));
            links.push(saved);
        }
        let mut update = links[0].clone();
        update.link_chain_id = links[1].link_chain_id;
        let saved = repo.update(update).await.unwrap().new;
        assert_eq!(saved.link_chain_id, links[0].link_chain_id);
        LandscapeDBServiceProvider::validate_init_config_can_import(InitConfig {
            ifaces: vec![iface("eth0", IfaceZoneType::Wan)],
            wan_links: links,
            ..Default::default()
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn duplicate_ppp_iface_name_rejected() {
        let provider = setup().await;
        let repo = provider.wan_link_store();
        repo.upsert_unchecked(link(Uuid::new_v4(), "eth0", pppd("ppp0"))).await.unwrap();

        let result = repo.insert(link(Uuid::new_v4(), "eth1", pppd("ppp0"))).await;
        assert!(result.is_err(), "ppp iface names must be unique across links");
    }

    #[tokio::test]
    async fn lan_vid_cannot_overlap_either_wan_qinq_tag() {
        use landscape_common::domain::lan::network::{
            LanNetworkConfig, error::LanNetworkConfigError,
        };
        use landscape_common::domain::wan::link::WanLinkVlanConfig;

        let provider = setup().await;
        let networks = provider.lan_network_store();
        let mut wan = link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet);
        wan.vlan = WanLinkVlanConfig::QinQ {
            outer_tpid: 0x88a8,
            s_vid: 80,
            c_vid: 90,
            s_pcp: 0,
            c_pcp: 0,
        };
        let mut wan = provider.wan_link_store().insert(wan).await.unwrap().new;
        let network = |vid: u16| -> LanNetworkConfig {
            serde_json::from_value(serde_json::json!({"mode":{"t":"vlan_filtering","vid":vid}}))
                .unwrap()
        };
        for vid in [80, 90] {
            assert!(matches!(
                networks.insert(network(vid)).await,
                Err(DbError::Validation(ServiceConfigError::LanNetwork(
                    LanNetworkConfigError::VidInUse { .. }
                )))
            ));
        }
        networks.insert(network(100)).await.unwrap();
        wan.vlan = WanLinkVlanConfig::Single { vid: 100, pcp: 0 };
        assert!(matches!(
            provider.wan_link_store().update(wan).await,
            Err(DbError::Validation(ServiceConfigError::LanNetwork(
                LanNetworkConfigError::VidInUse { vid: 100, .. }
            )))
        ));
    }

    #[tokio::test]
    async fn carrier_is_shared_only_across_distinct_ingress_tags() {
        use landscape_common::domain::wan::link::WanLinkVlanConfig::{
            None as Untagged, QinQ, Single,
        };
        let provider = setup().await;
        let repo = provider.wan_link_store();
        let tagged = |vlan| {
            let mut config = link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet);
            config.vlan = vlan;
            config
        };
        let qinq = |s_vid, c_vid| QinQ {
            outer_tpid: 0x88a8,
            s_vid,
            s_pcp: 0,
            c_vid,
            c_pcp: 0,
        };
        for vlan in [Untagged, Single { vid: 41, pcp: 0 }, Single { vid: 42, pcp: 0 }] {
            repo.insert(tagged(vlan)).await.unwrap();
        }
        for vlan in [qinq(41, 42), qinq(41, 43), qinq(42, 41)] {
            repo.insert(tagged(vlan)).await.unwrap();
        }
        for vlan in [
            Single { vid: 41, pcp: 7 },
            qinq(41, 42),
            QinQ {
                outer_tpid: 0x8100,
                s_vid: 41,
                s_pcp: 4,
                c_vid: 42,
                c_pcp: 3,
            },
        ] {
            assert!(matches!(
                repo.insert(tagged(vlan)).await,
                Err(DbError::Validation(ServiceConfigError::WanLink(
                    WanLinkConfigError::DuplicateEthernetLink { .. }
                )))
            ));
        }
        let saved = repo.list().await.unwrap();
        let mut changed = saved.iter().find(|l| l.vlan == qinq(42, 41)).unwrap().clone();
        changed.vlan = qinq(41, 42);
        assert!(repo.update(changed.clone()).await.is_err());
        assert_eq!(repo.find_by_id(changed.id).await.unwrap().unwrap().vlan, qinq(42, 41));
        changed.vlan = qinq(41, 44);
        let updated = repo.update(changed.clone()).await.unwrap().new;
        assert_eq!(updated.link_chain_id, changed.link_chain_id);
        assert_eq!(repo.list().await.unwrap().len(), 6);
        let mut snapshot = landscape_common::domain::init::InitConfig {
            ifaces: vec![iface("eth0", IfaceZoneType::Wan)],
            wan_links: saved,
            ..Default::default()
        };
        provider.truncate_and_fit_from(Some(snapshot.clone())).await.unwrap();
        snapshot.wan_links.push(tagged(Single { vid: 42, pcp: 5 }));
        assert!(provider.truncate_and_fit_from(Some(snapshot)).await.is_err());
        assert_eq!(repo.list().await.unwrap().len(), 6);
    }

    #[tokio::test]
    async fn attach_iface_equal_to_foreign_ppp_device_rejected() {
        let provider = setup().await;
        let repo = provider.wan_link_store();
        repo.upsert_unchecked(link(Uuid::new_v4(), "eth0", pppd("ppp0"))).await.unwrap();
        // Register the ppp device as a managed WAN iface so the zone check
        // passes and the cross-link rule is what rejects the write.
        provider.iface_store().upsert_unchecked(iface("ppp0", IfaceZoneType::Wan)).await.unwrap();

        let result = repo.insert(link(Uuid::new_v4(), "ppp0", WanLinkKind::Ethernet)).await;
        assert!(result.is_err(), "attach iface must not be another link's ppp device");
    }

    #[tokio::test]
    async fn non_wan_attach_iface_rejected_with_zone_mismatch() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider.iface_store().upsert_unchecked(iface("br0", IfaceZoneType::Lan)).await.unwrap();

        let err = match provider
            .wan_link_store()
            .insert(link(Uuid::new_v4(), "br0", WanLinkKind::Ethernet))
            .await
        {
            Err(err) => err,
            Ok(change) => panic!("links only live on WAN ifaces, got {change:?}"),
        };
        assert!(
            matches!(
                err,
                DbError::Validation(ServiceConfigError::Iface(
                    landscape_common::domain::iface::IfaceConfigError::ZoneMismatch {
                        service_name: landscape_common::domain::iface::zone::ServiceKind::WanLink,
                        ..
                    }
                ))
            ),
            "expected iface.zone_mismatch, got {err:?}"
        );
    }

    #[tokio::test]
    async fn ppp_name_conflicting_with_managed_iface_rejected_on_create() {
        let provider = setup().await;
        provider
            .iface_store()
            .upsert_unchecked(iface("ppp0", IfaceZoneType::Undefined))
            .await
            .unwrap();

        let result =
            provider.wan_link_store().insert(link(Uuid::new_v4(), "eth0", pppd("ppp0"))).await;
        assert!(result.is_err(), "a new ppp device must not collide with a managed iface row");
    }

    /// Regression: updating a running PPPD link (whose ppp device has an
    /// iface-config row) with an unchanged ppp_iface_name must pass; the
    /// row belongs to the link's own ppp device.
    #[tokio::test]
    async fn unchanged_ppp_name_allows_update_despite_managed_row() {
        let provider = setup().await;
        let repo = provider.wan_link_store();
        let id = Uuid::new_v4();
        repo.upsert_unchecked(link(id, "eth0", pppd("ppp0"))).await.unwrap();

        // The link's own ppp device got managed (iface config row exists).
        provider.iface_store().upsert_unchecked(iface("ppp0", IfaceZoneType::Wan)).await.unwrap();

        // Echo back the stored update_at like a real client, change a field.
        let mut old = repo.find_by_id(id).await.unwrap().unwrap();
        old.name = "renamed".to_string();
        let result = repo.update(old).await;
        assert!(result.is_ok(), "unchanged ppp_iface_name is the link's own device");

        // Renaming onto a managed name is still rejected.
        let mut old = repo.find_by_id(id).await.unwrap().unwrap();
        old.session.kind = pppd("eth1");
        let result = repo.update(old).await;
        assert!(result.is_err(), "a renamed ppp device colliding with a managed iface is rejected");
    }

    #[tokio::test]
    async fn nat_link_rejected_when_range_covers_enabled_mapping() {
        use landscape_common::domain::static_nat::error::StaticNatConfigError;

        let provider = setup().await;
        insert_enabled_mapping(&provider, 40000, 6).await;

        let result = provider
            .wan_link_store()
            .insert(nat_link(Uuid::new_v4(), true, Some((32768, 65535)), None))
            .await;
        assert!(matches!(
            result,
            Err(DbError::Validation(ServiceConfigError::StaticNat(
                StaticNatConfigError::PortInDynamicRange {
                    port: 40000,
                    protocol: 6,
                    start: 32768,
                    end: 65535,
                    ..
                }
            )))
        ));
    }

    #[tokio::test]
    async fn nat_disabled_link_skips_mapping_overlap_check() {
        let provider = setup().await;
        insert_enabled_mapping(&provider, 40000, 6).await;

        provider
            .wan_link_store()
            .insert(nat_link(Uuid::new_v4(), false, Some((32768, 65535)), None))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn nat_link_range_avoiding_mapping_allowed() {
        let provider = setup().await;
        insert_enabled_mapping(&provider, 40000, 6).await;

        provider
            .wan_link_store()
            .insert(nat_link(Uuid::new_v4(), true, Some((1024, 2048)), None))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn nat_link_udp_range_overlap_rejected() {
        let provider = setup().await;
        insert_enabled_mapping(&provider, 15000, 17).await;

        let result = provider
            .wan_link_store()
            .insert(nat_link(Uuid::new_v4(), true, None, Some((10000, 20000))))
            .await;
        assert!(result.is_err(), "UDP mapping port must not fall in the link's udp range");
    }

    #[tokio::test]
    async fn inserts_allocate_distinct_chain_ids() {
        let provider = setup().await;
        let repo = provider.wan_link_store();

        let a = repo.insert(link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet)).await.unwrap().new;
        let b = repo.insert(link(Uuid::new_v4(), "eth1", WanLinkKind::Ethernet)).await.unwrap().new;

        assert_ne!(a.link_chain_id, 0);
        assert_ne!(b.link_chain_id, 0);
        assert_ne!(a.link_chain_id, b.link_chain_id);
    }

    #[tokio::test]
    async fn update_preserves_chain_id() {
        let provider = setup().await;
        let repo = provider.wan_link_store();

        let saved =
            repo.insert(link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet)).await.unwrap().new;
        let original = saved.link_chain_id;
        assert_ne!(original, 0);

        let mut update = saved;
        update.link_chain_id = 0;
        let updated = repo.update(update).await.unwrap().new;
        assert_eq!(updated.link_chain_id, original, "chain id is immutable after creation");
    }

    #[tokio::test]
    async fn concurrent_chain_id_allocation_converges() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chain_alloc.db");

        let provider_a = LandscapeDBServiceProvider::file_test_db(&path).await;
        provider_a.iface_store().upsert_unchecked(iface("eth0", IfaceZoneType::Wan)).await.unwrap();
        provider_a.iface_store().upsert_unchecked(iface("eth1", IfaceZoneType::Wan)).await.unwrap();
        let provider_b = LandscapeDBServiceProvider::file_test_db(&path).await;

        let repo_a = provider_a.wan_link_store();
        let repo_b = provider_b.wan_link_store();
        let (a, b) = tokio::join!(
            repo_a.insert(link(Uuid::new_v4(), "eth0", WanLinkKind::Ethernet)),
            repo_b.insert(link(Uuid::new_v4(), "eth1", WanLinkKind::Ethernet)),
        );

        let a = a.unwrap().new;
        let b = b.unwrap().new;
        assert_ne!(a.link_chain_id, 0);
        assert_ne!(b.link_chain_id, 0);
        assert_ne!(a.link_chain_id, b.link_chain_id, "concurrent allocation must not collide");
    }

    async fn conflict_db() -> sea_orm::DatabaseConnection {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared(
            r#"
            CREATE TABLE wan_links (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL DEFAULT '',
                attach_iface_name TEXT NOT NULL,
                link_chain_id INTEGER NOT NULL DEFAULT 0,
                kind TEXT NOT NULL,
                v4 TEXT NOT NULL,
                pd TEXT NOT NULL,
                nat TEXT NOT NULL,
                firewall TEXT NOT NULL,
                mss TEXT NOT NULL,
                update_at REAL NOT NULL DEFAULT 0
            );
            CREATE UNIQUE INDEX idx_wan_links_link_chain_id ON wan_links (link_chain_id);
            "#,
        )
        .await
        .unwrap();
        db
    }

    async fn insert_raw_link(
        db: &sea_orm::DatabaseConnection,
        id: &str,
        chain: i64,
    ) -> Result<(), DbErr> {
        db.execute_unprepared(&format!(
            "INSERT INTO wan_links \
             (id, attach_iface_name, link_chain_id, kind, v4, pd, nat, firewall, mss) \
             VALUES ('{id}', 'wan0', {chain}, '{{}}', '{{}}', '{{}}', '{{}}', '{{}}', '{{}}')"
        ))
        .await
        .map(|_| ())
    }

    #[tokio::test]
    async fn chain_id_unique_violation_is_retryable() {
        let db = conflict_db().await;
        insert_raw_link(&db, "00000000-0000-0000-0000-000000000001", 1).await.unwrap();
        let err = insert_raw_link(&db, "00000000-0000-0000-0000-000000000002", 1)
            .await
            .expect_err("duplicate link_chain_id must violate the unique index");
        assert!(crate::writer::is_retryable_db_error(&err));
    }

    #[test]
    fn custom_errors_are_not_retryable() {
        assert!(!crate::writer::is_retryable_db_error(&DbErr::Custom(
            "some other failure".to_string()
        )));
    }
}
