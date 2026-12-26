use landscape_common::database::error::DbError;
use landscape_common::domain::lan::ipv6::{
    LanIPv6ConfigError, LanIPv6ServiceConfigV2, PrefixParentSource,
    validate_global_prefix_conflicts,
};
use sea_orm::{DatabaseConnection, DatabaseTransaction, EntityTrait};

use super::entity::{
    LanIPv6ServiceConfigV2ActiveModel, LanIPv6ServiceConfigV2Entity, LanIPv6ServiceConfigV2Model,
};
use crate::validator::{RepoValidator, reject};
use crate::wan_link::repository::{net_iface_map, resolve_wan_link_name};

#[derive(Clone)]
pub struct LanIPv6V2ServiceRepository {
    db: DatabaseConnection,
}

impl LanIPv6V2ServiceRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

crate::impl_repository!(
    LanIPv6V2ServiceRepository,
    LanIPv6ServiceConfigV2Model,
    LanIPv6ServiceConfigV2Entity,
    LanIPv6ServiceConfigV2ActiveModel,
    LanIPv6ServiceConfigV2,
    crate::DBId
);

#[async_trait::async_trait]
impl RepoValidator<LanIPv6ServiceConfigV2> for LanIPv6V2ServiceRepository {
    async fn check_zone(
        &self,
        txn: &DatabaseTransaction,
        config: &LanIPv6ServiceConfigV2,
    ) -> Result<(), DbError> {
        crate::lan_network::repository::require_network(txn, config.lan_network_id).await
    }

    /// PD prefix-group parents reference wan links by uuid
    /// (`parent.link_id`); resolve strictly and refresh the
    /// `depend_iface` mirror.
    async fn normalize(
        &self,
        txn: &DatabaseTransaction,
        config: &mut LanIPv6ServiceConfigV2,
    ) -> Result<(), DbError> {
        if config
            .config
            .prefix_groups
            .iter()
            .any(|group| matches!(group.parent, PrefixParentSource::Pd { .. }))
        {
            let links = net_iface_map(txn).await?;
            for group in &mut config.config.prefix_groups {
                let PrefixParentSource::Pd { link_id, depend_iface, .. } = &mut group.parent else {
                    continue;
                };
                if link_id.is_nil() {
                    return Err(reject(LanIPv6ConfigError::MissingPdWanLink));
                }
                let iface = resolve_wan_link_name(&links, *link_id, "PD parent")?;
                if depend_iface != iface {
                    *depend_iface = iface.to_string();
                }
            }
        }
        Ok(())
    }

    // A single edit needs the other stored LANs. Import validates the whole
    // candidate set once in memory before inserting any rows.
    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut LanIPv6ServiceConfigV2,
    ) -> Result<(), DbError> {
        use crate::repository::TryFromModel;
        let existing: Vec<LanIPv6ServiceConfigV2> = LanIPv6ServiceConfigV2Entity::find()
            .all(txn)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(LanIPv6ServiceConfigV2::try_from_model)
            .collect::<Result<Vec<_>, _>>()?;
        validate_global_prefix_conflicts(config, &existing, None).map_err(reject)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::store::ConfigStore;
    use landscape_common::database::store::InternalConfigStore;
    use landscape_common::domain::lan::ipv6::{
        IPv6ServiceMode, LanIPv6ConfigV2, LanIPv6ServiceConfigV2, LanPrefixGroupConfig,
        PrefixParentSource, RaPrefixConfig, RouterFlags,
    };
    use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    async fn add_network(provider: &LandscapeDBServiceProvider, vid: u16) {
        provider
            .lan_network_store()
            .insert(
                serde_json::from_value(serde_json::json!({
                    "mode":{"t":"vlan_filtering","vid":vid}, "id":Uuid::from_u128(vid.into())
                }))
                .unwrap(),
            )
            .await
            .unwrap();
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

    fn pppd(ppp: &str) -> WanLinkKind {
        WanLinkKind::Pppd {
            ppp_iface_name: ppp.to_string(),
            peer_id: "peer".to_string(),
            password: "pass".to_string(),
            ac: None,
            plugin: Default::default(),
        }
    }

    async fn setup() -> LandscapeDBServiceProvider {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        add_network(&provider, 1).await;
        provider
            .wan_link_store()
            .upsert_unchecked(link(Uuid::new_v4(), "eth9", pppd("ppp9")))
            .await
            .unwrap();
        provider
    }

    fn pd_config(link_id: Uuid, depend_iface: &str) -> LanIPv6ServiceConfigV2 {
        LanIPv6ServiceConfigV2 {
            lan_network_id: Uuid::from_u128(1),
            enable: true,
            config: LanIPv6ConfigV2 {
                mode: IPv6ServiceMode::Slaac,
                ad_interval: 300,
                lifetime: 300,
                ra_flag: RouterFlags::from(0x40),
                prefix_groups: vec![LanPrefixGroupConfig {
                    group_id: "g0".to_string(),
                    parent: PrefixParentSource::Pd {
                        link_id,
                        depend_iface: depend_iface.to_string(),
                        expected_pd_len_snapshot: 60,
                    },
                    ra: Some(RaPrefixConfig {
                        pool_index: 1,
                        preferred_lifetime: 300,
                        valid_lifetime: 600,
                    }),
                    na: None,
                    pd: None,
                }],
                dhcpv6: None,
                rdnss_link_local_only: false,
            },
            update_at: 0.0,
        }
    }

    fn parent_depend_iface(config: &LanIPv6ServiceConfigV2) -> &str {
        match &config.config.prefix_groups[0].parent {
            PrefixParentSource::Pd { depend_iface, .. } => depend_iface,
            other => panic!("expected pd parent, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn pd_parent_mirror_is_rewritten_from_the_link() {
        let provider = setup().await;
        let link_id = provider
            .wan_link_store()
            .list()
            .await
            .unwrap()
            .into_iter()
            .find(|link| link.attach_iface_name == "eth9")
            .map(|link| link.id)
            .unwrap();

        // a stale mirror on a valid reference is refreshed
        let saved = provider
            .lan_ipv6_v2_service_store()
            .insert(pd_config(link_id, "stale-name"))
            .await
            .unwrap()
            .new;
        assert_eq!(parent_depend_iface(&saved), "ppp9");
    }

    #[tokio::test]
    async fn pd_parent_blocks_link_removal_and_zone_change_until_reassigned() {
        use landscape_common::database::{ServiceConfigError, error::DbError};
        use landscape_common::domain::iface::IfaceZoneType;
        use landscape_common::domain::wan::link::WanLinkConfigError;

        let provider = setup().await;
        let links = provider.wan_link_store();
        let services = provider.lan_ipv6_v2_service_store();
        let ifaces = provider.iface_store();
        let mut iface = ifaces
            .insert(
                serde_json::from_value(serde_json::json!({
                    "name": "eth9", "zone_type": "wan"
                }))
                .unwrap(),
            )
            .await
            .unwrap()
            .new;
        let first = links.list().await.unwrap()[0].id;
        let second = Uuid::new_v4();
        links.upsert_unchecked(link(second, "eth9", pppd("ppp10"))).await.unwrap();
        let mut config = pd_config(first, "ppp9");
        config.enable = false;
        let mut saved = services.insert(config).await.unwrap().new;
        iface.zone_type = IfaceZoneType::Lan;
        let ops = provider.iface_ops();
        for error in [
            links.delete_and_get(first).await.err(),
            links.ensure_iface_links_deletable("eth9").await.err(),
            ops.change_zone_cascade(iface.clone()).await.err(),
            ops.delete_iface_cascade("eth9".into()).await.err(),
        ] {
            assert!(
                matches!(error,
                    Some(DbError::Validation(ServiceConfigError::WanLink(
                        WanLinkConfigError::InUse { ref references, .. }
                    ))) if references == "LAN IPv6 PD ld_sw.1"
                ),
                "unexpected result: {error:?}"
            );
        }
        assert_eq!(
            ifaces.find_by_id("eth9".into()).await.unwrap().unwrap().zone_type,
            IfaceZoneType::Wan
        );
        assert_eq!(links.list().await.unwrap().len(), 2);
        assert_eq!(
            services.find_by_id(saved.lan_network_id).await.unwrap().unwrap().update_at,
            saved.update_at
        );

        // Another link on this carrier can take over the prefix without blocking the first.
        let PrefixParentSource::Pd { link_id, .. } = &mut saved.config.prefix_groups[0].parent
        else {
            unreachable!()
        };
        *link_id = second;
        let mut saved = services.update(saved).await.unwrap().new;
        assert!(links.delete_and_get(first).await.unwrap().is_some());
        assert!(links.delete_and_get(second).await.is_err());
        saved.config.prefix_groups[0].parent = PrefixParentSource::Static {
            base_prefix: "fd00:1::".parse().unwrap(),
            parent_prefix_len: 60,
        };
        services.update(saved).await.unwrap();
        let (_, deleted) = ops.change_zone_cascade(iface).await.unwrap();
        assert_eq!(deleted.wan_links.len(), 1);
        assert_eq!(deleted.wan_links[0].id, second);
        assert_eq!(services.list().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn pd_parent_with_nil_link_id_is_rejected() {
        use landscape_common::database::ServiceConfigError;
        use landscape_common::database::error::DbError;
        use landscape_common::domain::lan::ipv6::LanIPv6ConfigError;

        let provider = setup().await;

        let result =
            provider.lan_ipv6_v2_service_store().insert(pd_config(Uuid::nil(), "ppp9")).await;
        assert!(
            matches!(
                result,
                Err(DbError::Validation(ServiceConfigError::LanIpv6(
                    LanIPv6ConfigError::MissingPdWanLink
                )))
            ),
            "a missing link_id must be rejected, got {result:?}"
        );
    }

    #[tokio::test]
    async fn pd_parent_with_unknown_link_id_is_rejected() {
        use landscape_common::database::ServiceConfigError;
        use landscape_common::database::error::DbError;
        use landscape_common::domain::wan::link::WanLinkConfigError;

        let provider = setup().await;

        let result =
            provider.lan_ipv6_v2_service_store().insert(pd_config(Uuid::new_v4(), "ppp9")).await;
        assert!(
            matches!(
                result,
                Err(DbError::Validation(ServiceConfigError::WanLink(
                    WanLinkConfigError::UnknownReference { .. }
                )))
            ),
            "an unknown link_id must be rejected, got {result:?}"
        );
    }

    #[tokio::test]
    async fn config_without_pd_parents_skips_the_link_query() {
        let provider = setup().await;
        let mut config = pd_config(Uuid::nil(), "ppp9");
        config.config.prefix_groups[0].parent = PrefixParentSource::Static {
            base_prefix: "fd00:1::".parse().unwrap(),
            parent_prefix_len: 60,
        };

        let result = provider.lan_ipv6_v2_service_store().insert(config).await;
        assert!(result.is_ok(), "no PD parents → nothing to resolve");
    }

    #[tokio::test]
    async fn cross_network_prefix_slot_conflict_is_rejected_by_insert() {
        use landscape_common::database::ServiceConfigError;
        use landscape_common::database::error::DbError;
        use landscape_common::domain::lan::ipv6::LanIPv6ConfigError;

        let provider = setup().await;
        add_network(&provider, 2).await;

        let mut first = pd_config(Uuid::nil(), "");
        first.config.prefix_groups[0].parent = PrefixParentSource::Static {
            base_prefix: "fd00:1::".parse().unwrap(),
            parent_prefix_len: 60,
        };
        provider.lan_ipv6_v2_service_store().insert(first.clone()).await.unwrap();

        let mut second = first;
        second.lan_network_id = Uuid::from_u128(2);
        let err = provider.lan_ipv6_v2_service_store().insert(second).await.unwrap_err();
        assert!(matches!(
            err,
            DbError::Validation(ServiceConfigError::LanIpv6(
                LanIPv6ConfigError::PrefixSlotOverlap(_)
            ))
        ));
    }
}
