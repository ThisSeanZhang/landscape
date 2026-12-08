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
    String
);

#[async_trait::async_trait]
impl RepoValidator<LanIPv6ServiceConfigV2> for LanIPv6V2ServiceRepository {
    async fn check_zone(
        &self,
        txn: &DatabaseTransaction,
        config: &LanIPv6ServiceConfigV2,
    ) -> Result<(), DbError> {
        crate::validator::check_zone(txn, config).await
    }

    /// PD prefix-group parents reference wan links by uuid
    /// (`parent.link_id`); resolve strictly and refresh the
    /// `depend_iface` mirror, then verify global /64 slot uniqueness across
    /// all stored LAN IPv6 configs.
    async fn validate_cross(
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
    use landscape_common::domain::iface::{IfaceZoneType, NetworkIfaceConfig};
    use landscape_common::domain::lan::ipv6::{
        IPv6ServiceMode, LanIPv6ConfigV2, LanIPv6ServiceConfigV2, LanPrefixGroupConfig,
        PrefixParentSource, RaPrefixConfig, RouterFlags,
    };
    use landscape_common::domain::wan::link::{WanLinkConfig, WanLinkKind};
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    fn lan_iface(name: &str) -> NetworkIfaceConfig {
        NetworkIfaceConfig {
            name: name.to_string(),
            create_dev_type: Default::default(),
            controller_name: None,
            zone_type: IfaceZoneType::Lan,
            enable_in_boot: true,
            wifi_mode: Default::default(),
            xps_rps: None,
            update_at: 0.0,
        }
    }

    fn link(id: Uuid, attach: &str, kind: WanLinkKind) -> WanLinkConfig {
        WanLinkConfig {
            id,
            name: String::new(),
            attach_iface_name: attach.to_string(),
            link_chain_id: 0,
            kind,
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
        provider.iface_store().upsert(lan_iface("br0")).await.unwrap();
        provider.wan_link_store().upsert(link(Uuid::new_v4(), "eth9", pppd("ppp9"))).await.unwrap();
        provider
    }

    fn pd_config(link_id: Uuid, depend_iface: &str) -> LanIPv6ServiceConfigV2 {
        LanIPv6ServiceConfigV2 {
            iface_name: "br0".to_string(),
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
            .checked_upsert(pd_config(link_id, "stale-name"))
            .await
            .unwrap()
            .new;
        assert_eq!(parent_depend_iface(&saved), "ppp9");
    }

    #[tokio::test]
    async fn pd_parent_with_nil_link_id_is_rejected() {
        use landscape_common::database::ServiceConfigError;
        use landscape_common::database::error::DbError;
        use landscape_common::domain::lan::ipv6::LanIPv6ConfigError;

        let provider = setup().await;

        let result = provider
            .lan_ipv6_v2_service_store()
            .checked_upsert(pd_config(Uuid::nil(), "ppp9"))
            .await;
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

        let result = provider
            .lan_ipv6_v2_service_store()
            .checked_upsert(pd_config(Uuid::new_v4(), "ppp9"))
            .await;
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

        let result = provider.lan_ipv6_v2_service_store().checked_upsert(config).await;
        assert!(result.is_ok(), "no PD parents → nothing to resolve");
    }

    #[tokio::test]
    async fn cross_interface_prefix_slot_conflict_is_rejected_by_checked_upsert() {
        use landscape_common::database::ServiceConfigError;
        use landscape_common::database::error::DbError;
        use landscape_common::domain::lan::ipv6::LanIPv6ConfigError;

        let provider = setup().await;
        provider.iface_store().upsert(lan_iface("br1")).await.unwrap();

        let mut first = pd_config(Uuid::nil(), "");
        first.config.prefix_groups[0].parent = PrefixParentSource::Static {
            base_prefix: "fd00:1::".parse().unwrap(),
            parent_prefix_len: 60,
        };
        provider.lan_ipv6_v2_service_store().checked_upsert(first.clone()).await.unwrap();

        let mut second = first;
        second.iface_name = "br1".to_string();
        let err = provider.lan_ipv6_v2_service_store().checked_upsert(second).await.unwrap_err();
        assert!(matches!(
            err,
            DbError::Validation(ServiceConfigError::LanIpv6(
                LanIPv6ConfigError::PrefixSlotOverlap(_)
            ))
        ));
    }
}
