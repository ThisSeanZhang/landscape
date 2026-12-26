use std::time::Duration;

use landscape_common::{
    database::{error::DbError, validator::ValidatableConfig},
    domain::init::{InitConfig, InitConfigError},
    domain::wan::link::{PortalProfile, WanLinkConfig},
    system::config::StoreRuntimeConfig,
};
use migration::Migrator;
use sea_orm::{
    ActiveModelTrait, Database, DatabaseConnection, DatabaseTransaction, EntityTrait,
    TransactionTrait,
};

use crate::lan_network::repository::{LanNetworkMemberRepository, LanNetworkRepository};
use crate::validator::RepoValidator;
use crate::{
    cert::repository::CertRepository,
    cert_account::repository::CertAccountRepository,
    container::repository::ContainerRepository,
    container_network::repository::ContainerNetworkRepository,
    container_registry::repository::ContainerRegistryRepository,
    ddns::repository::DdnsJobRepository,
    dhcp_v4_server::repository::DHCPv4ServerRepository,
    dns_provider_profile::repository::DnsProviderProfileRepository,
    dns_redirect::repository::DNSRedirectRuleRepository,
    dns_rule::repository::DNSRuleRepository,
    dns_upstream::repository::DnsUpstreamRepository,
    dst_ip_rule::repository::DstIpRuleRepository,
    enrolled_device::{repository::EnrolledDeviceRepository, tag::DeviceTagRepository},
    firewall_blacklist::repository::FirewallBlacklistRepository,
    firewall_rule::repository::FirewallRuleRepository,
    flow_rule::repository::FlowConfigRepository,
    flow_wan::repository::FlowWanServiceRepository,
    gateway::repository::GatewayHttpUpstreamRepository,
    geo_ip::repository::GeoIpSourceConfigRepository,
    geo_site::repository::GeoSiteConfigRepository,
    iface::repository::NetIfaceRepository,
    lan_ipv6_v2::repository::LanIPv6V2ServiceRepository,
    route_wan::repository::RouteWanServiceRepository,
    static_nat_mapping_v4::repository::StaticNatMappingV4Repository,
    static_nat_mapping_v6::repository::StaticNatMappingV6Repository,
    static_route::repository::StaticRouteRepository,
    wan_link::repository::WanLinkRepository,
    wan_link_shaper::repository::WanLinkShaperRepository,
    wifi::repository::WifiServiceRepository,
};

mod import_error;
pub(crate) use import_error::SnapshotError;

pub async fn db_action(
    config: &StoreRuntimeConfig,
    rollback: &bool,
    steps: &u32,
) -> Result<(), DbError> {
    let opt: migration::sea_orm::ConnectOptions = config.database_path.clone().into();
    let database = Database::connect(opt).await.map_err(DbError::database)?;

    if *rollback {
        migration::runner::down_transactional::<Migrator, _>(&database, Some(*steps))
            .await
            .map_err(DbError::database)?;
    } else {
        migration::runner::up_transactional::<Migrator, _>(&database, Some(*steps))
            .await
            .map_err(DbError::database)?;
    }

    Ok(())
}

pub async fn rollback_interactive(config: &StoreRuntimeConfig) -> Result<(), DbError> {
    crate::rollback::interactive_rollback(config).await
}

/// Storage provider; to be abstracted further if needed.
#[derive(Clone)]
pub struct LandscapeDBServiceProvider {
    pub(crate) database: DatabaseConnection,
}

/// All connection failures are retried with the bounded backoff below: during
/// boot even "unable to open database file" can be transient (mount point not
/// ready yet, disk busy), so no error class is fail-fast. Permanent failures
/// (bad path, permissions) surface after at most ~15s of total delay.
const MAX_CONNECT_ATTEMPTS: usize = 5;
const CONNECT_BACKOFF_START: Duration = Duration::from_secs(1);
const CONNECT_BACKOFF_MAX: Duration = Duration::from_secs(30);

async fn connect_with_retry(
    opt: migration::sea_orm::ConnectOptions,
) -> Result<DatabaseConnection, DbError> {
    let mut backoff = CONNECT_BACKOFF_START;
    let mut last_err = None;

    for attempt in 1..=MAX_CONNECT_ATTEMPTS {
        match Database::connect(opt.clone()).await {
            Ok(database) => return Ok(database),
            Err(err) => {
                tracing::error!(
                    "database connection attempt {}/{} failed: {err:?}",
                    attempt,
                    MAX_CONNECT_ATTEMPTS
                );
                last_err = Some(err);
                if attempt < MAX_CONNECT_ATTEMPTS {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(CONNECT_BACKOFF_MAX);
                }
            }
        }
    }

    Err(DbError::database(last_err.expect("at least one attempt was made")))
}

/// Pin a single view of related rows for the duration of a read.
pub(crate) async fn begin_read_snapshot(
    db: &DatabaseConnection,
) -> Result<DatabaseTransaction, DbError> {
    use sea_orm::{AccessMode, ConnectionTrait, DbBackend, IsolationLevel};

    // SQLite read transactions already pin a snapshot on the first SELECT.
    if db.get_database_backend() == DbBackend::Sqlite {
        db.begin().await
    } else {
        db.begin_with_config(Some(IsolationLevel::RepeatableRead), Some(AccessMode::ReadOnly)).await
    }
    .map_err(DbError::database)
}

impl LandscapeDBServiceProvider {
    pub async fn new(config: &StoreRuntimeConfig) -> Result<Self, DbError> {
        let mut opt: migration::sea_orm::ConnectOptions = config.database_path.clone().into();
        let (lever, _) = opt.get_sqlx_slow_statements_logging_settings();
        opt.sqlx_slow_statements_logging_settings(lever, Duration::from_secs(10));
        opt.map_sqlx_sqlite_opts(|sqlite_opts| {
            sqlite_opts
                .journal_mode(sea_orm::sqlx::sqlite::SqliteJournalMode::Wal)
                .busy_timeout(Duration::from_secs(5))
                .foreign_keys(true)
        });

        let database = connect_with_retry(opt).await?;

        // Migration failures are persistent (bad/half-applied schema), not
        // transient: no retry, fail fast with a clean error.
        if let Err(err) = migration::runner::up_transactional::<Migrator, _>(&database, None).await
        {
            tracing::error!("database migration failed: {err:?}");
            return Err(DbError::database(err));
        }

        Ok(Self { database })
    }

    /// Export both sides of the profile reference from a single read snapshot.
    pub async fn wan_portal_snapshot(
        &self,
    ) -> Result<(Vec<PortalProfile>, Vec<WanLinkConfig>), DbError> {
        use crate::repository::TryFromModel;
        let txn = begin_read_snapshot(&self.database).await?;
        let profiles = crate::portal_profile::entity::Entity::find()
            .all(&txn)
            .await
            .map_err(DbError::database)?;
        let links =
            crate::wan_link::entity::Entity::find().all(&txn).await.map_err(DbError::database)?;
        txn.commit().await.map_err(DbError::database)?;
        Ok((
            profiles.into_iter().map(PortalProfile::try_from_model).collect::<Result<_, _>>()?,
            links.into_iter().map(WanLinkConfig::try_from_model).collect::<Result<_, _>>()?,
        ))
    }

    pub async fn mem_test_db() -> Self {
        Self::in_memory().await.expect("test database initialization failed")
    }

    async fn in_memory() -> Result<Self, DbError> {
        let mut opt: migration::sea_orm::ConnectOptions = "sqlite::memory:".into();
        // in-memory DB: every connection is a separate database, so force a single connection
        opt.max_connections(1);
        let database = Database::connect(opt).await.map_err(DbError::database)?;
        migration::runner::up_transactional::<Migrator, _>(&database, None)
            .await
            .map_err(DbError::database)?;
        Ok(Self { database })
    }

    #[cfg(test)]
    pub(crate) fn database(&self) -> DatabaseConnection {
        self.database.clone()
    }

    /// File-backed test DB with a real multi-connection pool (WAL enabled).
    ///
    /// Unlike `mem_test_db`, each instance connects to the same file, so
    /// concurrent writers actually contend and can hit
    /// SQLITE_BUSY_SNAPSHOT / primary-key races. The caller must delete
    /// `path` afterwards.
    ///
    /// The path is embedded in a SQLite URL, so it must be a plain absolute
    /// path without `?`, `#` or spaces (tempfile paths qualify).
    pub async fn file_test_db(path: &std::path::Path) -> Self {
        let url = format!("sqlite://{}?mode=rwc", path.display());
        Self::new(&StoreRuntimeConfig { database_path: url })
            .await
            .expect("file test db init failed")
    }

    pub async fn validate_init_config_can_import(config: InitConfig) -> Result<(), DbError> {
        Self::preflight(config).await.map(|_| ()).map_err(|e| e.source)
    }

    /// Return the normalized candidate so upload and startup use the same values.
    pub async fn prepare_init_config(config: InitConfig) -> Result<InitConfig, InitConfigError> {
        Self::preflight(config).await.map_err(SnapshotError::into_init_error)
    }

    async fn preflight(config: InitConfig) -> Result<InitConfig, SnapshotError> {
        Self::in_memory().await?.replace_snapshot(config, || Ok(())).await
    }
}

// Check whole collections and service-level references without contacting
// providers, changing account state or running background jobs.
fn validate_collections(cfg: &InitConfig) -> Result<(), SnapshotError> {
    use crate::validator::reject;
    use landscape_common::domain::{
        cert::{
            CertConfigError,
            order::{CertType, ChallengeType},
        },
        ddns::{DdnsConfigError, DdnsSource},
        device::{EnrolledDeviceConfigError, validate_static_ipv6_suffix},
        lan::ipv6::validate_global_prefix_conflicts,
        wan::shaper::error::WanShaperConfigError,
    };
    use std::collections::HashSet;

    // The global checker compares every pair, including pairs in the existing slice.
    if let Some((first, others)) = cfg.lan_ipv6s.split_first() {
        validate_global_prefix_conflicts(first, others, None)
            .map_err(|e| SnapshotError::prefix_conflict(&cfg.lan_ipv6s, e))?;
    }

    let accounts: HashSet<_> = cfg.cert_accounts.iter().map(|a| a.id).collect();
    let profiles: HashSet<_> = cfg.dns_provider_profiles.iter().map(|p| p.id).collect();
    let devices: HashSet<_> = cfg.enrolled_devices.iter().map(|d| d.id).collect();
    let links: HashSet<_> = cfg.wan_links.iter().map(|l| l.id).collect();
    for (i, device) in cfg.enrolled_devices.iter().enumerate() {
        if let Some(ipv6) = device.ipv6 {
            validate_static_ipv6_suffix(ipv6)
                .map_err(|e| SnapshotError::at(format!("enrolled_devices[{i}].ipv6"), reject(e)))?;
        }
    }
    for (i, shaper) in cfg.wan_link_shapers.iter().enumerate() {
        if !links.contains(&shaper.link_id) {
            return Err(SnapshotError::at(
                format!("wan_link_shapers[{i}].link_id"),
                reject(WanShaperConfigError::UnknownReference { link_id: shaper.link_id }),
            ));
        }
    }
    for (i, cert) in cfg.certs.iter().enumerate() {
        if let CertType::Acme(acme) = &cert.cert_type {
            if !accounts.contains(&acme.account_id) {
                return Err(SnapshotError::at(
                    format!("certs[{i}].cert_type.account_id"),
                    reject(CertConfigError::AccountNotFound(acme.account_id)),
                ));
            }
            if let ChallengeType::Dns { provider_profile_id } = acme.challenge_type
                && !profiles.contains(&provider_profile_id)
            {
                return Err(SnapshotError::at(
                    format!("certs[{i}].cert_type.challenge_type.dns.provider_profile_id"),
                    reject(CertConfigError::DnsProviderProfileNotFound(provider_profile_id)),
                ));
            }
        }
    }
    for (i, job) in cfg.ddns_jobs.iter().enumerate() {
        if !profiles.contains(&job.provider_profile_id) {
            return Err(SnapshotError::at(
                format!("ddns_jobs[{i}].provider_profile_id"),
                reject(DdnsConfigError::ProviderProfileNotFound(job.provider_profile_id)),
            ));
        }
        for (j, source) in job.sources.iter().enumerate() {
            if let DdnsSource::EnrolledDevice { device_id, .. } = source
                && !devices.contains(device_id)
            {
                return Err(SnapshotError::at(
                    format!("ddns_jobs[{i}].sources[{j}].device_id"),
                    reject(EnrolledDeviceConfigError::NotFound(*device_id)),
                ));
            }
        }
    }
    Ok(())
}

macro_rules! truncate_tables_reverse {
    ($txn:expr,) => {};
    ($txn:expr, $store_name:ident : ($repo_type:ty, $init_field:ident), $($rest:tt)*) => {{
        truncate_tables_reverse!($txn, $($rest)*);
        <<$repo_type as crate::repository::Repository>::Entity as EntityTrait>::delete_many()
            .exec($txn)
            .await
            .map_err(DbError::database)?;
    }};
}

macro_rules! define_store {
    ( $( $store_name:ident : ($repo_type:ty, $init_field:ident) ),* $(,)? ) => {
        impl LandscapeDBServiceProvider {
            $(
                pub fn $store_name(&self) -> $repo_type {
                    <$repo_type>::new(self.database.clone())
                }
            )*

            fn prepare_snapshot(cfg: &mut InitConfig) -> Result<(), SnapshotError> {
                crate::enrolled_device::tag::prepare_import(cfg)?;
                for iface in &mut cfg.ifaces {
                    if cfg.container_networks.iter().any(|n| n.bridge_name == iface.name) {
                        iface.lifecycle = landscape_common::domain::iface::IfaceLifecycle::External;
                    }
                }
                crate::lan_network::repository::restore_legacy_lan_zones(cfg);
                // Validate before conversion to active models (e.g. DHCP mask arithmetic).
                $(
                    for (i, item) in cfg.$init_field.iter().enumerate() {
                        ValidatableConfig::validate(item)
                            .map_err(|e| SnapshotError::item(stringify!($init_field), i, e.into()))?;
                    }
                )*
                let vlans = crate::iface::repository::validate_vlan_parents(cfg)?;
                crate::wan_link::repository::validate_carrier_bindings(&cfg.wan_links, &vlans)?;
                validate_collections(cfg)
            }

            async fn import_init_config_in_transaction(
                &self,
                txn: &DatabaseTransaction,
                cfg: &mut InitConfig,
            ) -> Result<(), SnapshotError> {
                crate::lan_network::detach::before_import(txn).await?;
                crate::lan_network::orphan::replace(txn, cfg.orphan_lan_services.clone()).await
                    .map_err(|e| SnapshotError::at("orphan_lan_services", e))?;
                truncate_tables_reverse!(
                    txn,
                    $( $store_name : ($repo_type, $init_field), )*
                );

                // WAN links precede every domain that normalizes a link name by UUID.
                $(
                    let repo = self.$store_name();
                    for (i, item) in cfg.$init_field.iter_mut().enumerate() {
                        let at = |e| SnapshotError::item(stringify!($init_field), i, e);
                        repo.normalize(txn, item).await.map_err(at)?;
                        let active_model: <$repo_type as crate::repository::Repository>::ActiveModel =
                            item.clone().into();
                        active_model.insert(txn).await.map_err(DbError::database).map_err(at)?;
                    }
                )*
                // Only the complete snapshot can resolve forward references (e.g. NAT -> device).
                $(
                    let repo = self.$store_name();
                    for (i, item) in cfg.$init_field.iter().enumerate() {
                        let at = |e| SnapshotError::item(stringify!($init_field), i, e);
                        repo.check_zone(txn, item).await.map_err(at)?;
                        repo.validate_snapshot(txn, item).await.map_err(at)?;
                    }
                )*
                // Check individual references first so a missing network points
                // to the service that references it, with its original index.
                crate::lan_network::repository::validate_import(txn).await
                    .map_err(|e| SnapshotError::at("lan_networks", e))
            }

            pub async fn truncate_and_fit_from_before_commit<F>(
                &self,
                config: InitConfig,
                before_commit: F,
            ) -> Result<(), DbError>
            where
                F: FnOnce() -> Result<(), DbError>,
            {
                self.replace_snapshot(config, before_commit).await.map(|_| ()).map_err(|e| e.source)
            }

            async fn replace_snapshot<F>(
                &self,
                mut config: InitConfig,
                before_commit: F,
            ) -> Result<InitConfig, SnapshotError>
            where
                F: FnOnce() -> Result<(), DbError>,
            {
                Self::prepare_snapshot(&mut config)?;
                let txn = self.database.begin().await.map_err(DbError::database)?;
                let result = async {
                    self.import_init_config_in_transaction(&txn, &mut config).await?;
                    before_commit()?;
                    Ok::<(), SnapshotError>(())
                }
                .await;

                match result {
                    Ok(()) => {
                        txn.commit().await.map_err(DbError::database)?;
                        Ok(config)
                    }
                    Err(e) => {
                        if let Err(rollback_err) = txn.rollback().await {
                            tracing::warn!("failed to rollback init config import transaction: {rollback_err}");
                        }
                        Err(e)
                    }
                }
            }

            pub async fn truncate_and_fit_from(&self, config: Option<InitConfig>) -> Result<(), DbError> {
                if let Some(cfg) = config {
                    self.truncate_and_fit_from_before_commit(cfg, || Ok(())).await?;
                }

                Ok(())
            }
        }
    }
}

define_store!(
    iface_store: (NetIfaceRepository, ifaces),
    lan_network_store: (LanNetworkRepository, lan_networks),
    lan_network_member_store: (LanNetworkMemberRepository, lan_network_members),
    dhcp_v4_server_store: (DHCPv4ServerRepository, dhcpv4_services),
    wifi_service_store: (WifiServiceRepository, wifi_configs),
    firewall_rule_store: (FirewallRuleRepository, firewall_rules),
    firewall_blacklist_store: (FirewallBlacklistRepository, firewall_blacklists),
    portal_profile_store: (crate::portal_profile::repository::PortalProfileRepository, portal_profiles),
    wan_link_store: (WanLinkRepository, wan_links),
    wan_link_shaper_store: (WanLinkShaperRepository, wan_link_shapers),
    flow_rule_store: (FlowConfigRepository, flow_rules),
    flow_wan_service_store: (FlowWanServiceRepository, marks),
    dst_ip_rule_store: (DstIpRuleRepository, dst_ip_mark),
    dns_rule_store: (DNSRuleRepository, dns_rules),
    geo_ip_rule_store: (GeoIpSourceConfigRepository, geo_ips),
    geo_site_rule_store: (GeoSiteConfigRepository, geo_sites),
    static_route_store: (StaticRouteRepository, static_routes),
    route_wan_service_store: (RouteWanServiceRepository, route_wans),
    static_nat_mapping_v4_store: (StaticNatMappingV4Repository, static_nat_mappings_v4),
    static_nat_mapping_v6_store: (StaticNatMappingV6Repository, static_nat_mappings_v6),
    dns_redirect_rule_store: (DNSRedirectRuleRepository, dns_redirects),
    dns_upstream_config_store: (DnsUpstreamRepository, dns_upstream_configs),
    device_tag_store: (DeviceTagRepository, device_tags),
    enrolled_device_store: (EnrolledDeviceRepository, enrolled_devices),
    lan_ipv6_v2_service_store: (LanIPv6V2ServiceRepository, lan_ipv6s),
    cert_account_store: (CertAccountRepository, cert_accounts),
    cert_store: (CertRepository, certs),
    gateway_http_upstream_store: (GatewayHttpUpstreamRepository, gateway_rules),
    dns_provider_profile_store: (DnsProviderProfileRepository, dns_provider_profiles),
    ddns_job_store: (DdnsJobRepository, ddns_jobs),
    container_network_store: (ContainerNetworkRepository, container_networks),
    container_registry_store: (ContainerRegistryRepository, container_registries),
    container_store: (ContainerRepository, containers),
);

#[cfg(test)]
mod import_tests;

#[cfg(test)]
mod tests {
    use landscape_common::database::error::DbError;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::domain::iface::{IfaceZoneType, NetworkIfaceConfig};
    use landscape_common::domain::init::InitConfig;
    use landscape_common::domain::wan::link::WanLinkConfig;
    use landscape_common::system::config::StoreRuntimeConfig;

    use crate::provider::LandscapeDBServiceProvider;

    fn wan_link(id: &str, attach: &str, chain: u16) -> WanLinkConfig {
        let mut link: WanLinkConfig = serde_json::from_value(serde_json::json!({
            "id": id,
            "session": {},
            "attach_iface_name": attach,
        }))
        .unwrap();
        link.link_chain_id = chain;
        link
    }

    #[tokio::test]
    pub async fn test_run_database() {
        landscape_common::init_tracing!();

        let dir = tempfile::tempdir().unwrap();
        let config = StoreRuntimeConfig {
            database_path: format!("sqlite://{}?mode=rwc", dir.path().join("test.db").display()),
        };
        let _provider = LandscapeDBServiceProvider::new(&config).await.unwrap();
    }

    #[tokio::test]
    pub async fn reopening_database_after_migrations_is_noop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reopen.db");

        let _first = LandscapeDBServiceProvider::file_test_db(&path).await;
        // Second open must find zero pending migrations and succeed (the
        // transactional runner re-derives pending state from seaql_migrations).
        let _second = LandscapeDBServiceProvider::file_test_db(&path).await;
    }

    #[tokio::test]
    pub async fn truncate_and_fit_from_none_returns_ok() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;

        provider.truncate_and_fit_from(None).await.unwrap();
    }

    #[tokio::test]
    pub async fn truncate_and_fit_from_returns_error_on_insert_failure() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let duplicate =
            NetworkIfaceConfig::crate_bridge("dup0".to_string(), Some(IfaceZoneType::Lan));
        let init_config = InitConfig {
            ifaces: vec![duplicate.clone(), duplicate],
            ..Default::default()
        };

        let result = provider.truncate_and_fit_from(Some(init_config)).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    pub async fn truncate_and_fit_from_imports_valid_config() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let iface =
            NetworkIfaceConfig::crate_bridge("br-test".to_string(), Some(IfaceZoneType::Lan));
        let init_config = InitConfig { ifaces: vec![iface], ..Default::default() };

        provider.truncate_and_fit_from(Some(init_config)).await.unwrap();

        let imported = provider.iface_store().list().await.unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].name, "br-test");
    }

    #[tokio::test]
    pub async fn import_allocates_distinct_chain_ids_for_duplicate_values() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let init_config = InitConfig {
            ifaces: ["wan0", "wan1"]
                .into_iter()
                .map(|name| {
                    serde_json::from_value(serde_json::json!({"name": name, "zone_type": "wan"}))
                        .unwrap()
                })
                .collect(),
            wan_links: vec![
                wan_link("0b6e4e88-0a85-4e1f-8e15-7d1d3d0d0001", "wan0", 5),
                wan_link("0b6e4e88-0a85-4e1f-8e15-7d1d3d0d0002", "wan1", 5),
            ],
            ..Default::default()
        };

        provider.truncate_and_fit_from(Some(init_config)).await.unwrap();

        let links = provider.wan_link_store().list().await.unwrap();
        assert_eq!(links.len(), 2);
        assert!(links.iter().all(|link| link.link_chain_id != 0));
        assert_ne!(
            links[0].link_chain_id, links[1].link_chain_id,
            "duplicate imported chain ids must be healed to distinct slots"
        );
    }

    #[tokio::test]
    pub async fn truncate_and_fit_from_rolls_back_when_before_commit_fails() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let original =
            NetworkIfaceConfig::crate_bridge("br-original".to_string(), Some(IfaceZoneType::Lan));
        provider
            .truncate_and_fit_from(Some(InitConfig {
                ifaces: vec![original],
                ..Default::default()
            }))
            .await
            .unwrap();

        let replacement = NetworkIfaceConfig::crate_bridge(
            "br-replacement".to_string(),
            Some(IfaceZoneType::Lan),
        );
        let result = provider
            .truncate_and_fit_from_before_commit(
                InitConfig { ifaces: vec![replacement], ..Default::default() },
                || Err(DbError::Internal("config write failed".to_string())),
            )
            .await;

        assert!(result.is_err());
        let imported = provider.iface_store().list().await.unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].name, "br-original");
    }

    #[tokio::test]
    pub async fn validate_init_config_can_import_returns_error_on_invalid_config() {
        let duplicate =
            NetworkIfaceConfig::crate_bridge("dup0".to_string(), Some(IfaceZoneType::Lan));
        let init_config = InitConfig {
            ifaces: vec![duplicate.clone(), duplicate],
            ..Default::default()
        };

        let result = LandscapeDBServiceProvider::validate_init_config_can_import(init_config).await;

        assert!(result.is_err());
    }
}
