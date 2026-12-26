use std::time::Duration;

use landscape_common::{
    database::{error::DbError, validator::ValidatableConfig},
    domain::init::{InitConfig, InitConfigError},
    domain::wan::link::{PortalProfile, WanLinkConfig},
    system::auth::{AuthBootstrapState, UserAccount},
    system::config::StoreRuntimeConfig,
    system::store::{sqlite_file_path_from_url, sqlite_has_mode, tighten_sqlite_file_permissions},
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
    user::repository::UserRepository,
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
    let database = connect_securely(config, ConnectionPurpose::Maintenance).await?;

    if *rollback {
        let will_rollback: Vec<String> = crate::rollback::applied_migration_names(&database)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .rev()
            .take(*steps as usize)
            .collect();
        for warning in crate::rollback::rollback_security_warnings_for_migrations(&will_rollback) {
            eprintln!("{warning}");
        }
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

#[derive(Clone, Copy)]
pub(crate) enum ConnectionPurpose {
    Startup,
    Maintenance,
}

/// Secure file-backed SQLite connections without applying migrations. Maintenance
/// commands keep their single attempt and the database's existing journal mode.
pub(crate) async fn connect_securely(
    config: &StoreRuntimeConfig,
    purpose: ConnectionPurpose,
) -> Result<DatabaseConnection, DbError> {
    let mut opt = sea_orm::ConnectOptions::new(&config.database_path);
    let attempts = match purpose {
        ConnectionPurpose::Startup => {
            let (level, _) = opt.get_sqlx_slow_statements_logging_settings();
            opt.sqlx_slow_statements_logging_settings(level, Duration::from_secs(10));
            MAX_CONNECT_ATTEMPTS
        }
        ConnectionPurpose::Maintenance => 1,
    };
    opt.map_sqlx_sqlite_opts(move |opts| {
        // Only prepare_sqlite_file may create a file, including on retries.
        let opts = opts.create_if_missing(false);
        match purpose {
            ConnectionPurpose::Startup => opts
                .journal_mode(sea_orm::sqlx::sqlite::SqliteJournalMode::Wal)
                .busy_timeout(Duration::from_secs(5))
                .foreign_keys(true),
            ConnectionPurpose::Maintenance => opts,
        }
    });

    let mut backoff = CONNECT_BACKOFF_START;
    let mut attempt = 1;
    let database = loop {
        prepare_sqlite_file(&config.database_path)?;
        match Database::connect(opt.clone()).await {
            Ok(database) => break database,
            Err(err) if attempt >= attempts => return Err(DbError::database(err)),
            Err(err) => {
                tracing::error!("database connection attempt {attempt}/{attempts} failed: {err:?}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(CONNECT_BACKOFF_MAX);
                attempt += 1;
            }
        }
    };

    if !sqlite_has_mode(&config.database_path, "ro")
        && let Some(path) = resolved_sqlite_main_file(&database).await?
    {
        tighten_sqlite_file_permissions(&path)?;
    }
    Ok(database)
}

/// Create the database before SQLite can give it the process's default permissions.
fn prepare_sqlite_file(url: &str) -> Result<(), DbError> {
    let Some(path) = sqlite_file_path_from_url(url) else { return Ok(()) };
    if sqlite_has_mode(url, "ro") {
        return Ok(());
    }

    // SQLx defaults to mode=rw (open existing). Only mode=rwc opts into creation.
    if !sqlite_has_mode(url, "rwc") {
        if path.try_exists()? {
            tighten_sqlite_file_permissions(&path)?;
        }
        return Ok(());
    }
    // Reject invalid query options before creating an empty file.
    url.parse::<sea_orm::sqlx::sqlite::SqliteConnectOptions>().map_err(DbError::database)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(tighten_sqlite_file_permissions(&path)?)
        }
        // The mount may not be ready yet. Leave retries to the connection loop.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub enum AuthInspection {
    Missing,
    LegacySchema,
    Users(Vec<landscape_common::system::auth::UserAccount>),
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
    /// The actual SQLite file after SQLx URL decoding and path resolution.
    pub async fn sqlite_main_file(&self) -> Result<Option<std::path::PathBuf>, DbError> {
        resolved_sqlite_main_file(&self.database).await
    }

    /// Inspect an existing database without startup migrations or permission changes.
    pub async fn inspect_auth(url: &str) -> Result<AuthInspection, DbError> {
        use landscape_common::database::store::ConfigStore;
        use sea_orm::{ConnectionTrait, DbBackend, Statement};

        let Some(path) = sqlite_file_path_from_url(url) else {
            return Ok(AuthInspection::Missing);
        };
        if !path.try_exists()? {
            return Ok(AuthInspection::Missing);
        }
        // Even a read-only WAL connection can create sidecars on a closed database.
        // Never bypass a live WAL or rollback journal: they may contain newer state.
        let path = path.canonicalize()?;
        let sidecar = |suffix: &str| {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            std::path::PathBuf::from(name)
        };
        let wal = sidecar("-wal");
        let has_wal = wal.try_exists()?;
        let offline = !has_wal && !sidecar("-journal").try_exists()?;

        // A read-only WAL reader still builds the shared-memory index if missing.
        // Let SQLite recover committed frames in a private copy in that case.
        let scratch = if has_wal && !sidecar("-shm").try_exists()? {
            let mut builder = tempfile::Builder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                builder.permissions(std::fs::Permissions::from_mode(0o700));
            }
            let dir = builder.tempdir()?;
            tokio::fs::copy(&path, dir.path().join("inspect.db")).await?;
            tokio::fs::copy(wal, dir.path().join("inspect.db-wal")).await?;
            Some(dir)
        } else {
            None
        };
        let copy = scratch.as_ref().map(|dir| dir.path().join("inspect.db"));
        let mut opt = sea_orm::ConnectOptions::new(url);
        opt.max_connections(1).map_sqlx_sqlite_opts(move |opts| {
            let opts = opts.create_if_missing(false).read_only(true).immutable(offline);
            match &copy {
                Some(path) => opts.filename(path),
                None => opts,
            }
        });
        let database = Database::connect(opt).await.map_err(DbError::database)?;
        let has_users = database
            .query_one(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'",
            ))
            .await
            .map_err(DbError::database)?
            .is_some();
        if !has_users {
            return Ok(AuthInspection::LegacySchema);
        }
        let users = UserRepository::new(database).list().await?;
        Ok(AuthInspection::Users(users))
    }

    pub async fn new(config: &StoreRuntimeConfig) -> Result<Self, DbError> {
        let database = connect_securely(config, ConnectionPurpose::Startup).await?;
        Self::migrate(database).await
    }

    /// Only called on a normal boot of an initialized installation. Check the
    /// selected database's history before applying migrations: a missing mount
    /// or an empty file must never inherit the old default login.
    pub async fn open_existing_installation(
        config: &StoreRuntimeConfig,
        legacy_admin: impl Future<Output = Result<Option<(UserAccount, AuthBootstrapState)>, DbError>>,
    ) -> Result<Self, DbError> {
        let database = connect_securely(config, ConnectionPurpose::Startup).await?;
        let applied =
            crate::rollback::applied_migration_names(&database).await.map_err(DbError::database)?;
        if applied.is_empty()
            || applied.iter().any(|name| name == crate::rollback::AUTH_USERS_MIGRATION_NAME)
        {
            return Self::migrate(database).await;
        }

        // Prepare the hash before taking a write lock. Commit the account and
        // migration history together so a restart cannot lose the upgrade signal.
        let Some((user, state)) = legacy_admin.await? else {
            return Self::migrate(database).await;
        };
        let source = state.source;
        let txn = database.begin().await.map_err(DbError::database)?;
        migration::runner::up_transactional::<Migrator, _>(&txn, None)
            .await
            .map_err(DbError::database)?;
        if !Self::insert_initial_admin_in_tx(&txn, user, state).await? {
            txn.rollback().await.map_err(DbError::database)?;
            return Err(DbError::Conflict);
        }
        txn.commit().await.map_err(DbError::database)?;
        tracing::info!(?source, "Migrated the existing administrator into SQLite");
        Ok(Self { database })
    }

    async fn migrate(database: DatabaseConnection) -> Result<Self, DbError> {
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
    use landscape_common::system::auth::UserConfigError;
    use std::collections::HashSet;

    if !cfg.users.is_empty() {
        let mut user_ids = HashSet::new();
        let mut usernames = HashSet::new();
        let mut has_active_super_admin = false;
        for (i, user) in cfg.users.iter().enumerate() {
            if !user_ids.insert(user.id) {
                return Err(SnapshotError::at(
                    format!("users[{i}].id"),
                    reject(UserConfigError::DuplicateUserId(user.id)),
                ));
            }
            if !usernames.insert(user.username.as_str()) {
                return Err(SnapshotError::at(
                    format!("users[{i}].username"),
                    reject(UserConfigError::UsernameAlreadyExists(user.username.clone())),
                ));
            }
            if user.is_super_admin && !user.is_disabled {
                has_active_super_admin = true;
            }
        }
        if !has_active_super_admin {
            return Err(SnapshotError::at("users", reject(UserConfigError::NoActiveSuperAdmin)));
        }
    }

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
                crate::system_settings::validate_import(&cfg.system_settings)
                    .map_err(|e| SnapshotError::at("system_settings", e))?;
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
                crate::system_settings::replace(txn, &cfg.system_settings).await
                    .map_err(|e| SnapshotError::at("system_settings", e))?;
                crate::auth_signing_keys::clear(txn).await
                    .map_err(|e| SnapshotError::at("auth_signing_keys", e))?;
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

            /// Atomically import an implicit empty startup `InitConfig::default()` UNLESS
            /// the database contains CLI-preprovisioned auth state with no signing keys
            /// and no network tables yet.
            ///
            /// Checks the pre-provisioned condition inside the same SQLite write transaction
            /// as snapshot replacement so a concurrent `landscape auth reset-password` cannot
            /// be wiped between check and truncate. Returns `Ok(true)` if replaced, `Ok(false)`
            /// if skipped to preserve pre-provisioned CLI auth.
            pub async fn replace_implicit_empty_snapshot_unless_cli_preprovisioned(
                &self,
                mut config: InitConfig,
            ) -> Result<bool, DbError> {
                Self::prepare_snapshot(&mut config).map_err(|e| e.source)?;
                let txn = self.database.begin().await.map_err(DbError::database)?;
                let result = async {
                    // Acquire SQLite write lock before checking pre-provisioned state so
                    // concurrent CLI resets serialize strictly before or after this decision.
                    use sea_orm::{ActiveValue::Set, sea_query::OnConflict};
                    crate::system_settings::Entity::insert(crate::system_settings::ActiveModel {
                        key: Set("__startup_lock__".to_string()),
                        value: Set(serde_json::json!(true)),
                        version: Set(1),
                        updated_at: Set(0),
                    })
                    .on_conflict(
                        OnConflict::column(crate::system_settings::Column::Key)
                            .do_nothing()
                            .to_owned(),
                    )
                    .exec_without_returning(&txn)
                    .await
                    .map_err(DbError::database)?;
                    crate::system_settings::Entity::delete_by_id("__startup_lock__".to_string())
                        .exec(&txn)
                        .await
                        .map_err(DbError::database)?;

                    if crate::user::repository::is_auth_only_preprovisioned_in_tx(&txn).await? {
                        return Ok::<bool, SnapshotError>(false);
                    }

                    self.import_init_config_in_transaction(&txn, &mut config).await?;
                    Ok(true)
                }
                .await;

                match result {
                    Ok(true) => {
                        txn.commit().await.map_err(DbError::database)?;
                        Ok(true)
                    }
                    Ok(false) => {
                        let _ = txn.rollback().await;
                        Ok(false)
                    }
                    Err(e) => {
                        let _ = txn.rollback().await;
                        Err(e.source)
                    }
                }
            }
        }
    }
}

async fn resolved_sqlite_main_file(
    database: &DatabaseConnection,
) -> Result<Option<std::path::PathBuf>, DbError> {
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    if database.get_database_backend() != DbBackend::Sqlite {
        return Ok(None);
    }
    let rows = database
        .query_all(Statement::from_string(DbBackend::Sqlite, "PRAGMA database_list"))
        .await
        .map_err(DbError::database)?;
    for row in rows {
        let name: String = row.try_get("", "name").map_err(DbError::database)?;
        if name == "main" {
            let file: String = row.try_get("", "file").map_err(DbError::database)?;
            if !file.is_empty() {
                return Ok(Some(std::path::PathBuf::from(file)));
            }
        }
    }
    Ok(None)
}

define_store!(
    user_store: (UserRepository, users),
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

    #[cfg(unix)]
    #[test]
    fn prepares_custom_sqlite_file_before_connect() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("encoded #.sqlite");
        let url = format!("sqlite://{}/encoded%20%23.sqlite", dir.path().display());
        super::prepare_sqlite_file(&format!("{url}?mode=ro")).unwrap();
        assert!(!path.exists());
        super::prepare_sqlite_file(&format!("{url}?mode=rwc")).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        super::prepare_sqlite_file(&format!("{url}?mode=rw")).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn existing_only_modes_do_not_create_missing_databases() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.db");
        for query in ["?mode=rw", "?mode=ro", ""] {
            let config = StoreRuntimeConfig {
                database_path: format!("sqlite://{}{query}", path.display()),
            };
            assert!(super::db_action(&config, &false, &1).await.is_err());
            assert!(!path.exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn maintenance_connections_create_private_databases_without_full_migrations() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        for action in ["step", "rollback"] {
            let path = dir.path().join(action);
            let config = StoreRuntimeConfig {
                database_path: format!("sqlite://{}?mode=rwc", path.display()),
            };
            if action == "step" {
                super::db_action(&config, &false, &1).await.unwrap();
            } else {
                super::rollback_interactive(&config).await.unwrap();
            }
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            assert!(matches!(
                LandscapeDBServiceProvider::inspect_auth(&config.database_path).await.unwrap(),
                super::AuthInspection::LegacySchema
            ));
        }
    }

    #[tokio::test]
    async fn auth_inspection_reads_uncheckpointed_wal_without_creating_shm() {
        use landscape_common::system::auth::{UserAccount, password::hash_password};
        use sea_orm::ConnectionTrait;

        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("live.db");
        let store = LandscapeDBServiceProvider::file_test_db(&live).await;
        store.database.execute_unprepared("PRAGMA wal_checkpoint(TRUNCATE)").await.unwrap();
        let user = UserAccount::new_super_admin(
            "wal-user".into(),
            "Admin".into(),
            hash_password("StrongPass1").unwrap(),
            false,
        );
        store.user_store().insert(user.clone()).await.unwrap();

        // Simulate a backup taken before the writer's next checkpoint.
        let path = dir.path().join("backup.db");
        std::fs::copy(&live, &path).unwrap();
        let wal = dir.path().join("backup.db-wal");
        std::fs::copy(dir.path().join("live.db-wal"), &wal).unwrap();
        let before = std::fs::read(&wal).unwrap();
        assert!(!before.is_empty());
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let super::AuthInspection::Users(users) =
            LandscapeDBServiceProvider::inspect_auth(&url).await.unwrap()
        else {
            panic!("missing users table")
        };
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].id, user.id);
        assert!(!dir.path().join("backup.db-shm").exists());
        assert_eq!(std::fs::read(wal).unwrap(), before);
    }

    #[tokio::test]
    async fn auth_inspection_leaves_closed_wal_database_without_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        let store = LandscapeDBServiceProvider::file_test_db(&path).await;
        store.database.close().await.unwrap();
        let url = format!("sqlite://{}?mode=rwc", path.display());
        assert!(matches!(
            LandscapeDBServiceProvider::inspect_auth(&url).await.unwrap(),
            super::AuthInspection::Users(_)
        ));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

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

    #[tokio::test]
    async fn init_config_rejects_duplicate_username_and_missing_active_super_admin_with_validation_errors()
     {
        use landscape_common::error::LdApiErrorInfo;
        use landscape_common::system::auth::UserAccount;
        use landscape_common::system::auth::password::hash_password;

        let hash = hash_password("Landscape123").unwrap();
        let u1 = UserAccount::new_super_admin("admin".into(), "A".into(), hash.clone(), false);
        let u2 = UserAccount::new_super_admin("admin".into(), "B".into(), hash.clone(), false);
        let err = LandscapeDBServiceProvider::validate_init_config_can_import(InitConfig {
            users: vec![u1, u2],
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert_eq!(err.error_id(), "auth.username_already_exists");
        assert_eq!(err.http_status_code(), 409);

        let mut regular = UserAccount::new_super_admin("user".into(), "U".into(), hash, false);
        regular.is_super_admin = false;
        let err = LandscapeDBServiceProvider::validate_init_config_can_import(InitConfig {
            users: vec![regular],
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert_eq!(err.error_id(), "auth.no_active_super_admin");
        assert_eq!(err.http_status_code(), 400);
    }

    #[tokio::test]
    async fn init_config_import_clears_auth_signing_keys() {
        use landscape_common::system::auth::JWT_SIGNING_KEY_PURPOSE;

        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider
            .ensure_active_auth_signing_key(JWT_SIGNING_KEY_PURPOSE, || "old-secret".into())
            .await
            .unwrap();
        assert_eq!(
            provider.list_auth_signing_keys(JWT_SIGNING_KEY_PURPOSE).await.unwrap().len(),
            1
        );

        provider.truncate_and_fit_from(Some(InitConfig::default())).await.unwrap();
        assert!(provider.list_auth_signing_keys(JWT_SIGNING_KEY_PURPOSE).await.unwrap().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_only_sqlite_connection_does_not_modify_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("readonly_perms.sqlite");
        let _provider = LandscapeDBServiceProvider::file_test_db(&db_path).await;
        drop(_provider);

        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o400)).unwrap();

        let ro_config = StoreRuntimeConfig {
            database_path: format!("sqlite://{}?mode=ro", db_path.display()),
        };
        let conn = super::connect_securely(&ro_config, super::ConnectionPurpose::Maintenance)
            .await
            .unwrap();
        drop(conn);

        let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o400);
    }
}
