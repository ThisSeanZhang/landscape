use std::path::Path;

use landscape::sys_service::auth_service::{AuthService, read_initial_admin_password};
use landscape_common::database::store::InternalConfigStore;
use landscape_common::{
    INIT_FILE_NAME, INIT_LOCK_FILE_NAME, LAND_CONFIG, LANDSCAPE_DB_SQLITE_NAME,
    LANDSCAPE_DEFAULT_LAN_NAME, VERSION,
    cli::{
        ConfigCliArgs,
        config::{LanIpv6Mode, WanMode},
        web::WebCommArgs,
    },
    database::store::ConfigStore,
    domain::gateway::{GatewayRuleConfigError, HttpUpstreamRuleConfig, ProxyRequestHeader},
    domain::iface::{DeviceKind, DeviceType, IfaceZoneType, NetworkIfaceConfig, SysIface},
    domain::init::{InitConfig, InitConfigError},
    domain::lan::ipv6::{Ipv6ServiceMode, PrefixParentSource},
    domain::wan::link::WanLinkVlanConfig,
    system::config::RuntimeConfig,
};
use landscape_database::provider::LandscapeDBServiceProvider;

use super::{
    AutoInitOutcome, StartupError, StartupFiles, do_auto_init, prepare_startup_init, run_config_cli,
};

fn physical_iface(name: &str) -> SysIface {
    SysIface {
        iface_name: name.into(),
        index: 2,
        mac: None,
        perm_mac: None,
        dev_type: DeviceType::Ethernet,
        dev_kind: DeviceKind::UnKnow,
        dev_status: Default::default(),
        controller_id: None,
        carrier: true,
        netns_id: None,
        peer_link_id: None,
        vlan_id: None,
        is_wireless: false,
    }
}

async fn no_discovery() -> Vec<SysIface> {
    panic!("unexpected interface discovery")
}

async fn auto_boot(
    home: &Path,
    devices: impl Future<Output = Vec<SysIface>>,
) -> Result<LandscapeDBServiceProvider, StartupError> {
    auto_boot_with_args(home, WebCommArgs::default(), devices).await
}

async fn auto_boot_with_args(
    home: &Path,
    args: WebCommArgs,
    devices: impl Future<Output = Vec<SysIface>>,
) -> Result<LandscapeDBServiceProvider, StartupError> {
    let (config, files) = StartupFiles::load(
        home,
        WebCommArgs { config_dir: Some(home.into()), auto: true, ..args },
    )?;
    let auto_init = do_auto_init(home, &config, &files, devices).await?;
    prepare_startup_init(home, &config, files.init_config, auto_init).await
}

async fn save_sentinel(provider: &LandscapeDBServiceProvider) -> serde_json::Value {
    let store = provider.iface_store();
    store
        .insert(NetworkIfaceConfig::crate_bridge("br-saved".into(), Some(IfaceZoneType::Lan)))
        .await
        .unwrap();
    let saved = store.list().await.unwrap();
    assert_eq!(saved.len(), 1);
    serde_json::to_value(saved).unwrap()
}

#[tokio::test]
async fn auto_without_interfaces_preserves_saved_config_on_restart() {
    let home = tempfile::tempdir().unwrap();
    let first = auto_boot(home.path(), async { vec![] }).await.unwrap();
    assert!(home.path().join(LANDSCAPE_DB_SQLITE_NAME).is_file());
    assert!(home.path().join(INIT_LOCK_FILE_NAME).is_file());
    assert!(!home.path().join(LAND_CONFIG).exists());
    let saved = save_sentinel(&first).await;
    drop(first);

    let second = auto_boot(home.path(), no_discovery()).await.unwrap();
    assert_eq!(serde_json::to_value(second.iface_store().list().await.unwrap()).unwrap(), saved);
}

#[tokio::test]
async fn auto_without_interfaces_does_not_replace_a_custom_database() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("custom.sqlite");
    let existing = LandscapeDBServiceProvider::file_test_db(&path).await;
    let saved = save_sentinel(&existing).await;
    drop(existing);
    std::fs::write(
        home.path().join(LAND_CONFIG),
        format!("[store]\ndatabase_path = 'sqlite://{}?mode=rwc'\n", path.display()),
    )
    .unwrap();

    let db = auto_boot(home.path(), async { vec![] }).await.unwrap();
    assert!(home.path().join(INIT_LOCK_FILE_NAME).is_file());
    assert_eq!(serde_json::to_value(db.iface_store().list().await.unwrap()).unwrap(), saved);
}

#[tokio::test]
async fn auto_without_interfaces_creates_missing_home_for_external_db() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("missing/home");
    let path = root.path().join("external.sqlite");
    let existing = LandscapeDBServiceProvider::file_test_db(&path).await;
    let saved = save_sentinel(&existing).await;
    drop(existing);
    let args = WebCommArgs {
        database_path: Some(format!("sqlite://{}?mode=rwc", path.display())),
        log_output_in_terminal: Some(true),
        ..Default::default()
    };

    assert!(!home.exists());
    let first = auto_boot_with_args(&home, args.clone(), async { vec![] }).await.unwrap();
    assert!(home.is_dir());
    assert!(home.join(INIT_LOCK_FILE_NAME).is_file());
    assert!(!home.join(LANDSCAPE_DB_SQLITE_NAME).exists());
    assert_eq!(serde_json::to_value(first.iface_store().list().await.unwrap()).unwrap(), saved);
    let added = first
        .iface_store()
        .insert(NetworkIfaceConfig::crate_bridge("br-new".into(), Some(IfaceZoneType::Lan)))
        .await
        .unwrap()
        .new;
    drop(first);

    let second = auto_boot_with_args(&home, args, no_discovery()).await.unwrap();
    let rows =
        second.iface_store().find_ids(vec!["br-saved".into(), added.name.clone()]).await.unwrap();
    assert_eq!(serde_json::to_value(rows).unwrap(), serde_json::json!([saved[0], added]));
}

#[tokio::test]
async fn deleting_auto_init_lock_still_resets_saved_config() {
    let home = tempfile::tempdir().unwrap();
    let mut member = physical_iface("eth0");
    member.controller_id = Some(3);
    let first = auto_boot(home.path(), async { vec![member] }).await.unwrap();
    save_sentinel(&first).await;
    drop(first);

    let lock = home.path().join(INIT_LOCK_FILE_NAME);
    std::fs::remove_file(&lock).unwrap();
    let second = auto_boot(home.path(), no_discovery()).await.unwrap();
    assert!(second.iface_store().list().await.unwrap().is_empty());
    assert!(lock.is_file());
}

async fn assert_default_lan(db: &LandscapeDBServiceProvider) {
    let ifaces = db.iface_store().list().await.unwrap();
    let networks = db.lan_network_store().list().await.unwrap();
    let members = db.lan_network_member_store().list().await.unwrap();
    let dhcp = db.dhcp_v4_server_store().list().await.unwrap();
    assert_eq!(ifaces.len(), 1);
    assert_eq!(ifaces[0].name, "eth0");
    assert_eq!(ifaces[0].zone_type, IfaceZoneType::Lan);
    assert!(ifaces[0].enable_in_boot);
    assert_eq!(networks.len(), 1);
    assert_eq!(networks[0].name, LANDSCAPE_DEFAULT_LAN_NAME);
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].iface_name, "eth0");
    assert_eq!(members[0].lan_network_id, networks[0].id);
    assert_eq!(dhcp.len(), 1);
    assert_eq!(dhcp[0].lan_network_id, networks[0].id);
}

async fn assert_empty_lan(db: &LandscapeDBServiceProvider) {
    assert!(db.iface_store().list().await.unwrap().is_empty());
    assert!(db.lan_network_store().list().await.unwrap().is_empty());
    assert!(db.lan_network_member_store().list().await.unwrap().is_empty());
    assert!(db.dhcp_v4_server_store().list().await.unwrap().is_empty());
}

#[tokio::test]
async fn auto_with_eligible_interface_saves_lan_and_dhcp() {
    let home = tempfile::tempdir().unwrap();
    let db = auto_boot(home.path(), async { vec![physical_iface("eth0")] }).await.unwrap();
    assert!(home.path().join(INIT_LOCK_FILE_NAME).is_file());
    assert_default_lan(&db).await;
}

async fn assert_auto_bridge_conflict(home: &Path) {
    use landscape_common::error::LdApiErrorInfo;

    // Inserting the bridge fails after staging a physical interface with the same name.
    let result = auto_boot(home, async { vec![physical_iface(LANDSCAPE_DEFAULT_LAN_NAME)] }).await;
    let Err(StartupError::Database(error)) = result else {
        panic!("expected a LAN bridge name conflict");
    };
    assert_eq!(error.error_id(), "lan_network.iface_in_use");
    assert!(!home.join(INIT_LOCK_FILE_NAME).exists());
}

#[tokio::test]
async fn auto_failure_does_not_mark_initialization_complete() {
    let home = tempfile::tempdir().unwrap();
    assert_auto_bridge_conflict(home.path()).await;
    let path = home.path().join(LANDSCAPE_DB_SQLITE_NAME);
    let db = LandscapeDBServiceProvider::file_test_db(&path).await;
    assert_empty_lan(&db).await;
}

#[tokio::test]
async fn auto_honors_explicit_init_file_only_until_locked() {
    let home = tempfile::tempdir().unwrap();
    let init_file = home.path().join(INIT_FILE_NAME);
    std::fs::write(&init_file, format!("version = '{VERSION}'\n[[ifaces]]\nname = 'from-file'\n"))
        .unwrap();
    let db = auto_boot(home.path(), no_discovery()).await.unwrap();
    let ifaces = db.iface_store().list().await.unwrap();
    assert_eq!(ifaces.len(), 1);
    assert_eq!(ifaces[0].name, "from-file");
    assert!(home.path().join(LAND_CONFIG).is_file());
    let lock = home.path().join(INIT_LOCK_FILE_NAME);
    assert!(lock.is_file());
    drop(db);

    std::fs::write(&lock, "existing lock").unwrap();
    std::fs::write(init_file, "version = [").unwrap();
    let restarted = auto_boot(home.path(), no_discovery()).await.unwrap();
    assert_eq!(restarted.iface_store().list().await.unwrap()[0].name, "from-file");
    assert_eq!(std::fs::read_to_string(lock).unwrap(), "existing lock");
}

#[tokio::test]
async fn generated_single_wan_config_passes_startup_import() {
    let home = tempfile::tempdir().unwrap();
    let args = ConfigCliArgs {
        dir: Some(home.path().to_path_buf()),
        wan_iface: Some("wan0".into()),
        wan_mode: WanMode::Static,
        wan_ip: Some("198.51.100.2/24".into()),
        wan_gateway: Some("198.51.100.1".parse().unwrap()),
        lan_name: Some("Home".into()),
        lan_vid: Some(10),
        lan_member: vec!["lan0".into()],
        lan_ip: Some("192.0.2.1/24".into()),
        lan_dhcp_range: Some("192.0.2.100-192.0.2.150".into()),
        lan_dhcp_lease: Some(600),
        ..Default::default()
    };
    run_config_cli(&args).await.unwrap();
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 1);

    let parsed = landscape::boot::boot_check(home.path()).unwrap().unwrap();
    let init = landscape::boot::prepare_init_config_import(parsed).await.unwrap();
    let lan = &init.lan_networks[0];
    assert_eq!(lan.iface_name(), "ld_sw.10");
    assert_eq!(init.lan_network_members[0].lan_network_id, lan.id);
    assert_eq!(init.dhcpv4_services[0].lan_network_id, lan.id);
    assert_eq!(init.route_wans[0].iface_name, "wan0");
    assert!(init.wan_links[0].nat.enable);
}

#[tokio::test]
async fn generated_vlan_and_slaac_bindings_survive_startup_import() {
    let home = tempfile::tempdir().unwrap();
    let args = ConfigCliArgs {
        dir: Some(home.path().into()),
        wan_iface: Some("wan0".into()),
        wan_vid: Some(41),
        wan_pcp: Some(3),
        wan_pd: true,
        wan_pd_len: Some(56),
        wan_pd_mac: Some("02:00:00:00:00:41".into()),
        lan_name: Some("Home".into()),
        lan_vid: Some(10),
        lan_tagged_member: vec!["lan0".into()],
        lan_ipv6: Some(LanIpv6Mode::Slaac),
        ..Default::default()
    };
    run_config_cli(&args).await.unwrap();
    let parsed = landscape::boot::boot_check(home.path()).unwrap().unwrap();
    let init = landscape::boot::prepare_init_config_import(parsed).await.unwrap();
    let link = &init.wan_links[0];
    assert_eq!(link.vlan, WanLinkVlanConfig::Single { vid: 41, pcp: 3 });
    assert!(link.session.pd_active());
    assert_eq!(link.session.pd.mac.to_string(), "02:00:00:00:00:41");
    let member = &init.lan_network_members[0];
    assert!(member.tagged);
    assert_eq!(member.lan_network_id, init.lan_networks[0].id);
    let slaac = &init.lan_ipv6s[0];
    assert_eq!(slaac.lan_network_id, member.lan_network_id);
    assert_eq!(slaac.config.mode, Ipv6ServiceMode::Slaac);
    assert_eq!(
        slaac.config.prefix_groups[0].parent,
        PrefixParentSource::Pd {
            link_id: link.id,
            depend_iface: "wan0".into(),
            expected_pd_len_snapshot: 56,
        }
    );
}

fn gateway_rule(name: &str) -> HttpUpstreamRuleConfig {
    serde_json::from_value(serde_json::json!({
        "id": uuid::Uuid::new_v4(),
        "name": name,
        "enable": true,
        "domains": [format!("{name}.example.com")],
        "match_rule": { "t": "host" },
        "upstream": {
            "targets": [{ "address": "127.0.0.1", "port": 8080 }]
        }
    }))
    .unwrap()
}

async fn assert_invalid_gateway_import_preserves_existing_state(lock_exists: bool) {
    let home = tempfile::tempdir().unwrap();
    let database_path = home.path().join("existing.sqlite");
    let provider = LandscapeDBServiceProvider::file_test_db(&database_path).await;
    provider
        .iface_store()
        .upsert_unchecked(NetworkIfaceConfig::crate_bridge(
            "br-original".to_string(),
            Some(IfaceZoneType::Lan),
        ))
        .await
        .unwrap();
    provider
        .gateway_http_upstream_store()
        .upsert_unchecked(gateway_rule("original"))
        .await
        .unwrap();
    // Comparing full persisted rows also verifies that update_at was not refreshed.
    let original_ifaces =
        serde_json::to_value(provider.iface_store().list().await.unwrap()).unwrap();
    let original_rules =
        serde_json::to_value(provider.gateway_http_upstream_store().list().await.unwrap()).unwrap();

    let config_path = home.path().join(LAND_CONFIG);
    let config_contents = b"# Existing configuration must survive a rejected import.\n";
    std::fs::write(&config_path, config_contents).unwrap();
    let lock_path = home.path().join(INIT_LOCK_FILE_NAME);
    let lock_contents = b"existing initialization lock\n";
    if lock_exists {
        std::fs::write(&lock_path, lock_contents).unwrap();
    }

    let mut invalid_rule = gateway_rule("replacement");
    invalid_rule.upstream.request_headers = vec![ProxyRequestHeader {
        name: "bad header".to_string(),
        value: "value".to_string(),
    }];
    let import = InitConfig {
        version: VERSION.to_string(),
        gateway_rules: vec![invalid_rule],
        ifaces: vec![NetworkIfaceConfig::crate_bridge(
            "br-replacement".to_string(),
            Some(IfaceZoneType::Lan),
        )],
        ..Default::default()
    };
    let init_path = home.path().join(INIT_FILE_NAME);
    let init_contents = toml::to_string(&import).unwrap();
    std::fs::write(&init_path, &init_contents).unwrap();

    let runtime = RuntimeConfig::new_with_file_config(
        WebCommArgs {
            config_dir: Some(home.path().to_path_buf()),
            database_path: Some(format!("sqlite://{}?mode=rwc", database_path.display())),
            ..Default::default()
        },
        Some(Default::default()),
    );
    // A disabled gateway must not allow an invalid imported rule to replace
    // other services' persisted configuration and leave gateway rules unusable.
    assert!(!runtime.gateway.enable);
    let result =
        prepare_startup_init(home.path(), &runtime, Some(import), AutoInitOutcome::Skipped).await;
    match result {
        Err(StartupError::InitConfig(InitConfigError::GatewayRuleAt(error))) => {
            assert_eq!(error.index, 0);
            assert!(matches!(
                error.source,
                GatewayRuleConfigError::InvalidHeaderName { name } if name == "bad header"
            ));
        }
        Err(other) => {
            panic!("invalid gateway import failed with unexpected error: {other:?}")
        }
        Ok(_) => panic!("invalid gateway import must fail during startup preflight"),
    }

    assert_eq!(
        serde_json::to_value(provider.iface_store().list().await.unwrap()).unwrap(),
        original_ifaces
    );
    assert_eq!(
        serde_json::to_value(provider.gateway_http_upstream_store().list().await.unwrap()).unwrap(),
        original_rules
    );
    assert_eq!(std::fs::read(&config_path).unwrap(), config_contents);
    assert_eq!(std::fs::read_to_string(&init_path).unwrap(), init_contents);
    if lock_exists {
        assert_eq!(std::fs::read(&lock_path).unwrap(), lock_contents);
    } else {
        assert!(!lock_path.exists(), "rejected imports must not create the initialization lock");
    }
}

#[tokio::test]
async fn invalid_gateway_startup_import_preserves_database_and_files_without_lock() {
    assert_invalid_gateway_import_preserves_existing_state(false).await;
}

#[tokio::test]
async fn invalid_gateway_startup_import_preserves_database_and_existing_lock() {
    assert_invalid_gateway_import_preserves_existing_state(true).await;
}

async fn legacy_auth_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    let config = RuntimeConfig::new(WebCommArgs {
        config_dir: Some(home.path().into()),
        ..Default::default()
    });
    let db = LandscapeDBServiceProvider::new(&config.store).await.unwrap();
    save_sentinel(&db).await;
    // Recreate the dev schema immediately before the users/settings migration.
    landscape_database::provider::db_action(&config.store, &true, &1).await.unwrap();
    landscape::boot::write_init_lock(home.path()).unwrap();
    home
}

async fn boot_auth(home: &Path, args: WebCommArgs) -> AuthService {
    let args = WebCommArgs { config_dir: Some(home.into()), ..args };
    let (config, files) = StartupFiles::load(home, args).unwrap();
    let outcome = do_auto_init(home, &config, &files, no_discovery()).await.unwrap();
    let db = prepare_startup_init(home, &config, files.init_config, outcome).await.unwrap();
    AuthService::bootstrap(home.into(), config.auth, db).await.unwrap()
}

#[tokio::test]
async fn upgrade_preserves_default_login_until_password_change() {
    use landscape_common::system::auth::ChangePasswordRequest;

    let home = legacy_auth_home().await;
    let auth = boot_auth(home.path(), WebCommArgs { auto: true, ..Default::default() }).await;
    assert_eq!(auth.store().iface_store().list().await.unwrap()[0].name, "br-saved");
    assert!(read_initial_admin_password(home.path()).unwrap().is_none());
    let login = auth.login("root", "root").await.unwrap();
    assert!(login.must_change_password);
    let (ctx, _) = auth.verify_token(&login.token).await.unwrap();
    auth.change_password(
        ctx.user_id,
        ChangePasswordRequest {
            current_password: "root".into(),
            new_password: "UpdatedPass1".into(),
            confirm_password: "UpdatedPass1".into(),
        },
    )
    .await
    .unwrap();
    drop(auth);

    let auth = boot_auth(home.path(), WebCommArgs::default()).await;
    assert!(!auth.login("root", "UpdatedPass1").await.unwrap().must_change_password);
    assert!(auth.login("root", "root").await.is_err());
}

#[tokio::test]
async fn upgrade_persists_startup_credentials_only_once() {
    let home = legacy_auth_home().await;
    std::fs::write(
        home.path().join(LAND_CONFIG),
        "[auth]\nadmin_user = 'fromFile'\nadmin_pass = 'OldPassword1'\n",
    )
    .unwrap();
    for (name, pass) in [("ops", "example"), ("rescue", "TemporaryPass1")] {
        let args = WebCommArgs {
            admin_user: Some(name.into()),
            admin_pass: Some(pass.into()),
            ..Default::default()
        };
        let auth = boot_auth(home.path(), args).await;
        let login = auth.login(name, pass).await.unwrap();
        assert!(auth.verify_token(&login.token).await.unwrap().0.startup_override);
        let users = auth.store().user_store().list().await.unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].username, "ops");
        assert!(read_initial_admin_password(home.path()).unwrap().is_none());
    }

    let auth = boot_auth(home.path(), WebCommArgs::default()).await;
    let login = auth.login("ops", "example").await.unwrap();
    assert!(!login.must_change_password);
    assert!(!auth.verify_token(&login.token).await.unwrap().0.startup_override);
    assert!(auth.login("fromFile", "OldPassword1").await.is_err());
}

#[tokio::test]
async fn a_new_temporary_password_can_recover_the_migrated_account() {
    use landscape_common::system::auth::ResetLocalPasswordRequest;
    let home = legacy_auth_home().await;
    std::fs::write(home.path().join(LAND_CONFIG), "[auth]\nadmin_user = 'ops'\n").unwrap();
    // The first upgrade takes the username from TOML and the password from the override.
    let with_pass = |password: &str| WebCommArgs {
        admin_pass: Some(password.into()),
        ..Default::default()
    };
    let auth = boot_auth(home.path(), with_pass("example")).await;
    assert!(auth.login("ops", "example").await.is_ok());
    drop(auth);

    let auth = boot_auth(home.path(), with_pass("RecoveryPass1")).await;
    let login = auth.login("ops", "RecoveryPass1").await.unwrap();
    let (ctx, _) = auth.verify_token(&login.token).await.unwrap();
    let targets = auth.session_info(&ctx).await.unwrap().targets;
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].username, "ops");
    auth.reset_local_password(
        &ctx,
        ResetLocalPasswordRequest {
            user_id: targets[0].id,
            current_password: "RecoveryPass1".into(),
            new_password: "NewLocalPass1".into(),
            confirm_password: "NewLocalPass1".into(),
        },
    )
    .await
    .unwrap();
    drop(auth);

    let auth = boot_auth(home.path(), WebCommArgs::default()).await;
    assert!(!auth.login("ops", "NewLocalPass1").await.unwrap().must_change_password);
    assert!(auth.login("ops", "RecoveryPass1").await.is_err());
    assert!(auth.login("ops", "example").await.is_err());
    assert!(auth.verify_token(&login.token).await.is_err());
}

#[tokio::test]
async fn invalid_legacy_credentials_do_not_consume_the_upgrade() {
    let home = legacy_auth_home().await;
    let path = home.path().join(LAND_CONFIG);
    for (toml, admin_pass) in
        [("[auth]\nadmin_pass = 1234", None), ("[auth", None), ("", Some(String::new()))]
    {
        std::fs::write(&path, toml).unwrap();
        let args = WebCommArgs {
            config_dir: Some(home.path().into()),
            admin_pass,
            ..Default::default()
        };
        let (config, files) = StartupFiles::load(home.path(), args).unwrap();
        let result =
            prepare_startup_init(home.path(), &config, files.init_config, AutoInitOutcome::Skipped)
                .await;
        assert!(result.is_err());
    }
    std::fs::write(path, "[auth]\nadmin_user = 'ops'\nadmin_pass = 'root'\n").unwrap();
    let auth = boot_auth(home.path(), WebCommArgs::default()).await;
    assert!(auth.login("ops", "root").await.unwrap().must_change_password);
    assert!(auth.login("root", "root").await.is_err());
}

#[tokio::test]
async fn missing_or_empty_database_never_inherits_legacy_default_password() {
    for (lock, empty_db) in [(false, false), (false, true), (true, false), (true, true)] {
        let home = tempfile::tempdir().unwrap();
        if lock {
            landscape::boot::write_init_lock(home.path()).unwrap();
        }
        if empty_db {
            std::fs::File::create(home.path().join(LANDSCAPE_DB_SQLITE_NAME)).unwrap();
        }
        let auth = boot_auth(home.path(), WebCommArgs::default()).await;
        let password = read_initial_admin_password(home.path()).unwrap().unwrap();
        assert_ne!(password, "root");
        assert!(auth.login("root", &password).await.unwrap().success);
    }
}

#[tokio::test]
async fn preboot_auth_info_does_not_create_db_or_break_auto_init() {
    use landscape_common::cli::auth::{AuthAction, AuthArgs};

    let home = tempfile::tempdir().unwrap();
    let cli_args = WebCommArgs {
        config_dir: Some(home.path().into()),
        ..Default::default()
    };
    crate::auth::cli::run_cli(home.path(), &cli_args, &AuthArgs { action: AuthAction::Info })
        .await
        .unwrap();

    // `auth info` must not create landscape_db.sqlite before first boot
    assert!(!home.path().join(LANDSCAPE_DB_SQLITE_NAME).exists());

    // Subsequent `--auto` boot succeeds normally
    let db = auto_boot(home.path(), async { vec![physical_iface("eth0")] }).await.unwrap();
    assert_eq!(db.iface_store().list().await.unwrap().len(), 1);
    assert_eq!(db.lan_network_store().list().await.unwrap().len(), 1);
}

async fn provision_ops(home: &Path) {
    use landscape_common::cli::auth::{AuthAction, AuthArgs};

    crate::auth::cli::run_cli(
        home,
        &WebCommArgs {
            config_dir: Some(home.into()),
            ..Default::default()
        },
        &AuthArgs {
            action: AuthAction::ResetPassword {
                user: Some("ops".into()),
                pass: Some("PrebootPass1".into()),
                stdin: false,
                enable: false,
            },
        },
    )
    .await
    .unwrap();
}

async fn assert_ops_boot(home: &Path, auto: bool) {
    let args = WebCommArgs {
        config_dir: Some(home.into()),
        auto,
        ..Default::default()
    };
    let (config, files) = StartupFiles::load(home, args).unwrap();
    let outcome = do_auto_init(home, &config, &files, async {
        assert!(auto, "unexpected interface discovery");
        vec![physical_iface("eth0")]
    })
    .await
    .unwrap();
    let db = prepare_startup_init(home, &config, files.init_config, outcome).await.unwrap();
    assert!(home.join(INIT_LOCK_FILE_NAME).is_file());
    if auto {
        assert_default_lan(&db).await;
    } else {
        assert_empty_lan(&db).await;
    }
    let auth = AuthService::bootstrap(home.into(), config.auth, db).await.unwrap();
    assert!(auth.login("ops", "PrebootPass1").await.unwrap().success);
}

#[tokio::test]
async fn preboot_auth_reset_password_survives_first_boot_with_and_without_auto() {
    for auto in [true, false] {
        let home = tempfile::tempdir().unwrap();
        provision_ops(home.path()).await;
        assert_ops_boot(home.path(), auto).await;
    }
}

#[tokio::test]
async fn auto_failure_rolls_back_lan_and_preserves_preboot_auth_on_retry_with_and_without_auto() {
    use landscape_common::system::auth::JWT_SIGNING_KEY_PURPOSE;

    for retry_auto in [true, false] {
        let home = tempfile::tempdir().unwrap();
        provision_ops(home.path()).await;
        let path = home.path().join(LANDSCAPE_DB_SQLITE_NAME);
        let db = LandscapeDBServiceProvider::file_test_db(&path).await;
        let users = db.user_store().list().await.unwrap();
        let settings = db.list_system_settings().await.unwrap();

        assert_auto_bridge_conflict(home.path()).await;
        assert_empty_lan(&db).await;
        assert_eq!(db.user_store().list().await.unwrap(), users);
        assert_eq!(db.list_system_settings().await.unwrap(), settings);
        assert!(db.list_auth_signing_keys(JWT_SIGNING_KEY_PURPOSE).await.unwrap().is_empty());
        drop(db);

        assert_ops_boot(home.path(), retry_auto).await;
    }
}

#[tokio::test]
async fn auth_reset_password_rejects_shadowed_top_level_user_or_pass_flags() {
    use landscape_common::cli::auth::{AuthAction, AuthArgs};

    let home = tempfile::tempdir().unwrap();
    let shadowed_args = WebCommArgs {
        config_dir: Some(home.path().into()),
        admin_user: Some("alice".into()),
        admin_pass: Some("StrongPass1".into()),
        ..Default::default()
    };
    let err = crate::auth::cli::run_cli_with_argv(
        home.path(),
        &shadowed_args,
        &AuthArgs {
            action: AuthAction::ResetPassword {
                user: None,
                pass: None,
                stdin: false,
                enable: false,
            },
        },
        &[
            "landscape".into(),
            "--user".into(),
            "alice".into(),
            "--pass".into(),
            "StrongPass1".into(),
            "auth".into(),
            "reset-password".into(),
        ],
    )
    .await
    .unwrap_err();
    assert!(matches!(err, landscape::sys_service::auth_service::AuthCliError::InvalidUsage(_)));

    assert!(crate::auth::cli::has_shadowed_auth_flags_in_argv([
        "landscape",
        "--pass=StrongPass1",
        "auth",
        "reset-password",
    ]));
    assert!(!crate::auth::cli::has_shadowed_auth_flags_in_argv([
        "landscape",
        "auth",
        "reset-password",
        "--user",
        "alice",
        "--pass",
        "StrongPass1",
    ]));
}

#[tokio::test]
async fn failed_preboot_auth_reset_password_does_not_create_db_or_break_auto_init() {
    use landscape_common::cli::auth::{AuthAction, AuthArgs};

    let home = tempfile::tempdir().unwrap();
    let cli_args = WebCommArgs {
        config_dir: Some(home.path().into()),
        ..Default::default()
    };

    // Weak password must fail BEFORE creating landscape_db.sqlite.
    let err = crate::auth::cli::run_cli_with_argv(
        home.path(),
        &cli_args,
        &AuthArgs {
            action: AuthAction::ResetPassword {
                user: Some("ops".into()),
                pass: Some("weak".into()),
                stdin: false,
                enable: false,
            },
        },
        &["landscape".into(), "auth".into(), "reset-password".into()],
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        landscape::sys_service::auth_service::AuthCliError::Password(
            landscape_common::system::auth::PasswordChangeError::PasswordTooWeak
        )
    ));
    assert!(!home.path().join(LANDSCAPE_DB_SQLITE_NAME).exists());

    // Subsequent `--auto` boot succeeds cleanly and sets 0600 permissions on SQLite.
    let db = auto_boot(home.path(), async { vec![physical_iface("eth0")] }).await.unwrap();
    assert_eq!(db.iface_store().list().await.unwrap().len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(home.path().join(LANDSCAPE_DB_SQLITE_NAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}
