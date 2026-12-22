use landscape_common::database::store::InternalConfigStore;
use landscape_common::{
    INIT_FILE_NAME, INIT_LOCK_FILE_NAME, LAND_CONFIG, VERSION,
    cli::{
        ConfigCliArgs,
        config::{LanIpv6Mode, WanMode},
        web::WebCommArgs,
    },
    database::store::ConfigStore,
    domain::gateway::{GatewayRuleConfigError, HttpUpstreamRuleConfig, ProxyRequestHeader},
    domain::iface::{IfaceZoneType, NetworkIfaceConfig},
    domain::init::{InitConfig, InitConfigError},
    domain::lan::ipv6::{IPv6ServiceMode, PrefixParentSource},
    domain::wan::link::WanLinkVlanConfig,
    system::config::RuntimeConfig,
};
use landscape_database::provider::LandscapeDBServiceProvider;

use super::{StartupError, prepare_startup_init, run_config_cli};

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
    assert_eq!(slaac.config.mode, IPv6ServiceMode::Slaac);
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
    let result = prepare_startup_init(home.path(), &runtime, Some(import)).await;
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
