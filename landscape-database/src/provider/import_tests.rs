use super::LandscapeDBServiceProvider as Provider;
use crate::DBId;
use landscape_common::{
    database::{ServiceConfigError as Error, error::DbError, store::ConfigStore},
    domain::{
        ddns::DdnsConfigError,
        flow::FlowRuleConfigError,
        iface::IfaceConfigError,
        init::InitConfig,
        static_nat::error::StaticNatConfigError,
        wan::{link::WanLinkConfigError, shaper::error::WanShaperConfigError},
    },
};
use serde_json::json;

fn snapshot(value: serde_json::Value) -> InitConfig {
    serde_json::from_value(value).unwrap()
}

fn wan() -> InitConfig {
    snapshot(json!({
        "ifaces": [{"name":"wan0", "zone_type":"wan"}],
        "wan_links": [{"attach_iface_name":"wan0","session":{}}]
    }))
}

#[tokio::test]
async fn shaper_content_and_references_are_checked_before_insert() {
    let mut cfg = wan();
    cfg.wan_link_shapers.push(
        serde_json::from_value(json!({
            "link_id": cfg.wan_links[0].id, "enable":true, "egress_kbps":0
        }))
        .unwrap(),
    );
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg.clone()).await,
        Err(DbError::Validation(Error::WanShaper(WanShaperConfigError::InvalidEgressKbps { .. })))
    ));
    cfg.wan_link_shapers[0].egress_kbps = 1000;
    cfg.wan_links.clear();
    let error = Provider::prepare_init_config(cfg.clone()).await.unwrap_err();
    assert!(error.to_string().contains("wan_link_shapers[0].link_id:"), "{error}");
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg).await,
        Err(DbError::Validation(Error::WanShaper(WanShaperConfigError::UnknownReference { .. })))
    ));
}

#[tokio::test]
async fn wan_needs_declared_wan_iface() {
    let mut cfg = wan();
    cfg.ifaces[0].zone_type = landscape_common::domain::iface::IfaceZoneType::Lan;
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg.clone()).await,
        Err(DbError::Validation(Error::Iface(IfaceConfigError::ZoneMismatch { .. })))
    ));
    cfg.ifaces.clear();
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg).await,
        Err(DbError::Validation(Error::Iface(IfaceConfigError::NotFound(_))))
    ));
}

#[tokio::test]
async fn failed_snapshot_validation_rolls_back_and_skips_commit_hook() {
    let db = Provider::mem_test_db().await;
    db.truncate_and_fit_from(Some(wan())).await.unwrap();
    let original = db.wan_link_store().list().await.unwrap();
    let mut cfg = snapshot(json!({"dns_rules":[{
        "name":"test","index":0,"enable":true,"upstream_id":DBId::new_v4(),"flow_id":99
    }]}));
    let result =
        db.truncate_and_fit_from_before_commit(cfg.clone(), || panic!("invalid import")).await;
    assert!(matches!(
        result,
        Err(DbError::Validation(Error::Flow(FlowRuleConfigError::FlowIdNotFound(99))))
    ));
    assert_eq!(db.wan_link_store().list().await.unwrap(), original);
    assert!(db.dns_rule_store().list().await.unwrap().is_empty());
    cfg.dns_rules[0].flow_id = 0;
    db.truncate_and_fit_from(Some(cfg)).await.unwrap();
}

#[tokio::test]
async fn nat_checks_forward_device_reference_and_dynamic_port_range() {
    let mut cfg = wan();
    cfg.wan_links[0].nat.enable = true;
    cfg.wan_links[0].nat.tcp_range = Some(40000..41000);
    let device = DBId::new_v4();
    cfg.static_nat_mappings_v4.push(
        serde_json::from_value(json!({
            "enable":true,"remark":"test","mapping_pair_ports":[{"wan_port":443,"lan_port":80}],
            "lan_target":{"t":"device","device_id":device},"l4_protocols":[6],
            "wan_link_id":cfg.wan_links[0].id,"wan_iface_name":"old"
        }))
        .unwrap(),
    );
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg.clone()).await,
        Err(DbError::Validation(Error::StaticNat(StaticNatConfigError::DeviceNotFound(_))))
    ));
    cfg.enrolled_devices.push(
        serde_json::from_value(json!({
            "id":device,"name":"nas","mac":"02:00:00:00:00:01","ipv4":"192.0.2.1"
        }))
        .unwrap(),
    );
    let mut cfg = Provider::prepare_init_config(cfg).await.unwrap();
    assert_eq!(cfg.static_nat_mappings_v4[0].wan_iface_name.as_deref(), Some("wan0"));
    cfg.static_nat_mappings_v4[0].mapping_pair_ports[0].wan_port = 40001;
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg).await,
        Err(DbError::Validation(Error::StaticNat(StaticNatConfigError::PortConflict {
            port: 40001,
            ..
        })))
    ));
}

#[tokio::test]
async fn snapshot_does_not_rescan_mappings_flows_or_wan_links_per_row() {
    use std::sync::{Arc, Mutex};

    let mut db = Provider::mem_test_db().await;
    let scans = Arc::new(Mutex::new(Vec::new()));
    let observed = scans.clone();
    db.database.set_metric_callback(move |info| {
        let sql = &info.statement.sql;
        if sql.starts_with("SELECT ") && (!sql.contains(" WHERE ") || sql.contains(" IN (")) {
            observed.lock().unwrap().push(sql.clone());
        }
    });
    let mut cfg = wan();
    cfg.wan_links[0].nat.enable = true;
    let device_id = DBId::new_v4();
    cfg.enrolled_devices.push(
        serde_json::from_value(json!({
            "id":device_id,"name":"nas","mac":"02:00:00:00:00:01","ipv4":"192.0.2.1"
        }))
        .unwrap(),
    );
    for i in 1..=8 {
        cfg.flow_rules.push(
            serde_json::from_value(json!({
                "enable":true, "flow_id":i, "remark":"", "flow_targets":[],
                "flow_match_rules":[{"mode":{"t":"ip","ip":format!("192.0.2.{i}"),"prefix_len":32}}]
            }))
            .unwrap(),
        );
        cfg.static_nat_mappings_v4.push(serde_json::from_value(json!({
            "enable":true,"remark":"test","mapping_pair_ports":[{"wan_port":8000+i,"lan_port":80}],
            "lan_target":{"t":"device","device_id":device_id},"l4_protocols":[6],
            "wan_link_id":cfg.wan_links[0].id
        })).unwrap());
    }
    db.truncate_and_fit_from(Some(cfg)).await.unwrap();
    let queries = scans.lock().unwrap();
    let count = |table: &str| {
        let from = format!(" FROM \"{table}\"");
        queries.iter().filter(|sql| sql.contains(&from)).count()
    };
    assert_eq!(count("static_nat_mapping_v4_configs"), 0);
    assert_eq!(count("flow_configs"), 0);
    assert_eq!(count("enrolled_devices"), 1);
    // Chain ID allocation, dynamic ranges and LAN topology each scan once.
    assert_eq!(count("wan_links"), 3);
}

#[tokio::test]
async fn ddns_references_are_checked_without_network_access() {
    let mut cfg = wan();
    let profile = DBId::new_v4();
    cfg.ddns_jobs.push(serde_json::from_value(json!({
        "name":"example","zone_name":"example.org","provider_profile_id":profile,
        "sources":[{"t":"local_wan","family":"ipv4","link_id":cfg.wan_links[0].id,"iface_name":"old"}],
        "records":[{"name":"www"}]
    })).unwrap());
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg.clone()).await,
        Err(DbError::Validation(Error::Ddns(DdnsConfigError::ProviderProfileNotFound(_))))
    ));
    cfg.dns_provider_profiles.push(
        serde_json::from_value(json!({
            "id":profile,"name":" dns ","provider_config": {"cloudflare":{"api_token":"dummy"}}
        }))
        .unwrap(),
    );
    cfg.wan_links.clear();
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg).await,
        Err(DbError::Validation(Error::WanLink(WanLinkConfigError::UnknownReference { .. })))
    ));
}

#[tokio::test]
async fn active_certificate_can_be_restored_with_its_account() {
    use landscape_common::domain::cert::CertConfigError;
    let id = DBId::new_v4();
    let mut cfg = snapshot(json!({
        "cert_accounts": [{"id":id,"name":"account","email":"ops@example.org"}],
        "certs": [{
            "name":"site","status":"valid","domains":[" Example.Org "],
            "cert_type":{"t":"acme","account_id":id}
        }]
    }));
    let prepared = Provider::prepare_init_config(cfg.clone()).await.unwrap();
    assert_eq!(prepared.certs[0].domains, ["example.org"]);
    cfg.cert_accounts.clear();
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg).await,
        Err(DbError::Validation(Error::Cert(CertConfigError::AccountNotFound(_))))
    ));
}

#[tokio::test]
async fn active_static_wan_and_lan_addresses_must_differ_in_both_write_orders() {
    let id = DBId::new_v4();
    let mut cfg = snapshot(json!({
        "ifaces":[{"name":"wan0","zone_type":"wan"}],
        "wan_links":[{"attach_iface_name":"wan0","session":{"v4":{
            "enable":true,"model":{"t":"static","ipv4":"192.0.2.1","ipv4_mask":24}
        }}}],
        "lan_networks":[{"id":id,"name":"home","mode":{"t":"vlan_filtering","vid":10}}],
        "dhcpv4_services":[{"lan_network_id":id,"enable":true,"config":{
            "server_ip_addr":"192.0.2.1","network_mask":24,"ip_range_start":"192.0.2.100"
        }}]
    }));
    let conflict = |err| {
        matches!(
            err,
            DbError::Validation(Error::WanLink(WanLinkConfigError::LanAddressConflict { .. }))
        )
    };
    assert!(conflict(Provider::validate_init_config_can_import(cfg.clone()).await.unwrap_err()));

    let db = Provider::mem_test_db().await;
    cfg.dhcpv4_services[0].enable = false;
    db.truncate_and_fit_from(Some(cfg.clone())).await.unwrap();
    let mut dhcp = db.dhcp_v4_server_store().list().await.unwrap().pop().unwrap();
    dhcp.enable = true;
    assert!(conflict(db.dhcp_v4_server_store().update(dhcp.clone()).await.unwrap_err()));
    dhcp.config.server_ip_addr = "192.0.2.2".parse().unwrap();
    db.dhcp_v4_server_store().update(dhcp).await.unwrap();

    cfg.dhcpv4_services[0].enable = true;
    cfg.wan_links[0].session.v4.enable = false;
    db.truncate_and_fit_from(Some(cfg)).await.unwrap();
    let mut link = db.wan_link_store().list().await.unwrap().pop().unwrap();
    link.session.v4.enable = true;
    assert!(conflict(db.wan_link_store().update(link).await.unwrap_err()));
}

#[tokio::test]
async fn ppp_device_cannot_be_owned_by_a_lan_bridge_in_either_write_order() {
    let mut cfg = wan();
    cfg.wan_links[0].session.kind = serde_json::from_value(json!({
        "t":"pppd","ppp_iface_name":"ppp0","peer_id":"test","password":"test"
    }))
    .unwrap();
    cfg.lan_networks.push(
        serde_json::from_value(json!({
            "name":"home","mode":{"t":"interface","iface_name":"ppp0","create_bridge":true}
        }))
        .unwrap(),
    );
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg.clone()).await,
        Err(DbError::Validation(Error::WanLink(
            WanLinkConfigError::PppIfaceConflictsWithExisting { .. }
        )))
    ));

    let db = Provider::mem_test_db().await;
    let lan = cfg.lan_networks.pop().unwrap();
    db.truncate_and_fit_from(Some(cfg.clone())).await.unwrap();
    assert!(matches!(
        db.lan_network_store().insert(lan.clone()).await,
        Err(DbError::Validation(Error::WanLink(
            WanLinkConfigError::PppIfaceConflictsWithExisting { .. }
        )))
    ));
    cfg.lan_networks.push(lan);
    let link = cfg.wan_links.pop().unwrap();
    db.truncate_and_fit_from(Some(cfg)).await.unwrap();
    assert!(matches!(
        db.wan_link_store().insert(link).await,
        Err(DbError::Validation(Error::LanNetwork(_)))
    ));
}

#[tokio::test]
async fn duplicate_ppp_device_names_are_rejected() {
    let mut cfg = wan();
    let link = &mut cfg.wan_links[0];
    link.session.kind = serde_json::from_value(json!({
        "t":"pppd","ppp_iface_name":"ppp0","peer_id":"test","password":"test"
    }))
    .unwrap();
    let mut other = link.clone();
    other.id = DBId::new_v4();
    cfg.wan_links.push(other);
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg).await,
        Err(DbError::Validation(Error::WanLink(WanLinkConfigError::PppIfaceInUse { .. })))
    ));
}

#[tokio::test]
async fn slaac_defaults_and_global_prefix_slots_are_checked_together() {
    use landscape_common::domain::lan::ipv6::LanIPv6ConfigError;
    let mut cfg = InitConfig::default();
    for (vid, slot) in [(10, 1), (20, 2), (30, 2)] {
        let id = DBId::new_v4();
        cfg.lan_networks.push(
            serde_json::from_value(json!({
                "id":id,"name":format!("lan{vid}"),"mode":{"t":"vlan_filtering","vid":vid}
            }))
            .unwrap(),
        );
        cfg.lan_ipv6s.push(serde_json::from_value(json!({
            "lan_network_id":id,"enable":true,"config":{
                "mode":"slaac","prefix_groups":[{
                    "group_id":format!("lan{vid}"),
                    "parent":{"t":"static","base_prefix":format!("2001:db8:{vid}::"),"parent_prefix_len":56},
                    "ra":{"pool_index":slot}
                }]
            }
        })).unwrap());
    }
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg.clone()).await,
        Err(DbError::Validation(Error::LanIpv6(LanIPv6ConfigError::PrefixSlotOverlap(_))))
    ));
    let error = Provider::prepare_init_config(cfg.clone()).await.unwrap_err().to_string();
    for index in [1, 2] {
        assert!(error.contains(&format!("lan_ipv6s[{index}].config.prefix_groups[0]")), "{error}");
    }
    cfg.lan_ipv6s[2].config.prefix_groups[0].ra.as_mut().unwrap().pool_index = 3;
    Provider::validate_init_config_can_import(cfg.clone()).await.unwrap();
    let mut missing = cfg.clone();
    missing.lan_networks.pop();
    let error = Provider::prepare_init_config(missing).await.unwrap_err();
    assert!(error.to_string().contains("lan_ipv6s[2].lan_network_id:"), "{error}");
    cfg.lan_ipv6s[2].config.ra_flag.managed_address_config = true;
    let error = Provider::prepare_init_config(cfg.clone()).await.unwrap_err();
    assert!(error.to_string().contains("lan_ipv6s[2].config.ra_flag:"), "{error}");
    assert!(matches!(
        Provider::validate_init_config_can_import(cfg).await,
        Err(DbError::Validation(Error::LanIpv6(LanIPv6ConfigError::SlaacRequiresMFlagZero)))
    ));
}
