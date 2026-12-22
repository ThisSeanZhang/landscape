use landscape_common::{
    domain::init::{InitConfig, InitConfigError},
    system::config::config_toml_diagnostic,
};
use serde_ignored::Path;
use toml::de::DeTable;

use super::validate_init_config_version;

/// Only file imports are strict. Database reads and the editable system config
/// keep their existing deserializers and compatibility rules.
pub fn parse_and_validate_init_config(content: &str) -> Result<InitConfig, InitConfigError> {
    let document = DeTable::parse(content).map_err(|e| InitConfigError::Invalid {
        reason: config_toml_diagnostic(content, e.span()),
    })?;
    let de = toml::Deserializer::from(document);
    let mut unknown = None;
    let mut record = |path: Path<'_>| {
        unknown.get_or_insert_with(|| field_path(&path));
    };
    let de = serde_ignored::Deserializer::new(de, &mut record);
    let config = serde_path_to_error::deserialize(de).map_err(|e| {
        // TOML's Display includes the input line, which may contain credentials.
        let location = config_toml_diagnostic(content, e.inner().span());
        let path = e.path();
        let reason = if let Some(field) = e.inner().message().strip_prefix("missing field ") {
            format!("{path}: missing field {field} ({location})")
        } else {
            format!("{path}: {location}")
        };
        InitConfigError::Invalid { reason }
    })?;
    validate_init_config_version(&config)?;
    if let Some(path) = unknown {
        return Err(InitConfigError::Invalid { reason: format!("Unknown field: {path}") });
    }
    Ok(config)
}

// Use the same array notation as serde_path_to_error and omit Option wrappers.
fn field_path(path: &Path<'_>) -> String {
    match path {
        Path::Root => String::new(),
        Path::Map { parent, key } => {
            let mut path = field_path(parent);
            if !path.is_empty() {
                path.push('.');
            }
            path.push_str(key);
            path
        }
        Path::Seq { parent, index } => format!("{}[{index}]", field_path(parent)),
        Path::Some { parent }
        | Path::NewtypeStruct { parent }
        | Path::NewtypeVariant { parent } => field_path(parent),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::VERSION;

    fn parse(body: &str) -> Result<InitConfig, InitConfigError> {
        parse_and_validate_init_config(&format!("version = '{VERSION}'\n{body}"))
    }

    #[test]
    fn rejects_unknown_sections_and_nested_fields() {
        let lan = "[[lan_ipv6s]]\nlan_network_id = '00000000-0000-4000-8000-000000000001'\nenable = true\n[lan_ipv6s.config]\n";
        for (body, path) in [
            ("[[wan_link]]".to_owned(), "wan_link"),
            (
                "[[ifaces]]\nname='eth0'\n[[ifaces]]\nname='eth1'\nzone_typ='wan'".to_owned(),
                "ifaces[1].zone_typ",
            ),
            (format!("{lan}ad_intervel = 60"), "lan_ipv6s[0].config.ad_intervel"),
            (
                format!(
                    "{lan}[[lan_ipv6s.config.prefix_groups]]\ngroup_id='home'\nparent={{t='pd', planned_parent_prefix_len=56}}\nra={{pool_index=1, typo=true}}"
                ),
                "lan_ipv6s[0].config.prefix_groups[0].ra.typo",
            ),
        ] {
            let err = parse(&body).unwrap_err();
            assert_eq!(err.to_string(), format!("Invalid init config: Unknown field: {path}"));
        }
    }

    #[test]
    fn invalid_value_has_a_path_and_line_without_file_contents() {
        let error = parse("[[ifaces]]\nname='wan0'\nenable_in_boot='private-value'").unwrap_err();
        let reason = error.to_string();
        assert!(reason.contains("ifaces[0].enable_in_boot"), "{reason}");
        assert!(reason.contains("line 4"), "{reason}");
        assert!(!reason.contains("private-value"));
    }

    #[test]
    fn accepts_aliases_and_preserves_version_mismatch() {
        parse("[config.hostname_registry]").unwrap();
        parse(
            r#"
            [[lan_ipv6s]]
            lan_network_id = "00000000-0000-4000-8000-000000000001"
            enable = true
            [[lan_ipv6s.config.prefix_groups]]
            group_id = "lan"
            parent = { t = "pd", planned_parent_prefix_len = 56 }

            [[gateway_rules]]
            name = "legacy"
            enable = true
            match_rule = { t = "host", domains = ["site.example.com"] }
            upstream = { targets = [{ address = "127.0.0.1", port = 443 }] }
        "#,
        )
        .unwrap();
        assert!(matches!(
            parse_and_validate_init_config("version = '0.0.0'\n[unknown]"),
            Err(InitConfigError::VersionMismatch { .. })
        ));
    }

    #[test]
    fn portal_profiles_with_json_nulls_round_trip_through_toml_export_and_import() {
        let profile: landscape_common::domain::wan::link::PortalProfile =
            serde_json::from_value(serde_json::json!({
                "name": "JSON Null Profile",
                "remark": "Has nested null values",
                "config": {
                    "t": "http",
                    "probe": {
                        "request": {"method": "GET", "url": "http://probe.example.com/ok"},
                        "online": {"t": "json_eq", "path": "/error", "value": null},
                        "login_required": {"t": "status", "code": 302}
                    },
                    "login": [{
                        "name": "login",
                        "request": {
                            "method": "POST",
                            "url": "https://portal.example.com/login",
                            "body": {
                                "t": "json",
                                "value": {
                                    "username": "${username}",
                                    "password": "${password}",
                                    "extra": null,
                                    "nested": [1, null, {"opt": null}]
                                }
                            }
                        },
                        "expect": {"t": "json_eq", "path": "/error", "value": null}
                    }]
                }
            }))
            .unwrap();
        let exported = InitConfig {
            version: VERSION.to_string(),
            portal_profiles: vec![profile.clone()],
            ..Default::default()
        };
        let toml_text = toml::to_string(&exported).unwrap();
        let imported = parse_and_validate_init_config(&toml_text).unwrap();
        assert_eq!(imported.portal_profiles, vec![profile]);
    }
}
