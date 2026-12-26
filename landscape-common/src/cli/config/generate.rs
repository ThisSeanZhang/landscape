use std::{collections::HashSet, net::Ipv4Addr};

use crate::{
    VERSION,
    domain::iface::{CreateDevType, IfaceLifecycle, IfaceZoneType, NetworkIfaceConfig, WifiMode},
    domain::init::InitConfig,
    domain::lan::network::is_valid_member_name,
    utils::time::get_f64_timestamp,
};

use super::{
    BASE_ENABLED_SERVICES, ConfigCliArgs, ConfigCliError, KNOWN_SERVICES, LAN_SERVICES,
    WAN_SERVICES, WanMode,
};

impl ConfigCliArgs {
    /// Build the [`InitConfig`] described by these arguments.
    ///
    /// `--wan-iface` and `--lan-name` independently enable the WAN and LAN.
    /// Flags belonging to an absent side are silently ignored.
    pub fn build_init_config(&self) -> Result<InitConfig, ConfigCliError> {
        let enabled = self.resolve_enabled_services()?;
        let now = get_f64_timestamp();
        let mut init = InitConfig { version: VERSION.to_string(), ..Default::default() };

        self.apply_system_config(&mut init, &enabled)?;
        self.apply_wan_config(&mut init, &enabled, now)?;
        self.apply_lan_config(&mut init, &enabled, now)?;
        self.apply_external_ifaces(&mut init, now)?;
        Ok(init)
    }

    fn apply_external_ifaces(&self, init: &mut InitConfig, now: f64) -> Result<(), ConfigCliError> {
        let mut seen = HashSet::new();
        for name in &self.external_iface {
            if !seen.insert(name) {
                continue;
            }
            if !is_valid_member_name(name) {
                return Err(ConfigCliError::InvalidExternalIface(name.clone()));
            }
            // PPP sessions and LAN bridges can own names without a separate iface entry.
            if init.ifaces.iter().any(|iface| iface.name == *name)
                || init.wan_links.iter().any(|link| link.section_iface_name() == name)
                || init.lan_networks.iter().any(|lan| lan.iface_name() == *name)
            {
                return Err(ConfigCliError::ConflictingExternalIface(name.clone()));
            }
            init.ifaces.push(external_iface(name, IfaceZoneType::Undefined, now));
        }
        Ok(())
    }

    fn apply_system_config(
        &self,
        init: &mut InitConfig,
        enabled: &[&str],
    ) -> Result<(), ConfigCliError> {
        let mut validated_user = None;
        if let Some(user) = &self.admin_user {
            if user.is_empty() {
                return Err(ConfigCliError::EmptyAdminCredential("admin-user"));
            }
            if crate::system::auth::password::validate_username(user).is_err() {
                return Err(ConfigCliError::InvalidAdminUsername(user.clone()));
            }
            validated_user = Some(user.clone());
        }
        if let Some(pass) = &self.admin_pass {
            if pass.is_empty() {
                return Err(ConfigCliError::EmptyAdminCredential("admin-pass"));
            }
            if pass.len() > crate::system::auth::password::MAX_PASSWORD_BYTES {
                return Err(ConfigCliError::AdminPasswordTooLong(
                    crate::system::auth::password::MAX_PASSWORD_BYTES,
                ));
            }
            let username =
                validated_user.unwrap_or_else(|| crate::DEFAULT_ADMIN_USERNAME.to_string());
            let hash = crate::system::auth::password::hash_password(pass)
                .map_err(|e| ConfigCliError::AdminPasswordHash(e.to_string()))?;
            init.users.push(crate::system::auth::UserAccount::new_super_admin(
                username,
                crate::DEFAULT_ADMIN_NICKNAME.to_string(),
                hash,
                false,
            ));
        } else if let Some(user) = validated_user {
            // Only a non-secret username hint (no password provided).
            init.config.auth.admin_user = Some(user);
        }
        // An omitted time setting inherits the runtime default.
        if enabled.contains(&"time") {
            init.config.time.enabled = Some(true);
        } else if self.disable.iter().any(|service| service == "time") {
            init.config.time.enabled = Some(false);
        }
        Ok(())
    }

    fn resolve_enabled_services(&self) -> Result<Vec<&'static str>, ConfigCliError> {
        for name in self.enable.iter().chain(self.disable.iter()) {
            if !KNOWN_SERVICES.contains(&name.as_str()) {
                return Err(ConfigCliError::UnknownService(name.clone()));
            }
        }
        for name in &self.enable {
            if self.disable.contains(name) {
                return Err(ConfigCliError::ConflictingService(name.clone()));
            }
        }

        let mut enabled: Vec<&'static str> = BASE_ENABLED_SERVICES.to_vec();
        if matches!(self.wan_mode, WanMode::Pppoe | WanMode::Pppd) {
            enabled.push("mss-clamp");
        }
        for name in &self.enable {
            let known = KNOWN_SERVICES.iter().find(|k| **k == name.as_str()).unwrap();
            if !enabled.contains(known) {
                enabled.push(*known);
            }
        }
        enabled.retain(|name| !self.disable.iter().any(|d| d.as_str() == *name));
        if self.wan_iface.is_none() {
            enabled.retain(|name| !WAN_SERVICES.contains(name));
        }
        if self.lan_name.is_none() {
            enabled.retain(|name| !LAN_SERVICES.contains(name));
        }

        Ok(enabled)
    }
}

pub(super) fn external_iface(name: &str, zone_type: IfaceZoneType, now: f64) -> NetworkIfaceConfig {
    NetworkIfaceConfig {
        name: name.to_string(),
        lifecycle: IfaceLifecycle::External,
        create_dev_type: CreateDevType::NoNeedToCreate,
        controller_name: None,
        zone_type,
        enable_in_boot: true,
        wifi_mode: WifiMode::default(),
        xps_rps: None,
        update_at: now,
    }
}

pub(super) fn parse_ipv4_cidr(raw: &str) -> Result<(Ipv4Addr, u8), ConfigCliError> {
    let (ip, prefix) =
        raw.split_once('/').ok_or_else(|| ConfigCliError::InvalidCidr(raw.into()))?;
    let ip = ip
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| ConfigCliError::InvalidIp(ip.trim().to_string()))?;
    let prefix = prefix
        .trim()
        .parse::<u8>()
        .map_err(|_| ConfigCliError::InvalidPrefix(prefix.trim().to_string()))?;
    if prefix > 32 {
        return Err(ConfigCliError::InvalidPrefix(prefix.to_string()));
    }
    Ok((ip, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cli::config::{DEFAULT_LAN_IP, DEFAULT_PPPD_IFACE, DEFAULT_PPPOE_MTU, LanIpv6Mode},
        domain::lan::ipv6::PrefixParentSource,
        domain::lan::network::LanNetworkMode,
        domain::static_nat::{config::StaticMapPair, config4::StaticNat4Target},
        domain::wan::{
            link::{WanLinkIpv4Model, WanLinkKind, WanLinkVlanConfig},
            pppd::PPPoEPlugin,
        },
    };

    fn base_args() -> ConfigCliArgs {
        ConfigCliArgs {
            wan_iface: Some("eth0".to_string()),
            lan_name: Some("br_lan".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn default_dhcp_generation_matches_expected_shape() {
        let init = base_args().build_init_config().unwrap();

        assert_eq!(init.version, VERSION);
        assert_eq!(init.ifaces.len(), 1);
        assert_eq!(init.ifaces[0].name, "eth0");
        assert_eq!(init.ifaces[0].zone_type, IfaceZoneType::Wan);
        assert_eq!(init.lan_networks[0].name, "br_lan");
        assert_eq!(
            init.lan_networks[0].mode,
            LanNetworkMode::Interface {
                iface_name: "br_lan".to_string(),
                create_bridge: true
            }
        );

        assert_eq!(init.wan_links.len(), 1);
        let link = &init.wan_links[0];
        assert_eq!(link.vlan, WanLinkVlanConfig::None);
        assert!(!link.session.pd.enable);
        assert!(init.lan_ipv6s.is_empty());
        assert_eq!(link.attach_iface_name, "eth0");
        assert!(matches!(link.session.kind, WanLinkKind::Ethernet));
        assert!(link.session.v4.enable);
        assert!(matches!(
            &link.session.v4.model,
            WanLinkIpv4Model::DhcpClient { default_router: true, .. }
        ));

        assert_eq!(init.lan_networks.len(), 1);
        let restored: InitConfig = toml::from_str(&toml::to_string(&init).unwrap()).unwrap();
        assert_eq!(restored.lan_networks, init.lan_networks);
        assert_eq!(init.dhcpv4_services[0].lan_network_id, init.lan_networks[0].id);
        assert_eq!(init.dhcpv4_services.len(), 1);
        let dhcp = &init.dhcpv4_services[0].config;
        assert_eq!(dhcp.server_ip_addr, Ipv4Addr::new(192, 168, 5, 1));
        assert_eq!(dhcp.network_mask, 24);
        assert_eq!(dhcp.ip_range_start, Ipv4Addr::new(192, 168, 5, 100));

        assert!(link.nat.enable);
        assert_eq!(init.route_wans.len(), 1);
        assert!(init.lan_networks[0].enable_routing);
        assert!(!link.mss.enable);
        assert!(!link.firewall.enable);
    }

    #[test]
    fn omitted_wan_iface_builds_lan_only() {
        let args = ConfigCliArgs {
            wan_iface: None,
            lan_name: Some("br_lan".to_string()),
            ..Default::default()
        };
        let init = args.build_init_config().unwrap();

        assert!(init.ifaces.iter().all(|iface| iface.zone_type != IfaceZoneType::Wan));
        assert!(init.wan_links.is_empty());
        assert!(init.route_wans.is_empty());
        assert!(init.lan_networks[0].enable_routing);
        assert_eq!(init.dhcpv4_services.len(), 1);
    }

    #[test]
    fn omitting_wan_and_lan_builds_empty_config() {
        let args = ConfigCliArgs::default();
        let init = args.build_init_config().unwrap();

        assert!(init.ifaces.is_empty());
        assert!(init.wan_links.is_empty());
        assert!(init.route_wans.is_empty());
        assert!(!init.lan_networks.iter().any(|lan| lan.enable_routing));
        assert!(init.dhcpv4_services.is_empty());
        assert!(init.static_nat_mappings_v4.is_empty());
        assert_eq!(init.version, VERSION);
    }

    #[test]
    fn external_ifaces_are_unassigned_and_deduplicated_without_wan_or_lan() {
        let args = ConfigCliArgs {
            external_iface: vec!["trunk0".into(), "eth1".into(), "trunk0".into()],
            lan_member: vec!["eth1".into()], // Ignored without --lan-name.
            ..Default::default()
        };
        let init = args.build_init_config().unwrap();
        assert_eq!(init.ifaces.len(), 2);
        for (iface, name) in init.ifaces.iter().zip(["trunk0", "eth1"]) {
            assert_eq!(iface.name, name);
            assert_eq!(iface.zone_type, IfaceZoneType::Undefined);
            assert_eq!(iface.lifecycle, IfaceLifecycle::External);
            assert_eq!(iface.create_dev_type, CreateDevType::NoNeedToCreate);
            assert!(iface.controller_name.is_none());
        }
        assert!(init.wan_links.is_empty());
        assert!(init.lan_networks.is_empty());
        assert!(init.lan_network_members.is_empty());
        assert!(init.dhcpv4_services.is_empty());
        assert!(init.route_wans.is_empty());
    }

    #[test]
    fn external_ifaces_reject_invalid_and_reserved_names() {
        for name in ["", "lo", "ld_sw", "ld_sw.10", "bad name", "a/b", "0123456789abcdef"] {
            let args = ConfigCliArgs {
                external_iface: vec![name.into()],
                ..Default::default()
            };
            assert!(matches!(
                args.build_init_config(),
                Err(ConfigCliError::InvalidExternalIface(n)) if n == name
            ));
        }
    }

    #[test]
    fn external_ifaces_cannot_reuse_assigned_devices_but_can_match_a_vlan_display_name() {
        let mut args = ConfigCliArgs {
            wan_mode: WanMode::Pppd,
            pppoe_username: Some("user".into()),
            pppoe_password: Some("pass".into()),
            lan_member: vec!["eth1".into()],
            ..base_args()
        };
        for name in ["eth0", "ppp0", "eth1", "br_lan"] {
            args.external_iface = vec![name.into()];
            assert!(matches!(
                args.build_init_config(),
                Err(ConfigCliError::ConflictingExternalIface(n)) if n == name
            ));
        }
        args.lan_vid = Some(10);
        args.external_iface = vec!["br_lan".into()];
        args.build_init_config().unwrap();
    }

    #[test]
    fn wan_only_omits_lan_bridge_dhcp_and_route_lan() {
        let args = ConfigCliArgs {
            wan_iface: Some("eth0".to_string()),
            lan_name: None,
            ..Default::default()
        };
        let init = args.build_init_config().unwrap();

        assert_eq!(init.ifaces.len(), 1);
        assert_eq!(init.ifaces[0].name, "eth0");
        assert_eq!(init.ifaces[0].zone_type, IfaceZoneType::Wan);

        assert_eq!(init.dhcpv4_services.len(), 0);
        assert!(!init.lan_networks.iter().any(|lan| lan.enable_routing));
        assert!(init.wan_links[0].nat.enable);
        assert_eq!(init.route_wans.len(), 1);
        assert!(init.static_nat_mappings_v4.is_empty());
    }

    #[test]
    fn wan_only_ignores_lan_scoped_flags() {
        let cases: Vec<ConfigCliArgs> = vec![
            ConfigCliArgs {
                wan_iface: Some("eth0".to_string()),
                lan_vid: Some(10),
                ..Default::default()
            },
            ConfigCliArgs {
                wan_iface: Some("eth0".to_string()),
                lan_member: vec!["eth1".to_string()],
                ..Default::default()
            },
            ConfigCliArgs {
                wan_iface: Some("eth0".to_string()),
                no_lan_dhcp: true,
                ..Default::default()
            },
            ConfigCliArgs {
                wan_iface: Some("eth0".to_string()),
                lan_dhcp_range: Some("192.168.5.10".to_string()),
                ..Default::default()
            },
            ConfigCliArgs {
                wan_iface: Some("eth0".to_string()),
                lan_dhcp_lease: Some(3600),
                ..Default::default()
            },
            ConfigCliArgs {
                wan_iface: Some("eth0".to_string()),
                lan_ip: Some("10.0.0.1/24".to_string()),
                ..Default::default()
            },
        ];
        for args in cases {
            let init = args.build_init_config().unwrap();
            assert_eq!(init.ifaces.len(), 1, "only the WAN interface is written");
            assert!(init.dhcpv4_services.is_empty());
            assert!(init.lan_networks.is_empty());
        }
    }

    #[test]
    fn wan_only_strips_explicit_lan_service() {
        let args = ConfigCliArgs {
            wan_iface: Some("eth0".to_string()),
            enable: vec!["route-lan".to_string()],
            ..Default::default()
        };
        let init = args.build_init_config().unwrap();
        assert!(!init.lan_networks.iter().any(|lan| lan.enable_routing));
        assert!(init.wan_links[0].nat.enable);
        assert_eq!(init.route_wans.len(), 1);
    }

    #[test]
    fn admin_credentials_land_in_hashed_users_without_plaintext() {
        let mut args = base_args();
        args.admin_user = Some("admin".to_string());
        args.admin_pass = Some("secret".to_string());

        let init = args.build_init_config().unwrap();
        assert_eq!(init.config.auth.admin_user, None);
        assert_eq!(init.config.auth.admin_pass, None);
        assert_eq!(init.users.len(), 1);
        assert_eq!(init.users[0].username, "admin");
        assert!(init.users[0].is_super_admin);
        assert!(crate::system::auth::password::verify_password(
            "secret",
            &init.users[0].password_hash
        ));

        let init = base_args().build_init_config().unwrap();
        assert_eq!(init.config.auth.admin_user, None);
        assert_eq!(init.config.auth.admin_pass, None);
        assert!(init.users.is_empty());
    }

    #[test]
    fn partial_admin_credentials_are_allowed() {
        let mut args = base_args();
        args.admin_pass = Some("secret".to_string());
        let init = args.build_init_config().unwrap();
        assert_eq!(init.config.auth.admin_user, None);
        assert_eq!(init.config.auth.admin_pass, None);
        assert_eq!(init.users.len(), 1);
        assert_eq!(init.users[0].username, crate::DEFAULT_ADMIN_USERNAME);
        assert!(crate::system::auth::password::verify_password(
            "secret",
            &init.users[0].password_hash
        ));

        let mut user_only = base_args();
        user_only.admin_user = Some("operator".to_string());
        let init = user_only.build_init_config().unwrap();
        assert_eq!(init.config.auth.admin_user.as_deref(), Some("operator"));
        assert_eq!(init.config.auth.admin_pass, None);
        assert!(init.users.is_empty());
    }

    #[test]
    fn empty_admin_credentials_are_rejected() {
        let mut args = base_args();
        args.admin_user = Some(String::new());
        assert!(matches!(
            args.build_init_config(),
            Err(ConfigCliError::EmptyAdminCredential("admin-user"))
        ));

        let mut args = base_args();
        args.admin_pass = Some(String::new());
        assert!(matches!(
            args.build_init_config(),
            Err(ConfigCliError::EmptyAdminCredential("admin-pass"))
        ));
    }

    #[test]
    fn static_nat_pairs_become_one_local_tcp_mapping() {
        let mut args = base_args();
        args.wan_mode = WanMode::Static;
        args.wan_ip = Some("203.0.113.2/24".to_string());
        args.wan_gateway = Some(Ipv4Addr::new(203, 0, 113, 1));
        args.static_nat = vec!["22:22".to_string(), "6443:16443".to_string()];

        let init = args.build_init_config().unwrap();
        assert_eq!(init.static_nat_mappings_v4.len(), 1);
        let mapping = &init.static_nat_mappings_v4[0];
        assert!(mapping.enable);
        assert_eq!(mapping.wan_iface_name.as_deref(), Some("eth0"));
        assert_eq!(mapping.wan_link_id, Some(init.wan_links[0].id));
        assert_eq!(
            mapping.mapping_pair_ports,
            vec![
                StaticMapPair { wan_port: 22, lan_port: 22 },
                StaticMapPair { wan_port: 6443, lan_port: 16443 }
            ]
        );
        assert_eq!(mapping.lan_target, Some(StaticNat4Target::Local));
        assert_eq!(mapping.l4_protocols, vec![6]);
    }

    #[test]
    fn static_nat_attaches_to_pppd_iface() {
        let mut args = base_args();
        args.wan_mode = WanMode::Pppd;
        args.pppoe_username = Some("user".to_string());
        args.pppoe_password = Some("pass".to_string());
        args.static_nat = vec!["22:22".to_string()];

        let init = args.build_init_config().unwrap();
        assert_eq!(init.static_nat_mappings_v4[0].wan_iface_name.as_deref(), Some("ppp0"));
    }

    #[test]
    fn static_nat_without_wan_iface_is_ignored() {
        let args = ConfigCliArgs {
            lan_name: Some("br_lan".to_string()),
            static_nat: vec!["22:22".to_string()],
            ..Default::default()
        };
        let init = args.build_init_config().unwrap();
        assert!(init.static_nat_mappings_v4.is_empty());
    }

    #[test]
    fn invalid_static_nat_is_rejected() {
        let mut args = base_args();
        args.static_nat = vec!["22".to_string()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidStaticNat(_))));

        args.static_nat = vec!["a:b".to_string()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidStaticNat(_))));

        // Port 0 is rejected by the mapping validation.
        args.static_nat = vec!["0:22".to_string()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidStaticNatConfig(_))));

        // Duplicate WAN ports would produce conflicting DNAT rules.
        args.static_nat = vec!["22:22".to_string(), "22:8080".to_string()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidStaticNatConfig(_))));
    }

    #[test]
    fn static_nat_wan_port_in_nat_dynamic_range_is_rejected() {
        let mut args = base_args();
        args.static_nat = vec!["40000:22".to_string()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidStaticNatConfig(_))));

        let err = args.build_init_config().unwrap_err().to_string();
        assert!(err.contains("overlaps with dynamic"), "got: {err}");
    }

    #[test]
    fn static_nat_dynamic_range_check_requires_nat_service() {
        let mut args = base_args();
        args.disable = vec!["nat".to_string()];
        args.static_nat = vec!["40000:22".to_string()];

        let init = args.build_init_config().unwrap();
        assert!(!init.wan_links[0].nat.enable);
        assert_eq!(init.static_nat_mappings_v4.len(), 1);
        assert_eq!(init.static_nat_mappings_v4[0].mapping_pair_ports[0].wan_port, 40000);
    }

    #[test]
    fn wan_mode_none_omits_wan_iface_and_wan_services() {
        let args = ConfigCliArgs {
            wan_iface: None,
            wan_mode: WanMode::None,
            lan_name: Some("br_lan".to_string()),
            ..Default::default()
        };
        let init = args.build_init_config().unwrap();

        assert!(init.ifaces.iter().all(|iface| iface.zone_type != IfaceZoneType::Wan));
        assert!(init.wan_links.is_empty());
        assert!(init.route_wans.is_empty());
        assert!(init.lan_networks[0].enable_routing);
    }

    #[test]
    fn lan_only_strips_explicit_wan_service() {
        let args = ConfigCliArgs {
            wan_mode: WanMode::None,
            lan_name: Some("br_lan".to_string()),
            enable: vec!["nat".to_string()],
            ..Default::default()
        };
        let init = args.build_init_config().unwrap();
        assert!(init.wan_links.is_empty());
        assert!(init.lan_networks[0].enable_routing);
    }

    #[test]
    fn lan_only_disable_route_lan_is_respected() {
        let args = ConfigCliArgs {
            wan_mode: WanMode::None,
            lan_name: Some("br_lan".to_string()),
            disable: vec!["route-lan".to_string()],
            ..Default::default()
        };
        let init = args.build_init_config().unwrap();
        assert!(!init.lan_networks.iter().any(|lan| lan.enable_routing));
        assert_eq!(init.dhcpv4_services.len(), 1);
    }

    #[test]
    fn wan_mode_none_with_iface_registers_wan_without_address() {
        let args = ConfigCliArgs {
            wan_iface: Some("eth0".to_string()),
            wan_mode: WanMode::None,
            lan_name: Some("br_lan".to_string()),
            ..Default::default()
        };
        let init = args.build_init_config().unwrap();

        let wan = init.ifaces.iter().find(|iface| iface.name == "eth0").unwrap();
        assert_eq!(wan.zone_type, IfaceZoneType::Wan);
        assert_eq!(init.wan_links.len(), 1);
        let link = &init.wan_links[0];
        assert!(!link.session.v4.enable);
        assert!(matches!(link.session.v4.model, WanLinkIpv4Model::Nothing));
        assert!(link.nat.enable);
        assert_eq!(init.route_wans.len(), 1);
        assert_eq!(init.route_wans[0].iface_name, "eth0");
        assert!(init.lan_networks[0].enable_routing);
        assert_eq!(init.dhcpv4_services.len(), 1);
    }

    #[test]
    fn pppd_without_wan_iface_omits_wan_services() {
        let args = ConfigCliArgs {
            wan_iface: None,
            wan_mode: WanMode::Pppd,
            lan_name: Some("br_lan".to_string()),
            pppoe_username: Some("user".to_string()),
            pppoe_password: Some("pass".to_string()),
            ..Default::default()
        };
        let init = args.build_init_config().unwrap();

        assert!(init.wan_links.is_empty(), "no service may reference the uncreated ppp0");
        assert!(init.route_wans.is_empty());
        assert!(init.lan_networks[0].enable_routing);
    }

    #[test]
    fn wan_requires_a_valid_port_and_a_distinct_static_gateway() {
        let mut args = base_args();
        for name in ["lo", "ld_sw", "ld_sw.10", "eth/0", "1234567890123456"] {
            args.wan_iface = Some(name.into());
            assert!(
                matches!(args.build_init_config(), Err(ConfigCliError::InvalidWanConfig(_))),
                "{name}"
            );
        }
        args.wan_iface = Some("123456789012345".into());
        args.build_init_config().unwrap();
        args.wan_mode = WanMode::Static;
        args.wan_ip = Some("192.0.2.1/24".into());
        args.wan_gateway = Some(Ipv4Addr::new(192, 0, 2, 1));
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidWanConfig(_))));
    }

    #[test]
    fn static_options_require_static_mode_only_when_wan_is_present() {
        for mode in [WanMode::Dhcp, WanMode::Pppoe, WanMode::Pppd, WanMode::None] {
            let mut args = base_args();
            args.wan_mode = mode;
            args.wan_ip = Some("192.0.2.2/24".into());
            args.wan_gateway = Some(Ipv4Addr::new(192, 0, 2, 1));
            args.wan_ipv6 = Some("2001:db8::2".parse().unwrap());
            assert!(matches!(
                args.build_init_config(),
                Err(ConfigCliError::RequiresStaticWan("wan-ip"))
            ));
            args.wan_ip = None;
            assert!(matches!(
                args.build_init_config(),
                Err(ConfigCliError::RequiresStaticWan("wan-gateway"))
            ));
            args.wan_gateway = None;
            assert!(matches!(
                args.build_init_config(),
                Err(ConfigCliError::RequiresStaticWan("wan-ipv6"))
            ));
            args.wan_iface = None;
            assert!(args.build_init_config().unwrap().wan_links.is_empty());
        }
    }

    #[test]
    fn static_mode_requires_ip_and_gateway() {
        let mut args = base_args();
        args.wan_mode = WanMode::Static;
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::MissingWanIp)));

        args.wan_ip = Some("203.0.113.2/24".to_string());
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::MissingWanGateway)));

        args.wan_gateway = Some(Ipv4Addr::new(203, 0, 113, 1));
        let init = args.build_init_config().unwrap();
        match &init.wan_links[0].session.v4.model {
            WanLinkIpv4Model::Static { ipv4, ipv4_mask, default_router_ip, .. } => {
                assert_eq!(*ipv4, Some(Ipv4Addr::new(203, 0, 113, 2)));
                assert_eq!(*ipv4_mask, Some(24));
                assert_eq!(*default_router_ip, Some(Ipv4Addr::new(203, 0, 113, 1)));
            }
            other => panic!("unexpected v4 model: {other:?}"),
        }
    }

    #[test]
    fn pppoe_mode_builds_native_link() {
        let mut args = base_args();
        args.wan_mode = WanMode::Pppoe;
        args.pppoe_username = Some("user".to_string());
        args.pppoe_password = Some("pass".to_string());
        args.pppoe_ac_name = Some("ac".to_string());

        let init = args.build_init_config().unwrap();
        assert_eq!(init.wan_links.len(), 1);
        let link = &init.wan_links[0];
        assert!(link.mss.enable, "pppoe defaults to mss-clamp");
        assert!(link.session.v4.enable);
        assert!(matches!(link.session.v4.model, WanLinkIpv4Model::Ipcp { default_router: true }));
        match &link.session.kind {
            WanLinkKind::PppoeNative { username, password, requested_mru, ac_name, .. } => {
                assert_eq!(username, "user");
                assert_eq!(password, "pass");
                assert_eq!(*requested_mru as u32, DEFAULT_PPPOE_MTU);
                assert_eq!(ac_name.as_deref(), Some("ac"));
            }
            other => panic!("unexpected link kind: {other:?}"),
        }
    }

    #[test]
    fn native_pppoe_validates_mtu_before_narrowing() {
        let mut args = ConfigCliArgs {
            wan_mode: WanMode::Pppoe,
            pppoe_username: Some("user".into()),
            pppoe_password: Some("pass".into()),
            ..base_args()
        };
        for mtu in [0, 575, 1493, 70_000, u32::MAX] {
            args.pppoe_mtu = mtu;
            assert!(matches!(
                args.build_init_config(),
                Err(ConfigCliError::InvalidPppoeMtu(value)) if value == mtu
            ));
        }
        for mtu in [576, 1480, 1492] {
            args.pppoe_mtu = mtu;
            let init = args.build_init_config().unwrap();
            assert!(matches!(
                init.wan_links[0].session.kind,
                WanLinkKind::PppoeNative { requested_mru, .. } if u32::from(requested_mru) == mtu
            ));
        }
    }

    #[test]
    fn pppd_mode_builds_pppd_link_and_targets_ppp_iface() {
        let mut args = base_args();
        args.wan_mode = WanMode::Pppd;
        args.pppoe_username = Some("user".to_string());
        args.pppoe_password = Some("pass".to_string());

        let init = args.build_init_config().unwrap();
        assert_eq!(init.wan_links.len(), 1);
        let link = &init.wan_links[0];
        assert_eq!(link.attach_iface_name, "eth0");
        assert!(link.session.v4.enable);
        assert!(matches!(link.session.v4.model, WanLinkIpv4Model::Ipcp { default_router: true }));
        match &link.session.kind {
            WanLinkKind::Pppd { ppp_iface_name, peer_id, password, plugin, .. } => {
                assert_eq!(ppp_iface_name, DEFAULT_PPPD_IFACE);
                assert_eq!(peer_id, "user");
                assert_eq!(password, "pass");
                assert!(matches!(plugin, PPPoEPlugin::RpPppoe));
            }
            other => panic!("unexpected link kind: {other:?}"),
        }

        assert!(link.nat.enable);
        assert_eq!(init.route_wans[0].iface_name, DEFAULT_PPPD_IFACE);
        assert!(link.mss.enable, "pppd defaults to mss-clamp");
    }

    #[test]
    fn pppoe_credentials_are_required() {
        let mut args = base_args();
        args.wan_mode = WanMode::Pppoe;
        assert!(matches!(
            args.build_init_config(),
            Err(ConfigCliError::MissingPppoeCredentials("pppoe"))
        ));

        args.wan_mode = WanMode::Pppd;
        assert!(matches!(
            args.build_init_config(),
            Err(ConfigCliError::MissingPppoeCredentials("pppd"))
        ));
    }

    #[test]
    fn unknown_service_is_rejected() {
        let mut args = base_args();
        args.enable = vec!["dns".to_string()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::UnknownService(_))));
    }

    #[test]
    fn conflicting_service_is_rejected() {
        let mut args = base_args();
        args.enable = vec!["nat".to_string()];
        args.disable = vec!["nat".to_string()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::ConflictingService(_))));
    }

    #[test]
    fn time_sync_is_global_and_only_set_explicitly() {
        let mut args = ConfigCliArgs::default();
        assert_eq!(args.build_init_config().unwrap().config.time.enabled, None);

        args.enable.push("time".into());
        assert_eq!(args.build_init_config().unwrap().config.time.enabled, Some(true));

        args.disable.push("time".into());
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::ConflictingService(_))));

        args.enable.clear();
        assert_eq!(args.build_init_config().unwrap().config.time.enabled, Some(false));
    }

    #[test]
    fn disable_and_enable_adjust_defaults() {
        let mut args = base_args();
        args.disable = vec!["nat".to_string(), "route-lan".to_string()];
        args.enable = vec!["firewall".to_string()];
        let init = args.build_init_config().unwrap();

        assert!(!init.wan_links[0].nat.enable);
        assert!(!init.lan_networks.iter().any(|lan| lan.enable_routing));
        assert!(init.wan_links[0].firewall.enable);
        assert!(!init.wan_links[0].mss.enable, "dhcp does not default mss-clamp");
    }

    #[test]
    fn mss_clamp_defaults_only_for_ppp_modes() {
        for mode in [WanMode::Dhcp, WanMode::Static] {
            let mut args = base_args();
            args.wan_mode = mode;
            if mode == WanMode::Static {
                args.wan_ip = Some("203.0.113.2/24".to_string());
                args.wan_gateway = Some(Ipv4Addr::new(203, 0, 113, 1));
            }
            let init = args.build_init_config().unwrap();
            assert!(!init.wan_links[0].mss.enable, "{mode:?} must not default mss-clamp");
        }

        for mode in [WanMode::Pppoe, WanMode::Pppd] {
            let mut args = base_args();
            args.wan_mode = mode;
            args.pppoe_username = Some("user".to_string());
            args.pppoe_password = Some("pass".to_string());
            let init = args.build_init_config().unwrap();
            assert!(init.wan_links[0].mss.enable, "{mode:?} must default mss-clamp");
        }
    }

    #[test]
    fn mss_clamp_can_be_explicitly_enabled_for_dhcp() {
        let mut args = base_args();
        args.enable = vec!["mss-clamp".to_string()];
        let init = args.build_init_config().unwrap();
        assert!(init.wan_links[0].mss.enable);
    }

    #[test]
    fn single_wan_vlan_checks_vid_priority_and_pppd() {
        let mut args = base_args();
        for (vid, pcp) in [(1, None), (4094, Some(7))] {
            args.wan_vid = Some(vid);
            args.wan_pcp = pcp;
            let init = args.build_init_config().unwrap();
            assert_eq!(
                init.wan_links[0].vlan,
                WanLinkVlanConfig::Single { vid, pcp: pcp.unwrap_or(0) }
            );
        }
        for (vid, pcp) in [(0, 0), (4095, 0), (41, 8)] {
            args.wan_vid = Some(vid);
            args.wan_pcp = Some(pcp);
            assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidWanConfig(_))));
        }
        args.wan_vid = None;
        args.wan_pcp = Some(0);
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::MissingWanVid)));

        args.wan_vid = Some(41);
        args.pppoe_username = Some("user".into());
        args.pppoe_password = Some("pass".into());
        args.wan_mode = WanMode::Pppoe;
        let init = args.build_init_config().unwrap();
        assert_eq!(init.wan_links[0].vlan, WanLinkVlanConfig::Single { vid: 41, pcp: 0 });
        args.wan_mode = WanMode::Pppd;
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidWanConfig(_))));
    }

    #[test]
    fn tagged_members_share_lan_identity_and_reject_conflicting_roles() {
        let mut args = ConfigCliArgs {
            lan_member: vec!["lan0".into()],
            lan_tagged_member: vec!["lan1".into(), "lan1".into(), "lan2".into()],
            ..base_args()
        };
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::MissingLanVid)));
        args.lan_vid = Some(10);
        let init = args.build_init_config().unwrap();
        let members: Vec<_> = init
            .lan_network_members
            .iter()
            .map(|m| {
                assert_eq!(m.lan_network_id, init.lan_networks[0].id);
                (m.iface_name.as_str(), m.tagged)
            })
            .collect();
        assert_eq!(members, [("lan0", false), ("lan1", true), ("lan2", true)]);
        assert_eq!(init.ifaces.len(), 4);
        args.lan_tagged_member = vec!["lan0".into()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::ConflictingLanMember(_))));
        for name in ["eth0", "ld_sw", "ld_sw.10"] {
            args.lan_tagged_member = vec![name.into()];
            assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidLanMember(_))));
        }
    }

    #[test]
    fn pd_only_wan_uses_local_unicast_identity_and_respects_default_route() {
        let mut args = ConfigCliArgs {
            wan_mode: WanMode::None,
            wan_pd: true,
            no_wan_default_route: true,
            ..base_args()
        };
        let init = args.build_init_config().unwrap();
        let session = &init.wan_links[0].session;
        assert!(!session.ipv4_active());
        assert!(session.pd_active());
        assert!(!session.pd.default_router);
        assert!(session.pd.mac.is_local() && session.pd.mac.is_unicast());
        for mac in ["00:00:00:00:00:00", "01:00:00:00:00:01", "1:2:3:4:5:6", "zz:00:00:00:00:01"] {
            args.wan_pd_mac = Some(mac.into());
            assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidPdMac)));
        }
        args.wan_pd_mac = None;
        for len in [55, 65] {
            args.wan_pd_len = Some(len);
            assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidWanConfig(_))));
        }
        args.wan_pd_len = Some(64);
        args.build_init_config().unwrap();
        args.lan_ipv6 = Some(LanIpv6Mode::Slaac);
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InsufficientPdSpace)));
    }

    #[test]
    fn slaac_uses_the_pppd_session_and_tracks_the_pd_length() {
        let mut args = ConfigCliArgs {
            wan_mode: WanMode::Pppd,
            pppoe_username: Some("user".into()),
            pppoe_password: Some("pass".into()),
            pppd_iface: "ppp9".into(),
            lan_ipv6: Some(LanIpv6Mode::Slaac),
            no_lan_dhcp: true,
            ..base_args()
        };
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::MissingSlaacParent)));
        args.wan_pd = true;
        for len in [None, Some(56), Some(63)] {
            args.wan_pd_len = len;
            let init = args.build_init_config().unwrap();
            let link = &init.wan_links[0];
            assert!(link.session.pd.default_router);
            let group = &init.lan_ipv6s[0].config.prefix_groups[0];
            assert_eq!(
                group.parent,
                PrefixParentSource::Pd {
                    link_id: link.id,
                    depend_iface: "ppp9".into(),
                    expected_pd_len_snapshot: len.unwrap_or(60),
                }
            );
            assert_eq!(group.ra.as_ref().unwrap().pool_index, 1);
        }
        args.wan_iface = None;
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::MissingSlaacParent)));
    }

    #[test]
    fn lan_vid_selects_vlan_filtering_and_preserves_bindings() {
        let args = ConfigCliArgs {
            lan_name: Some("Home".to_string()),
            lan_vid: Some(10),
            lan_member: vec!["lan0".to_string()],
            ..base_args()
        };
        let init = args.build_init_config().unwrap();
        let lan = &init.lan_networks[0];
        assert_eq!(lan.name, "Home");
        assert_eq!(lan.mode, LanNetworkMode::VlanFiltering { vid: 10, pcp: 0 });
        assert_eq!(lan.iface_name(), "ld_sw.10");
        assert!(lan.enable_routing);
        let member = &init.lan_network_members[0];
        assert_eq!(member.iface_name, "lan0");
        assert!(!member.tagged);
        assert_eq!(member.lan_network_id, lan.id);
        assert_eq!(init.dhcpv4_services[0].lan_network_id, lan.id);
    }

    #[test]
    fn lan_vid_checks_vlan_id_boundaries() {
        let mut args = base_args();
        for vid in [1, 4094] {
            args.lan_vid = Some(vid);
            assert_eq!(args.build_init_config().unwrap().lan_networks[0].vid(), Some(vid));
        }
        for vid in [0, 4095] {
            args.lan_vid = Some(vid);
            assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidLanVid(_))));
        }
    }

    #[test]
    fn vlan_members_can_match_the_display_name_but_not_the_switch_or_wan() {
        let mut args = ConfigCliArgs {
            lan_name: Some("lan0".to_string()),
            lan_vid: Some(10),
            lan_member: vec!["lan0".to_string()],
            ..base_args()
        };
        args.build_init_config().unwrap();
        for member in ["ld_sw", "ld_sw.10", "eth0"] {
            args.lan_member = vec![member.to_string()];
            assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidLanMember(_))));
        }
    }

    #[test]
    fn lan_members_join_network_without_legacy_bridge() {
        let mut args = base_args();
        args.lan_member = vec!["eth1".to_string(), "eth2".to_string(), "eth1".to_string()];
        let init = args.build_init_config().unwrap();

        let bridges: Vec<_> = init.ifaces.iter().filter(|iface| iface.name == "br_lan").collect();
        assert!(bridges.is_empty());
        let eth1 = init.ifaces.iter().find(|iface| iface.name == "eth1").unwrap();
        assert!(eth1.controller_name.is_none());
        assert_eq!(eth1.zone_type, IfaceZoneType::Lan);
        assert_eq!(init.lan_network_members.len(), 2);
        assert!(
            init.lan_network_members
                .iter()
                .all(|m| !m.tagged && m.lan_network_id == init.lan_networks[0].id)
        );
        assert_eq!(
            init.ifaces.iter().filter(|iface| iface.name == "eth1").count(),
            1,
            "duplicate members must be deduplicated"
        );
    }

    #[test]
    fn lan_member_cannot_be_wan_or_lan_bridge() {
        let mut args = base_args();
        args.lan_member = vec!["eth0".to_string()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidLanMember(_))));

        args.lan_member = vec!["br_lan".to_string()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidLanMember(_))));

        args.lan_member = vec!["ld_sw".to_string()];
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidLanMember(_))));
    }

    #[test]
    fn lan_dhcp_can_be_disabled() {
        let mut args = base_args();
        args.no_lan_dhcp = true;
        let init = args.build_init_config().unwrap();
        assert_eq!(init.lan_networks.len(), 1);
        assert!(init.dhcpv4_services.is_empty());
    }

    #[test]
    fn explicit_lan_ip_requires_dhcp_even_when_equal_to_default() {
        let mut args = base_args();
        args.no_lan_dhcp = true;
        args.lan_ip = Some(DEFAULT_LAN_IP.into());
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::LanIpWithoutDhcp)));

        args.lan_name = None;
        assert!(args.build_init_config().unwrap().lan_networks.is_empty());
    }

    #[test]
    fn dhcp_options_require_an_enabled_server_only_when_lan_is_present() {
        let mut args = base_args();
        args.no_lan_dhcp = true;
        args.lan_dhcp_range = Some("192.168.5.100".into());
        args.lan_dhcp_lease = Some(3600);
        assert!(matches!(
            args.build_init_config(),
            Err(ConfigCliError::DhcpOptionWithoutDhcp("lan-dhcp-range"))
        ));
        args.lan_dhcp_range = None;
        assert!(matches!(
            args.build_init_config(),
            Err(ConfigCliError::DhcpOptionWithoutDhcp("lan-dhcp-lease"))
        ));
        args.lan_name = None;
        assert!(args.build_init_config().unwrap().dhcpv4_services.is_empty());
    }

    #[test]
    fn generated_pool_excludes_the_server_even_on_small_subnets() {
        let mut args = base_args();
        let ip = |last| Ipv4Addr::new(10, 0, 0, last);
        for (cidr, start, end) in [
            ("10.0.0.1/24", 100, None),
            ("10.0.0.100/24", 101, None),
            ("10.0.0.254/24", 1, Some(254)),
            ("10.0.0.1/30", 2, None),
            ("10.0.0.2/30", 1, Some(2)),
        ] {
            args.lan_ip = Some(cidr.into());
            let init = args.build_init_config().unwrap();
            let pool = &init.dhcpv4_services[0].config;
            assert_eq!(
                (pool.ip_range_start, pool.ip_range_end),
                (ip(start), end.map(ip)),
                "{cidr}"
            );
        }
        args.lan_ip = Some("255.255.255.255/32".into());
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidDhcpConfig(_))));
    }

    #[test]
    fn explicit_pool_may_end_at_the_server_but_must_not_include_it() {
        let mut args = base_args();
        args.lan_ip = Some("10.0.0.100/24".into());
        for range in ["10.0.0.100", "10.0.0.50", "10.0.0.50-10.0.0.101"] {
            args.lan_dhcp_range = Some(range.into());
            assert!(
                matches!(args.build_init_config(), Err(ConfigCliError::InvalidDhcpConfig(_))),
                "{range}"
            );
        }
        args.lan_dhcp_range = Some("10.0.0.50-10.0.0.100".into());
        args.build_init_config().unwrap();
    }

    #[test]
    fn explicit_dhcp_range_and_lease_are_applied() {
        let mut args = base_args();
        args.lan_dhcp_range = Some("192.168.5.50-192.168.5.80".to_string());
        args.lan_dhcp_lease = Some(3600);
        let init = args.build_init_config().unwrap();

        let dhcp = &init.dhcpv4_services[0].config;
        assert_eq!(dhcp.ip_range_start, Ipv4Addr::new(192, 168, 5, 50));
        assert_eq!(dhcp.ip_range_end, Some(Ipv4Addr::new(192, 168, 5, 80)));
        assert_eq!(dhcp.address_lease_time, Some(3600));
    }

    #[test]
    fn invalid_dhcp_range_is_rejected() {
        let mut args = base_args();
        args.lan_dhcp_range = Some("192.168.5.200-192.168.5.10".to_string());
        assert!(matches!(args.build_init_config(), Err(ConfigCliError::InvalidDhcpConfig(_))));
    }
}
