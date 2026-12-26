use std::net::IpAddr;
use std::ops::Range;

use uuid::Uuid;

use crate::domain::ddns::IpFamily;
use crate::domain::wan::ipv6_pd::config::DEFAULT_EXPECTED_PD_LEN;
use crate::domain::wan::pppd::PPPoEPlugin;
use crate::net::MacAddr;

use super::{
    WanHealthProbeConfig, WanLinkConfig, WanLinkHealthCheckConfig, WanLinkIpv4Model, WanLinkKind,
};

/// Default MRU requested from the AC when the stored kind config carries 0.
pub const DEFAULT_REQUESTED_MRU: u16 = 1492;
/// Default MSS clamp size, matching the legacy per-iface service default.
pub const DEFAULT_CLAMP_SIZE: u16 = 1492;
/// Default port range for every NAT protocol, matching `NatConfig::default`.
pub const DEFAULT_NAT_PORT_RANGE_START: u16 = 32768;
pub const DEFAULT_NAT_PORT_RANGE_END: u16 = 65535;
/// Default health-check cadence, in seconds between probe rounds.
pub const DEFAULT_HEALTH_INTERVAL_SECS: u16 = 10;
/// Default per-probe timeout, in milliseconds.
pub const DEFAULT_HEALTH_TIMEOUT_MS: u16 = 1000;
/// Default consecutive failed rounds before flipping to `Unhealthy`.
pub const DEFAULT_HEALTH_FAILURE_THRESHOLD: u32 = 3;
/// Default consecutive successful rounds required to recover.
pub const DEFAULT_HEALTH_RECOVERY_THRESHOLD: u32 = 3;
/// Default number of targets that must answer per round.
pub const DEFAULT_HEALTH_RELIABILITY: u32 = 1;

fn default_nat_port_range() -> Range<u16> {
    DEFAULT_NAT_PORT_RANGE_START..DEFAULT_NAT_PORT_RANGE_END
}

/// A [`WanLinkConfig`] with service-level defaults filled in: this is what
/// the link service consumes to start its sub-services. Sections that are
/// optional in the stored JSON (because the migration writes `null`) become
/// concrete values with the legacy per-service defaults here.
#[derive(Debug, Clone)]
pub struct WanLinkRuntimeConfig {
    pub id: Uuid,
    pub name: String,
    pub attach_iface_name: String,
    /// Immutable eBPF chain slot of the link (1..=1023): the identity
    /// the dataplane-facing services key their eBPF control on.
    pub link_chain_id: u16,
    pub kind: RuntimeWanLinkKind,
    pub v4: WanLinkIpv4RuntimeConfig,
    pub pd: WanLinkPdRuntimeConfig,
    pub nat: WanLinkNatRuntimeConfig,
    pub firewall: WanLinkFirewallRuntimeConfig,
    pub mss: WanLinkMssRuntimeConfig,
    /// IPv4 and IPv6 share the stored settings, but run independently.
    pub health_check: WanLinkHealthCheckRuntimeConfig,
    pub health_check_v6: WanLinkHealthCheckRuntimeConfig,
}

impl WanLinkRuntimeConfig {
    pub fn from_config(config: &WanLinkConfig) -> Self {
        let kind = match &config.session.kind {
            WanLinkKind::Ethernet => RuntimeWanLinkKind::Ethernet,
            WanLinkKind::Pppd { ppp_iface_name, peer_id, password, ac, plugin } => {
                RuntimeWanLinkKind::Pppd {
                    ppp_iface_name: ppp_iface_name.clone(),
                    peer_id: peer_id.clone(),
                    password: password.clone(),
                    ac: ac.clone(),
                    plugin: plugin.clone(),
                }
            }
            WanLinkKind::PppoeNative {
                username,
                password,
                requested_mru,
                ac_name,
                lcp_echo_interval,
                redial_backoff_base_secs,
            } => RuntimeWanLinkKind::PppoeNative {
                username: username.clone(),
                password: password.clone(),
                requested_mru: if *requested_mru == 0 {
                    DEFAULT_REQUESTED_MRU
                } else {
                    *requested_mru
                },
                ac_name: ac_name.clone(),
                lcp_echo_interval: *lcp_echo_interval,
                redial_backoff_base_secs: *redial_backoff_base_secs,
            },
        };

        Self {
            id: config.id,
            name: config.name.clone(),
            attach_iface_name: config.attach_iface_name.clone(),
            link_chain_id: config.link_chain_id,
            kind,
            v4: WanLinkIpv4RuntimeConfig {
                enable: config.session.v4.enable,
                model: config.session.ipv4_model(),
            },
            pd: WanLinkPdRuntimeConfig {
                enable: config.session.pd_active(),
                default_router: config.session.pd.default_router,
                mac: config.session.pd.mac,
                expected_pd_len: config
                    .session
                    .pd
                    .expected_pd_len
                    .unwrap_or(DEFAULT_EXPECTED_PD_LEN),
            },
            nat: WanLinkNatRuntimeConfig {
                enable: config.nat.enable,
                tcp_range: config.nat.tcp_range.clone().unwrap_or_else(default_nat_port_range),
                udp_range: config.nat.udp_range.clone().unwrap_or_else(default_nat_port_range),
                icmp_in_range: config
                    .nat
                    .icmp_in_range
                    .clone()
                    .unwrap_or_else(default_nat_port_range),
            },
            firewall: WanLinkFirewallRuntimeConfig { enable: config.firewall.enable },
            mss: WanLinkMssRuntimeConfig {
                enable: config.mss.enable,
                clamp_size: config.mss.clamp_size.unwrap_or(DEFAULT_CLAMP_SIZE),
            },
            health_check: WanLinkHealthCheckRuntimeConfig::from_config(
                &config.health_check,
                IpFamily::Ipv4,
            ),
            health_check_v6: WanLinkHealthCheckRuntimeConfig::from_config(
                &config.health_check,
                IpFamily::Ipv6,
            ),
        }
    }

    /// The iface the per-link sections (nat / mss / firewall / pd) operate
    /// on: the ppp device for pppd links (it carries the public address),
    /// the attach iface for ethernet and native PPPoE links.
    pub fn section_iface_name(&self) -> &str {
        match &self.kind {
            RuntimeWanLinkKind::Pppd { ppp_iface_name, .. } => ppp_iface_name,
            RuntimeWanLinkKind::Ethernet | RuntimeWanLinkKind::PppoeNative { .. } => {
                &self.attach_iface_name
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum RuntimeWanLinkKind {
    Ethernet,
    Pppd {
        ppp_iface_name: String,
        peer_id: String,
        password: String,
        ac: Option<String>,
        plugin: PPPoEPlugin,
    },
    PppoeNative {
        username: String,
        password: String,
        requested_mru: u16,
        ac_name: Option<String>,
        lcp_echo_interval: Option<u32>,
        redial_backoff_base_secs: Option<u64>,
    },
}

/// The v4 model needs no default filling beyond what serde already applied,
/// but is kept as a runtime section for symmetry with the other sections.
#[derive(Debug, Clone)]
pub struct WanLinkIpv4RuntimeConfig {
    pub enable: bool,
    pub model: WanLinkIpv4Model,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanLinkPdRuntimeConfig {
    pub enable: bool,
    pub default_router: bool,
    pub mac: MacAddr,
    pub expected_pd_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanLinkNatRuntimeConfig {
    pub enable: bool,
    pub tcp_range: Range<u16>,
    pub udp_range: Range<u16>,
    pub icmp_in_range: Range<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WanLinkFirewallRuntimeConfig {
    pub enable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WanLinkMssRuntimeConfig {
    pub enable: bool,
    pub clamp_size: u16,
}

/// Health-check settings and targets for one address family.
#[derive(Debug, Clone, PartialEq)]
pub struct WanLinkHealthCheckRuntimeConfig {
    pub enable: bool,
    pub probe: RuntimeWanHealthProbe,
    pub interval_secs: u16,
    pub timeout_ms: u16,
    pub failure_threshold: u32,
    pub recovery_threshold: u32,
    pub reliability: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RuntimeWanHealthProbe {
    Icmp {
        /// An enabled check with no explicit targets probes only the gateway.
        targets: Vec<IpAddr>,
        probe_gateway: bool,
    },
}

impl WanLinkHealthCheckRuntimeConfig {
    pub fn from_config(config: &WanLinkHealthCheckConfig, family: IpFamily) -> Self {
        let WanHealthProbeConfig::Icmp { targets, probe_gateway } = &config.probe;
        let targets: Vec<_> = targets
            .iter()
            .copied()
            .filter(|ip| match family {
                IpFamily::Ipv4 => ip.is_ipv4(),
                IpFamily::Ipv6 => ip.is_ipv6(),
            })
            .collect();
        Self {
            enable: config.enable && (!targets.is_empty() || *probe_gateway),
            probe: RuntimeWanHealthProbe::Icmp { targets, probe_gateway: *probe_gateway },
            interval_secs: config.interval_secs.unwrap_or(DEFAULT_HEALTH_INTERVAL_SECS),
            timeout_ms: config.timeout_ms.unwrap_or(DEFAULT_HEALTH_TIMEOUT_MS),
            failure_threshold: config
                .failure_threshold
                .map(u32::from)
                .unwrap_or(DEFAULT_HEALTH_FAILURE_THRESHOLD),
            recovery_threshold: config
                .recovery_threshold
                .map(u32::from)
                .unwrap_or(DEFAULT_HEALTH_RECOVERY_THRESHOLD),
            reliability: config.reliability.map(u32::from).unwrap_or(DEFAULT_HEALTH_RELIABILITY),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use serde_json::json;

    use super::{
        DEFAULT_CLAMP_SIZE, DEFAULT_EXPECTED_PD_LEN, DEFAULT_NAT_PORT_RANGE_END,
        DEFAULT_NAT_PORT_RANGE_START, DEFAULT_REQUESTED_MRU, RuntimeWanHealthProbe,
        WanLinkRuntimeConfig,
    };
    use crate::domain::wan::link::WanHealthProbeConfig;
    use crate::domain::wan::link::WanLinkConfig;

    fn minimal_config() -> WanLinkConfig {
        serde_json::from_value(json!({
            "id": "0b6e4e88-0a85-4e1f-8e15-7d1d3d0d0000",
            "session": {},
            "attach_iface_name": "eth0",
            "link_chain_id": 7,
        }))
        .unwrap()
    }

    #[test]
    fn from_config_fills_all_section_defaults() {
        let runtime = WanLinkRuntimeConfig::from_config(&minimal_config());

        assert_eq!(runtime.link_chain_id, 7);
        assert_eq!(runtime.pd.expected_pd_len, DEFAULT_EXPECTED_PD_LEN);
        assert_eq!(runtime.mss.clamp_size, DEFAULT_CLAMP_SIZE);
        assert_eq!(runtime.nat.tcp_range.start, DEFAULT_NAT_PORT_RANGE_START);
        assert_eq!(runtime.nat.udp_range.end, DEFAULT_NAT_PORT_RANGE_END);
        assert_eq!(runtime.nat.icmp_in_range.start, DEFAULT_NAT_PORT_RANGE_START);
        assert!(!runtime.pd.enable);
        assert!(!runtime.nat.enable);
        assert!(!runtime.firewall.enable);
        assert!(!runtime.mss.enable);
        assert!(!runtime.health_check.enable);
        assert!(!runtime.health_check_v6.enable);
    }

    #[test]
    fn health_checks_split_targets_and_share_probe_settings() {
        let mut config = minimal_config();
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let other_v6 = "2001:db8::1".parse().unwrap();
        config.health_check.enable = true;
        config.health_check.interval_secs = Some(5);
        config.health_check.timeout_ms = Some(750);
        config.health_check.failure_threshold = Some(4);
        config.health_check.recovery_threshold = Some(2);
        config.health_check.reliability = Some(2);
        config.health_check.probe = WanHealthProbeConfig::Icmp {
            targets: vec![v6, v4, other_v6],
            probe_gateway: true,
        };

        let runtime = WanLinkRuntimeConfig::from_config(&config);
        for (health, targets) in
            [(runtime.health_check, vec![v4]), (runtime.health_check_v6, vec![v6, other_v6])]
        {
            assert!(health.enable);
            assert_eq!(health.probe, RuntimeWanHealthProbe::Icmp { targets, probe_gateway: true });
            assert_eq!(health.interval_secs, 5);
            assert_eq!(health.timeout_ms, 750);
            assert_eq!(health.failure_threshold, 4);
            assert_eq!(health.recovery_threshold, 2);
            assert_eq!(health.reliability, 2);
        }
    }

    #[test]
    fn health_only_runs_for_enabled_families_with_targets_or_gateway() {
        let mut config = minimal_config();
        for (enable, targets, gateway, expected) in [
            (true, vec!["192.0.2.1"], false, (true, false)),
            (true, vec!["2001:db8::1"], false, (false, true)),
            (true, vec!["192.0.2.1", "2001:db8::1"], false, (true, true)),
            (true, vec![], true, (true, true)),
            (true, vec![], false, (false, false)),
            (false, vec!["192.0.2.1", "2001:db8::1"], true, (false, false)),
        ] {
            config.health_check.enable = enable;
            config.health_check.probe = WanHealthProbeConfig::Icmp {
                targets: targets.into_iter().map(|ip| ip.parse().unwrap()).collect(),
                probe_gateway: gateway,
            };
            let runtime = WanLinkRuntimeConfig::from_config(&config);
            assert_eq!((runtime.health_check.enable, runtime.health_check_v6.enable), expected);
        }
    }

    #[test]
    fn from_config_keeps_explicit_section_values() {
        let config: WanLinkConfig = serde_json::from_value(json!({
            "id": "0b6e4e88-0a85-4e1f-8e15-7d1d3d0d0000",
            "attach_iface_name": "eth0",
            "nat": {
                "enable": true,
                "tcp_range": {"start": 1024, "end": 2048},
                "udp_range": null,
                "icmp_in_range": null
            },
            "mss": {"enable": true, "clamp_size": 1400},
            "session": {
                "pd": {"enable": true, "mac": "02:00:00:00:00:01", "expected_pd_len": 64}
            }
        }))
        .unwrap();

        let runtime = WanLinkRuntimeConfig::from_config(&config);

        assert_eq!(runtime.nat.tcp_range, 1024..2048);
        assert_eq!(runtime.nat.udp_range, 32768..65535);
        assert_eq!(runtime.mss.clamp_size, 1400);
        assert_eq!(runtime.pd.expected_pd_len, 64);
    }

    #[test]
    fn pppoe_native_zero_mru_defaults_to_1492() {
        let config: WanLinkConfig = serde_json::from_value(json!({
            "id": "0b6e4e88-0a85-4e1f-8e15-7d1d3d0d0000",
            "attach_iface_name": "eth0",
            "session": {
                "kind": {
                    "t": "pppoe_native",
                    "username": "u",
                    "password": "p",
                    "requested_mru": 0,
                    "ac_name": null,
                    "lcp_echo_interval": null,
                    "redial_backoff_base_secs": null
                }
            }
        }))
        .unwrap();

        let runtime = WanLinkRuntimeConfig::from_config(&config);

        match runtime.kind {
            crate::domain::wan::link::RuntimeWanLinkKind::PppoeNative { requested_mru, .. } => {
                assert_eq!(requested_mru, DEFAULT_REQUESTED_MRU);
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }

    #[test]
    fn section_iface_is_ppp_device_only_for_pppd_links() {
        let ethernet = WanLinkRuntimeConfig::from_config(&minimal_config());
        assert_eq!(ethernet.section_iface_name(), "eth0");

        let config: WanLinkConfig = serde_json::from_value(json!({
            "id": "0b6e4e88-0a85-4e1f-8e15-7d1d3d0d0000",
            "attach_iface_name": "eth0",
            "session": {
                "kind": {
                    "t": "pppd",
                    "ppp_iface_name": "ppp0",
                    "peer_id": "u",
                    "password": "p",
                    "ac": null,
                    "plugin": "rp_pppoe"
                }
            }
        }))
        .unwrap();
        let pppd = WanLinkRuntimeConfig::from_config(&config);
        assert_eq!(pppd.section_iface_name(), "ppp0");
    }
}
