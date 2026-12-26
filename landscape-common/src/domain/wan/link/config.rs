use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use landscape_macro::{LdCreate, LdUpdate};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::database::validator::ValidatableConfig;
use crate::domain::iface::zone::{ServiceKind, ZoneAwareConfig, ZoneRequirement};
use crate::domain::wan::link::error::WanLinkConfigError;
use crate::domain::wan::nat::error::NatConfigError;
use crate::domain::wan::pppd::{PPPDConfig, PPPoEPlugin};
use crate::net::MacAddr;
use crate::net_proto::udp::dhcp::Dhcpv4Options;
use crate::service::manager::ServiceKeyProvider;
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

use super::runtime::{DEFAULT_HEALTH_INTERVAL_SECS, DEFAULT_HEALTH_TIMEOUT_MS};

/// Valid chain slots are `1..=LINK_CHAIN_ID_MAX` (`0` means "unassigned").
pub const LINK_CHAIN_ID_MIN: u16 = 1;
pub const LINK_CHAIN_ID_MAX: u16 = 1023;

/// Smallest free chain slot, skipping `used`.
pub fn allocate_link_chain_id(used: impl IntoIterator<Item = u16>) -> Option<u16> {
    let used: std::collections::HashSet<u16> = used.into_iter().collect();
    (LINK_CHAIN_ID_MIN..=LINK_CHAIN_ID_MAX).find(|id| !used.contains(id))
}

/// One WAN uplink: a link owns its addressing model and the per-link
/// service sections that used to be separate per-iface config rows
/// (see migration `m20261008_095616_wan_links`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, LdCreate, LdUpdate)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanLinkConfig {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    /// Pure remark; the reference key is the uuid.
    #[serde(default)]
    pub name: String,
    /// The kernel interface the link rides on, including a standalone VLAN
    /// interface. For pppd links the pppX device is carried in
    /// the `Pppd` variant's `ppp_iface_name` (see
    /// `WanLinkRuntimeConfig::section_iface_name`).
    pub attach_iface_name: String,
    /// eBPF WAN chain slot, immutable once assigned; `0` means "unassigned".
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub link_chain_id: u16,
    /// Access protocol and address acquisition settings.
    pub session: WanSessionConfig,
    /// Optional native eBPF encapsulation (802.1Q or QinQ). Omit or use
    /// `none` when the attach interface already handles VLAN tagging.
    #[serde(default)]
    pub vlan: WanLinkVlanConfig,

    #[serde(default)]
    pub nat: WanLinkNatConfig,
    #[serde(default)]
    pub firewall: WanLinkFirewallConfig,
    #[serde(default)]
    pub mss: WanLinkMssConfig,
    #[serde(default)]
    pub health_check: WanLinkHealthCheckConfig,
    #[serde(default)]
    pub portal: super::WanLinkPortalConfig,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanSessionConfig {
    #[serde(default)]
    pub kind: WanLinkKind,
    #[serde(default)]
    pub v4: WanLinkIpv4Config,
    #[serde(default)]
    pub pd: WanLinkPdConfig,
}

impl WanSessionConfig {
    /// PPP always includes IPCP. Its v1 IPv4 switch controls the whole
    /// connection, while Ethernet may acquire a PD prefix without IPv4.
    pub fn active(&self) -> bool {
        self.v4.enable || (matches!(self.kind, WanLinkKind::Ethernet) && self.pd.enable)
    }

    pub fn ipv4_active(&self) -> bool {
        self.v4.enable && !matches!(self.ipv4_model(), WanLinkIpv4Model::Nothing)
    }

    pub fn active_static_ipv4(&self) -> Option<Ipv4Addr> {
        match (&self.kind, &self.v4.model) {
            (WanLinkKind::Ethernet, WanLinkIpv4Model::Static { ipv4, .. }) if self.v4.enable => {
                *ipv4
            }
            _ => None,
        }
    }

    /// Retain the user's PD preference while a PPP connection is disabled.
    pub fn pd_active(&self) -> bool {
        self.active() && self.pd.enable
    }

    /// The access protocol determines how a PPP address is obtained.
    pub fn ipv4_model(&self) -> WanLinkIpv4Model {
        match self.kind {
            WanLinkKind::Ethernet => self.v4.model.clone(),
            _ => WanLinkIpv4Model::Ipcp { default_router: self.v4.model.default_router() },
        }
    }
}

impl WanLinkIpv4Model {
    pub fn default_router(&self) -> bool {
        match self {
            Self::Nothing => false,
            Self::Ipcp { default_router }
            | Self::Static { default_router, .. }
            | Self::DhcpClient { default_router, .. } => *default_router,
        }
    }
}

impl LandscapeDBStore<Uuid> for WanLinkConfig {
    fn get_id(&self) -> Uuid {
        self.id
    }
    fn get_update_at(&self) -> f64 {
        self.update_at
    }
    fn set_update_at(&mut self, ts: f64) {
        self.update_at = ts;
    }
}

impl WanLinkConfig {
    /// A kernel VLAN device already handles encapsulation in both directions.
    pub fn validate_vlan_carrier(&self, is_vlan: bool) -> Result<(), WanLinkConfigError> {
        if is_vlan && self.vlan.is_tagged() {
            return Err(WanLinkConfigError::NestedVlan {
                iface_name: self.attach_iface_name.clone(),
            });
        }
        Ok(())
    }

    pub fn active(&self) -> bool {
        self.session.active()
    }

    /// The net iface this link's references mirror: the ppp device for
    /// pppd links, the attach iface otherwise.
    pub fn section_iface_name(&self) -> &str {
        match &self.session.kind {
            WanLinkKind::Pppd { ppp_iface_name, .. } => ppp_iface_name,
            WanLinkKind::Ethernet | WanLinkKind::PppoeNative { .. } => &self.attach_iface_name,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum WanLinkKind {
    #[default]
    Ethernet,
    Pppd {
        ppp_iface_name: String,
        peer_id: String,
        password: String,
        #[serde(default)]
        ac: Option<String>,
        #[serde(default)]
        plugin: PPPoEPlugin,
    },
    PppoeNative {
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        requested_mru: u16,
        #[serde(default)]
        ac_name: Option<String>,
        #[serde(default)]
        lcp_echo_interval: Option<u32>,
        #[serde(default)]
        redial_backoff_base_secs: Option<u64>,
    },
}

fn default_qinq_tpid() -> u16 {
    0x88a8
}

/// Optional native eBPF VLAN encapsulation for a WAN link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum WanLinkVlanConfig {
    #[default]
    None,
    Single {
        vid: u16,
        #[serde(default)]
        pcp: u8,
    },
    #[serde(rename = "qinq")]
    QinQ {
        #[serde(default = "default_qinq_tpid")]
        outer_tpid: u16,
        s_vid: u16,
        #[serde(default)]
        s_pcp: u8,
        c_vid: u16,
        #[serde(default)]
        c_pcp: u8,
    },
}

impl WanLinkVlanConfig {
    /// Ordered ingress tags used by both the WAN trie and control-plane demux.
    /// PCP and outer TPID do not distinguish two links on the same interface.
    pub fn ingress_vids(&self) -> [Option<u16>; 2] {
        match *self {
            Self::None => [None, None],
            Self::Single { vid, .. } => [Some(vid), None],
            Self::QinQ { s_vid, c_vid, .. } => [Some(s_vid), Some(c_vid)],
        }
    }

    pub fn is_tagged(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// IPv4 acquisition section of a link.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanLinkIpv4Config {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub model: WanLinkIpv4Model,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum WanLinkIpv4Model {
    #[default]
    Nothing,
    /// Address assigned by the PPP peer via IPCP (pppd / native PPPoE).
    Ipcp {
        #[serde(default)]
        default_router: bool,
    },
    Static {
        #[serde(default)]
        #[cfg_attr(
            feature = "openapi",
            schema(required = true, nullable = true, value_type = Option<String>)
        )]
        ipv4: Option<Ipv4Addr>,
        #[serde(default)]
        ipv4_mask: Option<u8>,
        #[serde(default)]
        #[cfg_attr(
            feature = "openapi",
            schema(required = true, nullable = true, value_type = Option<String>)
        )]
        ipv6: Option<Ipv6Addr>,
        #[serde(default)]
        default_router: bool,
        #[serde(default)]
        #[cfg_attr(
            feature = "openapi",
            schema(required = true, nullable = true, value_type = Option<String>)
        )]
        default_router_ip: Option<Ipv4Addr>,
    },
    DhcpClient {
        #[serde(default)]
        hostname: Option<String>,
        #[serde(default)]
        default_router: bool,
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<serde_json::Value>))]
        custome_opts: Vec<Dhcpv4Options>,
    },
}

/// DHCPv6 PD client section of a link.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanLinkPdConfig {
    #[serde(default)]
    pub enable: bool,
    /// Whether this link's PD route competes for the IPv6 default route.
    #[serde(default)]
    pub default_router: bool,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub mac: MacAddr,
    #[serde(default)]
    pub expected_pd_len: Option<u8>,
}

/// NAT section of a link.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanLinkNatConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = Option<crate::domain::wan::nat::PortRange>)
    )]
    pub tcp_range: Option<Range<u16>>,
    #[serde(default)]
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = Option<crate::domain::wan::nat::PortRange>)
    )]
    pub udp_range: Option<Range<u16>>,
    #[serde(default)]
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = Option<crate::domain::wan::nat::PortRange>)
    )]
    pub icmp_in_range: Option<Range<u16>>,
}

/// Firewall section of a link.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanLinkFirewallConfig {
    #[serde(default)]
    pub enable: bool,
}

/// MSS clamp section of a link.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanLinkMssConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub clamp_size: Option<u16>,
}

/// Maximum configured probe targets of a health check.
pub const MAX_HEALTH_TARGETS: usize = 4;

/// Health check section of a link: probes the link's connectivity through
/// its own iface/source and reports a debounced verdict to the route
/// service. Disabled by default.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanLinkHealthCheckConfig {
    #[serde(default)]
    pub enable: bool,
    /// Probe method with its targets.
    #[serde(default)]
    pub probe: WanHealthProbeConfig,
    /// Seconds between probe rounds; `None` = 10.
    #[serde(default)]
    pub interval_secs: Option<u16>,
    /// Per-probe timeout in milliseconds; `None` = 1000.
    #[serde(default)]
    pub timeout_ms: Option<u16>,
    /// Consecutive failed rounds before flipping to `Unhealthy`;
    /// `None` = 3.
    #[serde(default)]
    pub failure_threshold: Option<u8>,
    /// Consecutive successful rounds required to recover from
    /// `Unhealthy`; `None` = 3.
    #[serde(default)]
    pub recovery_threshold: Option<u8>,
    /// Probe targets that must answer for a round to succeed; `None` = 1.
    #[serde(default)]
    pub reliability: Option<u8>,
}

/// Probe method of a health check; each variant owns its target
/// representation. v1 implements ICMP only; further methods land as new
/// (purely additive) variants.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum WanHealthProbeConfig {
    /// ICMP echo bound to the section iface and source address.
    Icmp {
        /// IPv4 and IPv6 targets are grouped by address family. Empty means only the
        /// gateway (if `probe_gateway`) is probed. At most
        /// [`MAX_HEALTH_TARGETS`] targets may be configured.
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
        targets: Vec<IpAddr>,
        /// Additionally probe the session's default gateway.
        #[serde(default)]
        probe_gateway: bool,
    },
}

impl Default for WanHealthProbeConfig {
    fn default() -> Self {
        Self::Icmp { targets: Vec::new(), probe_gateway: false }
    }
}

impl ZoneAwareConfig for WanLinkConfig {
    fn iface_name(&self) -> &str {
        &self.attach_iface_name
    }
    fn zone_requirement() -> ZoneRequirement {
        ZoneRequirement::WanOnly
    }
    fn service_kind() -> ServiceKind {
        ServiceKind::WanLink
    }
}

impl ServiceKeyProvider for WanLinkConfig {
    fn service_key(&self) -> String {
        self.id.to_string()
    }
}

fn validate_nat_range(name: &str, range: &Option<Range<u16>>) -> Result<(), ServiceConfigError> {
    if let Some(range) = range {
        if range.start == 0 {
            return Err(NatConfigError::PortStartZero { name: name.to_string() }.into());
        }
        if range.start >= range.end {
            return Err(NatConfigError::PortRangeInvalid {
                name: name.to_string(),
                start: range.start,
                end: range.end,
            }
            .into());
        }
    }
    Ok(())
}

/// Section-level validation (cross-link rules live in
/// `WanLinkRepository::validate_cross`, injected into the checked write
/// path; they need store access).
impl ValidatableConfig for WanLinkConfig {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.attach_iface_name.is_empty() {
            return Err(WanLinkConfigError::EmptyAttachIface.into());
        }
        if !crate::domain::iface::is_valid_port_name(&self.attach_iface_name) {
            return Err(WanLinkConfigError::InvalidAttachIface {
                iface_name: self.attach_iface_name.clone(),
            }
            .into());
        }
        if let Some(ip) = self.session.active_static_ipv4()
            && let WanLinkIpv4Model::Static { default_router_ip: Some(gateway), .. } =
                self.session.v4.model
            && ip == gateway
        {
            return Err(WanLinkConfigError::GatewayEqualsAddress { ip }.into());
        }

        if self.link_chain_id > LINK_CHAIN_ID_MAX {
            return Err(WanLinkConfigError::InvalidChainId {
                chain_id: self.link_chain_id,
                min: LINK_CHAIN_ID_MIN,
                max: LINK_CHAIN_ID_MAX,
            }
            .into());
        }

        match &self.session.kind {
            WanLinkKind::Ethernet => {}
            WanLinkKind::Pppd { ppp_iface_name, peer_id, password, ac, plugin } => {
                if self.vlan.is_tagged() {
                    return Err(WanLinkConfigError::VlanUnsupportedForPppd.into());
                }
                crate::domain::wan::pppd::validate_ppp_iface_name(ppp_iface_name)?;
                if ppp_iface_name == &self.attach_iface_name {
                    return Err(WanLinkConfigError::PppSameAsAttachIface {
                        iface_name: ppp_iface_name.clone(),
                    }
                    .into());
                }
                // Reuse the legacy pppd field checks (peer_id/password/ac).
                PPPDConfig {
                    default_route: false,
                    peer_id: peer_id.clone(),
                    password: password.clone(),
                    ac: ac.clone(),
                    plugin: plugin.clone(),
                }
                .validate()?;
            }
            WanLinkKind::PppoeNative { .. } => {}
        }

        match self.vlan {
            WanLinkVlanConfig::None => {}
            WanLinkVlanConfig::Single { vid, pcp } => {
                if !(1..=4094).contains(&vid) {
                    return Err(WanLinkConfigError::InvalidVlanId { field: "vid", vid }.into());
                }
                if pcp > 7 {
                    return Err(WanLinkConfigError::InvalidVlanPcp { field: "pcp", pcp }.into());
                }
            }
            WanLinkVlanConfig::QinQ { outer_tpid, s_vid, s_pcp, c_vid, c_pcp } => {
                if outer_tpid != 0x88a8 && outer_tpid != 0x8100 {
                    return Err(WanLinkConfigError::InvalidVlanTpid { tpid: outer_tpid }.into());
                }
                if !(1..=4094).contains(&s_vid) {
                    return Err(
                        WanLinkConfigError::InvalidVlanId { field: "s_vid", vid: s_vid }.into()
                    );
                }
                if !(1..=4094).contains(&c_vid) {
                    return Err(
                        WanLinkConfigError::InvalidVlanId { field: "c_vid", vid: c_vid }.into()
                    );
                }
                if s_pcp > 7 {
                    return Err(
                        WanLinkConfigError::InvalidVlanPcp { field: "s_pcp", pcp: s_pcp }.into()
                    );
                }
                if c_pcp > 7 {
                    return Err(
                        WanLinkConfigError::InvalidVlanPcp { field: "c_pcp", pcp: c_pcp }.into()
                    );
                }
            }
        }

        if let Some(expected_pd_len) = self.session.pd.expected_pd_len
            && !(56..=64).contains(&expected_pd_len)
        {
            return Err(WanLinkConfigError::InvalidExpectedPdLen { len: expected_pd_len }.into());
        }

        if let Some(clamp_size) = self.mss.clamp_size
            && !(536..=1500).contains(&clamp_size)
        {
            return Err(WanLinkConfigError::InvalidMssClampSize { clamp_size }.into());
        }

        validate_nat_range("tcp_range", &self.nat.tcp_range)?;
        validate_nat_range("udp_range", &self.nat.udp_range)?;
        validate_nat_range("icmp_in_range", &self.nat.icmp_in_range)?;

        self.portal.validate()?;
        let health = &self.health_check;
        let WanHealthProbeConfig::Icmp { targets, probe_gateway } = &health.probe;
        if health.enable && targets.is_empty() && !*probe_gateway {
            return Err(WanLinkConfigError::HealthCheckNothingToProbe.into());
        }
        if targets.len() > MAX_HEALTH_TARGETS {
            return Err(
                WanLinkConfigError::HealthCheckTooManyTargets { max: MAX_HEALTH_TARGETS }.into()
            );
        }
        if let Some(reliability) = health.reliability {
            if !(1..=100).contains(&reliability) {
                return Err(
                    WanLinkConfigError::HealthCheckInvalidReliability { reliability }.into()
                );
            }
            let target_count = targets.len() + usize::from(*probe_gateway);
            if target_count > 0 && reliability as usize > target_count {
                return Err(WanLinkConfigError::HealthCheckReliabilityExceedsTargets {
                    reliability,
                    target_count,
                }
                .into());
            }
        }
        if let Some(interval_secs) = health.interval_secs
            && interval_secs == 0
        {
            return Err(WanLinkConfigError::HealthCheckZeroInterval.into());
        }
        if let Some(timeout_ms) = health.timeout_ms
            && !(1..=10000).contains(&timeout_ms)
        {
            return Err(WanLinkConfigError::HealthCheckInvalidTimeout { timeout_ms }.into());
        }
        if let Some(threshold) = health.failure_threshold
            && !(1..=100).contains(&threshold)
        {
            return Err(WanLinkConfigError::HealthCheckInvalidThreshold {
                field: "failure_threshold",
                value: threshold,
            }
            .into());
        }
        if let Some(threshold) = health.recovery_threshold
            && !(1..=100).contains(&threshold)
        {
            return Err(WanLinkConfigError::HealthCheckInvalidThreshold {
                field: "recovery_threshold",
                value: threshold,
            }
            .into());
        }
        let interval_secs = health.interval_secs.unwrap_or(DEFAULT_HEALTH_INTERVAL_SECS);
        let timeout_ms = health.timeout_ms.unwrap_or(DEFAULT_HEALTH_TIMEOUT_MS);
        if u32::from(timeout_ms) >= u32::from(interval_secs) * 1000 {
            return Err(WanLinkConfigError::HealthCheckTimeoutAtLeastInterval {
                timeout_ms,
                interval_secs,
            }
            .into());
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::validator::ValidatableConfig;

    fn minimal() -> WanLinkConfig {
        serde_json::from_value(serde_json::json!({
            "id": "0b6e4e88-0a85-4e1f-8e15-7d1d3d0d0000",
            "session": {},
            "attach_iface_name": "eth0"
        }))
        .unwrap()
    }

    #[test]
    fn allocate_link_chain_id_picks_smallest_free_slot() {
        assert_eq!(allocate_link_chain_id([]), Some(LINK_CHAIN_ID_MIN));
        assert_eq!(allocate_link_chain_id([1, 2]), Some(3));
        assert_eq!(allocate_link_chain_id([1, 3]), Some(2));
        // 0 is a "needs allocation" signal, never a usable slot.
        assert_eq!(allocate_link_chain_id([0, 1]), Some(2));
        assert_eq!(allocate_link_chain_id([LINK_CHAIN_ID_MAX]), Some(1));
    }

    #[test]
    fn allocate_link_chain_id_returns_none_when_exhausted() {
        assert_eq!(allocate_link_chain_id(LINK_CHAIN_ID_MIN..=LINK_CHAIN_ID_MAX), None);
    }

    #[test]
    fn validates_link_chain_id_range() {
        let mut config = minimal();
        config.link_chain_id = 0;
        assert!(config.validate().is_ok(), "0 (unassigned) is allowed");
        config.link_chain_id = LINK_CHAIN_ID_MIN;
        assert!(config.validate().is_ok());
        config.link_chain_id = LINK_CHAIN_ID_MAX;
        assert!(config.validate().is_ok());
        config.link_chain_id = LINK_CHAIN_ID_MAX + 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn health_check_validation_rejects_bad_sections() {
        let mut config = minimal();
        config.health_check.enable = true;
        config.health_check.probe = WanHealthProbeConfig::Icmp {
            targets: vec![
                IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            ],
            probe_gateway: true,
        };
        config.health_check.reliability = Some(2);
        config.health_check.interval_secs = Some(30);
        config.health_check.timeout_ms = Some(800);
        config.health_check.failure_threshold = Some(5);
        config.health_check.recovery_threshold = Some(2);
        assert!(config.validate().is_ok(), "a fully populated section is valid");

        let mut config = minimal();
        config.health_check.probe = WanHealthProbeConfig::Icmp {
            targets: vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            probe_gateway: false,
        };
        assert!(config.validate().is_ok(), "IPv6 probe targets are supported");

        let mut config = minimal();
        config.health_check.enable = true;
        assert!(config.validate().is_err(), "enabled without targets or probe_gateway is rejected");

        config.health_check.probe =
            WanHealthProbeConfig::Icmp { targets: vec![], probe_gateway: true };
        assert!(config.validate().is_ok(), "gateway-only probing is valid");
        config.health_check.reliability = Some(2);
        assert!(config.validate().is_err(), "gateway-only probing allows at most reliability 1");

        let mut config = minimal();
        config.health_check.reliability = Some(0);
        assert!(config.validate().is_err(), "reliability 0 is rejected");

        let mut config = minimal();
        config.health_check.probe = WanHealthProbeConfig::Icmp {
            targets: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            probe_gateway: false,
        };
        config.health_check.reliability = Some(2);
        assert!(config.validate().is_err(), "reliability above explicit targets is rejected");

        let mut config = minimal();
        config.health_check.probe = WanHealthProbeConfig::Icmp {
            targets: (0..MAX_HEALTH_TARGETS as u8)
                .map(|i| IpAddr::V4(Ipv4Addr::new(1, 1, 1, i)))
                .collect(),
            probe_gateway: true,
        };
        config.health_check.reliability = Some(MAX_HEALTH_TARGETS as u8 + 1);
        assert!(config.validate().is_ok(), "MAX_HEALTH_TARGETS targets plus gateway is valid");

        config.health_check.probe = WanHealthProbeConfig::Icmp {
            targets: (0..=MAX_HEALTH_TARGETS as u8)
                .map(|i| IpAddr::V4(Ipv4Addr::new(1, 1, 1, i)))
                .collect(),
            probe_gateway: false,
        };
        config.health_check.reliability = Some(1);
        assert!(config.validate().is_err(), "more than MAX_HEALTH_TARGETS targets is rejected");

        let mut config = minimal();
        config.health_check.interval_secs = Some(0);
        assert!(config.validate().is_err(), "interval 0 is rejected");

        let mut config = minimal();
        config.health_check.timeout_ms = Some(15000);
        assert!(config.validate().is_err(), "timeout beyond 10s is rejected");

        let mut config = minimal();
        config.health_check.interval_secs = Some(2);
        config.health_check.timeout_ms = Some(2000);
        assert!(config.validate().is_err(), "timeout >= interval is rejected");

        let mut config = minimal();
        config.health_check.failure_threshold = Some(0);
        assert!(config.validate().is_err(), "failure_threshold 0 is rejected");

        let mut config = minimal();
        config.health_check.recovery_threshold = Some(0);
        assert!(config.validate().is_err(), "recovery_threshold 0 is rejected");
    }
}
