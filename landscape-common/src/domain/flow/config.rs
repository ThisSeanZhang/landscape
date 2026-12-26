use std::{fmt, net::IpAddr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::domain::flow::DEFAULT_FLOW_ID;
use crate::domain::flow::error::{DstIpRuleConfigError, FlowRuleConfigError};
use crate::domain::flow::mark::{FLOW_ID_MASK, FlowMark};
use crate::domain::flow::qos::QosClass;
use crate::domain::geo::GeoConfigKey;
use crate::net::MacAddr;
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

/// Egress selection policy, stored as a tagged JSON object in the flow row.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum FlowBalanceMode {
    #[default]
    DstIp,
    FiveTuple,
    /// IPv4 and IPv6 independently select the highest positive priority among available routes.
    Failover,
}

impl FlowBalanceMode {
    /// Decode a persisted JSON value while tolerating extra per-variant fields
    /// or unknown future variants when a user downgrades the binary.
    pub fn from_db_json(value: serde_json::Value) -> Self {
        if let Ok(mode) = serde_json::from_value::<Self>(value.clone()) {
            return mode;
        }
        match value.get("t").and_then(|v| v.as_str()) {
            Some("five_tuple") => Self::FiveTuple,
            Some("failover") => Self::Failover,
            _ => Self::DstIp,
        }
    }
}

/// 流控配置结构体
#[derive(Serialize, Deserialize, Clone, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FlowConfig {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    /// 是否启用
    pub enable: bool,
    /// 流 ID
    pub flow_id: u32,
    /// 匹配规则
    pub flow_match_rules: Vec<FlowEntryRule>,
    /// 出口列表。主备模式下，优先级相同时按列表顺序选择。
    pub flow_targets: Vec<WeightedFlowTarget>,
    /// 多出口选择模式
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub balance_mode: FlowBalanceMode,
    /// 名称 (用于展示的简短标识, 为空时回退到 remark)
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub name: String,
    /// 备注
    pub remark: String,

    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl LandscapeDBStore<Uuid> for FlowConfig {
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

/// Maximum number of targets a flow rule may reference.
pub const MAX_FLOW_TARGETS: usize = 16;

/// Maximum `flow_id` value representable in the low byte of `FlowMark`.
pub const MAX_FLOW_ID: u32 = FLOW_ID_MASK as u32;

impl crate::database::validator::ValidatableConfig for FlowConfig {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.flow_id == DEFAULT_FLOW_ID {
            return Err(FlowRuleConfigError::ReservedFlowId(self.flow_id).into());
        }
        if self.flow_id > MAX_FLOW_ID {
            return Err(FlowRuleConfigError::FlowIdOutOfRange {
                flow_id: self.flow_id,
                max: MAX_FLOW_ID,
            }
            .into());
        }
        for rule in &self.flow_match_rules {
            rule.validate()?;
        }

        if !self.flow_targets.is_empty() && self.flow_targets.iter().all(|t| t.weight == 0) {
            return Err(FlowRuleConfigError::InvalidTargetWeight.into());
        }
        if self.flow_targets.len() > MAX_FLOW_TARGETS {
            return Err(FlowRuleConfigError::TooManyTargets.into());
        }

        let mut seen = std::collections::HashSet::new();
        for rule in &self.flow_match_rules {
            if !seen.insert(&rule.mode) {
                return Err(FlowRuleConfigError::DuplicateEntryRule(rule.mode.to_string()).into());
            }
        }

        Ok(())
    }
}

/// Flow 入口匹配规则
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FlowEntryRule {
    // pub vlan_id: Option<u32>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true, nullable = true))]
    pub qos: Option<u32>,
    pub mode: FlowEntryMatchMode,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t")]
#[serde(rename_all = "snake_case")]
pub enum FlowEntryMatchMode {
    Mac {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        mac_addr: MacAddr,
    },
    Ip {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        ip: IpAddr,
        #[serde(default = "default_prefix_len")]
        #[cfg_attr(feature = "openapi", schema(required = true))]
        prefix_len: u8,
    },
    Device {
        device_id: Uuid,
    },
}

impl FlowEntryMatchMode {
    pub fn validate(&self) -> Result<(), ServiceConfigError> {
        if let FlowEntryMatchMode::Ip { ip, prefix_len } = self {
            let max_prefix_len = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };

            if *prefix_len > max_prefix_len {
                return Err(FlowRuleConfigError::InvalidPrefixLen {
                    ip: *ip,
                    prefix_len: *prefix_len,
                    max_prefix_len,
                }
                .into());
            }
        }

        Ok(())
    }
}

impl FlowEntryRule {
    pub fn validate(&self) -> Result<(), ServiceConfigError> {
        self.mode.validate()
    }
}

impl fmt::Display for FlowEntryMatchMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowEntryMatchMode::Mac { mac_addr } => write!(f, "MAC {}", mac_addr),
            FlowEntryMatchMode::Ip { ip, prefix_len } => write!(f, "IP {}/{}", ip, prefix_len),
            FlowEntryMatchMode::Device { device_id } => write!(f, "Device {}", device_id),
        }
    }
}

fn default_prefix_len() -> u8 {
    32
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t")]
#[serde(rename_all = "snake_case")]
pub enum FlowTarget {
    Interface {
        /// Reference key into `wan_links`.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        link_id: Uuid,
        /// Net-iface name mirror, re-derived from `link_id` on every save.
        /// CLEAN when 1.0.0 (dropped with the legacy name-keyed format).
        name: String,
    },
    Netns {
        container_name: String,
    },
    NativeContainer {
        /// Reference key into native `containers`.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        container_id: Uuid,
    },
}

fn default_flow_target_weight() -> u32 {
    1
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WeightedFlowTarget {
    pub target: FlowTarget,
    #[serde(default = "default_flow_target_weight")]
    /// Relative weight for balancing, priority for failover. Zero excludes the target.
    pub weight: u32,
}

impl WeightedFlowTarget {
    pub fn new(target: FlowTarget, weight: u32) -> Self {
        Self { target, weight }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
/// 对于外部 IP 规则
pub struct WanIpRuleConfig {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    pub name: Option<String>,
    // 优先级 用作存储主键
    pub index: u32,
    // 是否启用
    pub enable: bool,
    /// 流量标记
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub mark: FlowMark,
    /// Optional CAKE traffic class for traffic matched by this rule.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true, nullable = true))]
    pub qos: Option<QosClass>,
    /// 匹配规则列表
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub source: Vec<WanIPRuleSource>,
    // 备注
    pub remark: String,

    #[serde(default = "default_flow_id")]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub flow_id: u32,

    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub override_dns: bool,

    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

fn default_flow_id() -> u32 {
    0_u32
}

impl LandscapeDBStore<Uuid> for WanIpRuleConfig {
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

/// Maximum distinct L4 protocol/port-range entries supported per flow in eBPF
/// (`FLOW_L4_MAX_RULES_PER_FLOW` in `route/flow_l4_maps.h`).
pub const FLOW_L4_MAX_RULES_PER_FLOW: usize = 32;

#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum L4ProtoMatch {
    #[default]
    Any,
    Tcp,
    Udp,
}

impl L4ProtoMatch {
    pub const fn to_ipproto(self) -> u8 {
        match self {
            Self::Any => 0,
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PortRuleConfig {
    #[serde(default)]
    pub protocol: L4ProtoMatch,
    pub start_port: u16,
    pub end_port: u16,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t")]
#[serde(rename_all = "snake_case")]
pub enum WanIPRuleSource {
    GeoKey(GeoConfigKey),
    Config(IpConfig),
    Port(PortRuleConfig),
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct IpConfig {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub ip: IpAddr,
    pub prefix: u32,
    // pub reverse_match: String,
}

impl crate::database::validator::ValidatableConfig for WanIpRuleConfig {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        let mut unique_ports = std::collections::HashSet::new();
        for src in &self.source {
            if let WanIPRuleSource::GeoKey(key) = src {
                key.validate_geo_ip()?;
            } else if let WanIPRuleSource::Port(p) = src {
                if p.start_port == 0 || p.start_port > p.end_port {
                    return Err(DstIpRuleConfigError::InvalidPortRange {
                        start_port: p.start_port,
                        end_port: p.end_port,
                    }
                    .into());
                }
                unique_ports.insert((p.protocol, p.start_port, p.end_port));
            }
        }
        if !unique_ports.is_empty() {
            if self.index >= u16::MAX as u32 {
                return Err(DstIpRuleConfigError::PortRuleIndexOutOfRange {
                    index: self.index,
                    max: u16::MAX,
                }
                .into());
            }
            if unique_ports.len() > FLOW_L4_MAX_RULES_PER_FLOW {
                return Err(DstIpRuleConfigError::TooManyPortEntries {
                    count: unique_ports.len(),
                    max: FLOW_L4_MAX_RULES_PER_FLOW,
                }
                .into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_weighted_flow_targets_preserves_weight() {
        let json = serde_json::json!({
            "id": Uuid::nil(),
            "enable": true,
            "flow_id": 1,
            "flow_match_rules": [],
            "flow_targets": [
                {
                    "target": { "t": "interface", "link_id": Uuid::nil(), "name": "wan0" },
                    "weight": 3
                }
            ],
            "remark": "weighted",
            "update_at": 0.0
        });

        let config: FlowConfig =
            serde_json::from_value(json).expect("deserialize weighted flow config");

        assert_eq!(config.flow_targets.len(), 1);
        assert_eq!(
            serde_json::to_value(&config.flow_targets[0]).unwrap(),
            serde_json::json!({
                "target": { "t": "interface", "link_id": Uuid::nil(), "name": "wan0" },
                "weight": 3
            })
        );
    }

    #[test]
    fn deserialize_flow_balance_mode_defaults_to_dst_ip_and_parses_tagged_json() {
        let legacy_json = serde_json::json!({
            "id": Uuid::nil(),
            "enable": true,
            "flow_id": 2,
            "flow_match_rules": [],
            "flow_targets": [],
            "remark": "legacy"
        });
        let legacy: FlowConfig = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy.balance_mode, FlowBalanceMode::DstIp);
        assert_eq!(
            serde_json::to_value(legacy.balance_mode).unwrap(),
            serde_json::json!({ "t": "dst_ip" })
        );

        let five_tuple_json = serde_json::json!({
            "id": Uuid::nil(),
            "enable": true,
            "flow_id": 5,
            "flow_match_rules": [],
            "flow_targets": [],
            "balance_mode": { "t": "five_tuple" },
            "remark": "ecmp"
        });
        let five_tuple: FlowConfig = serde_json::from_value(five_tuple_json).unwrap();
        assert_eq!(five_tuple.balance_mode, FlowBalanceMode::FiveTuple);
        assert_eq!(
            serde_json::to_value(five_tuple.balance_mode).unwrap(),
            serde_json::json!({ "t": "five_tuple" })
        );

        // Downgrade safety: extra fields on a known variant preserve the variant,
        // and unknown future variants fall back cleanly to DstIp.
        assert_eq!(
            FlowBalanceMode::from_db_json(
                serde_json::json!({ "t": "five_tuple", "sticky_timeout_secs": 300 })
            ),
            FlowBalanceMode::FiveTuple
        );
        assert_eq!(
            FlowBalanceMode::from_db_json(
                serde_json::json!({ "t": "future_consistent_hash", "seed": 42 })
            ),
            FlowBalanceMode::DstIp
        );
    }

    #[test]
    fn rejects_reserved_default_flow_id() {
        let config = FlowConfig {
            id: Uuid::nil(),
            enable: true,
            flow_id: DEFAULT_FLOW_ID,
            flow_match_rules: vec![],
            flow_targets: vec![],
            balance_mode: FlowBalanceMode::default(),
            name: String::new(),
            remark: String::new(),
            update_at: 0.0,
        };

        let result = crate::database::validator::ValidatableConfig::validate(&config);

        assert!(result.is_err(), "flow_id 0 is reserved for the default flow");
    }

    fn empty_flow_config(flow_id: u32) -> FlowConfig {
        FlowConfig {
            id: Uuid::nil(),
            enable: true,
            flow_id,
            flow_match_rules: vec![],
            flow_targets: vec![],
            balance_mode: FlowBalanceMode::default(),
            name: String::new(),
            remark: String::new(),
            update_at: 0.0,
        }
    }

    #[test]
    fn rejects_flow_id_above_mark_capacity() {
        let result = crate::database::validator::ValidatableConfig::validate(&empty_flow_config(
            MAX_FLOW_ID + 1,
        ));

        assert!(result.is_err(), "flow_id must fit in the FlowMark low byte");
    }

    #[test]
    fn accepts_max_flow_id() {
        let result = crate::database::validator::ValidatableConfig::validate(&empty_flow_config(
            MAX_FLOW_ID,
        ));

        assert!(result.is_ok());
    }

    #[test]
    fn interface_target_requires_link_id() {
        let json = serde_json::json!({
            "t": "interface",
            "name": "wan0"
        });

        let result: Result<FlowTarget, _> = serde_json::from_value(json);
        assert!(result.is_err(), "link_id is mandatory on interface targets");
    }

    #[test]
    fn rejects_ipv4_prefixes_longer_than_32() {
        let result =
            FlowEntryMatchMode::Ip { ip: "192.0.2.1".parse().unwrap(), prefix_len: 33 }.validate();

        assert!(result.is_err());
    }

    #[test]
    fn rejects_ipv6_prefixes_longer_than_128() {
        let result = FlowEntryMatchMode::Ip {
            ip: "2001:db8::1".parse().unwrap(),
            prefix_len: 129,
        }
        .validate();

        assert!(result.is_err());
    }

    #[test]
    fn accepts_ipv6_host_prefix() {
        let result = FlowEntryMatchMode::Ip {
            ip: "2001:db8::1".parse().unwrap(),
            prefix_len: 128,
        }
        .validate();

        assert!(result.is_ok());
    }

    #[test]
    fn port_rule_serde_and_validation() {
        let src: WanIPRuleSource = serde_json::from_value(serde_json::json!({
            "t": "port",
            "protocol": "tcp",
            "start_port": 65499,
            "end_port": 65499
        }))
        .unwrap();
        match &src {
            WanIPRuleSource::Port(p) => {
                assert_eq!(p.protocol, L4ProtoMatch::Tcp);
                assert_eq!(p.start_port, 65499);
                assert_eq!(p.end_port, 65499);
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let default_proto: WanIPRuleSource = serde_json::from_value(serde_json::json!({
            "t": "port",
            "start_port": 3478,
            "end_port": 3480
        }))
        .unwrap();
        match &default_proto {
            WanIPRuleSource::Port(p) => assert_eq!(p.protocol, L4ProtoMatch::Any),
            other => panic!("unexpected variant: {other:?}"),
        }

        let make_rule = |start_port: u16, end_port: u16| WanIpRuleConfig {
            id: Uuid::nil(),
            name: None,
            index: 10,
            enable: true,
            mark: FlowMark::default(),
            qos: None,
            source: vec![WanIPRuleSource::Port(PortRuleConfig {
                protocol: L4ProtoMatch::Tcp,
                start_port,
                end_port,
            })],
            remark: String::new(),
            flow_id: 0,
            override_dns: false,
            update_at: 0.0,
        };

        assert!(
            crate::database::validator::ValidatableConfig::validate(&make_rule(65499, 65499))
                .is_ok()
        );
        assert!(
            crate::database::validator::ValidatableConfig::validate(&make_rule(1, 65535)).is_ok()
        );
        assert!(matches!(
            crate::database::validator::ValidatableConfig::validate(&make_rule(0, 443)),
            Err(ServiceConfigError::DstIpRule(DstIpRuleConfigError::InvalidPortRange {
                start_port: 0,
                end_port: 443
            }))
        ));
        assert!(matches!(
            crate::database::validator::ValidatableConfig::validate(&make_rule(500, 400)),
            Err(ServiceConfigError::DstIpRule(DstIpRuleConfigError::InvalidPortRange {
                start_port: 500,
                end_port: 400
            }))
        ));

        // Index upper-bound check: require index < u16::MAX (65535) when port sources exist.
        let mut idx_max_ok = make_rule(443, 443);
        idx_max_ok.index = u16::MAX as u32 - 1;
        assert!(crate::database::validator::ValidatableConfig::validate(&idx_max_ok).is_ok());

        let mut idx_sentinel = make_rule(443, 443);
        idx_sentinel.index = u16::MAX as u32;
        assert!(matches!(
            crate::database::validator::ValidatableConfig::validate(&idx_sentinel),
            Err(ServiceConfigError::DstIpRule(DstIpRuleConfigError::PortRuleIndexOutOfRange {
                index: 65535,
                max: 65535
            }))
        ));

        let mut idx_wrap = make_rule(443, 443);
        idx_wrap.index = u16::MAX as u32 + 1;
        assert!(matches!(
            crate::database::validator::ValidatableConfig::validate(&idx_wrap),
            Err(ServiceConfigError::DstIpRule(DstIpRuleConfigError::PortRuleIndexOutOfRange {
                index: 65536,
                max: 65535
            }))
        ));

        // Distinct port-entry cap per rule: 32 distinct OK (even with duplicates), 33 rejected.
        let mut cap_ok = make_rule(1000, 1000);
        cap_ok.source = (1000u16..1000 + FLOW_L4_MAX_RULES_PER_FLOW as u16)
            .map(|p| {
                WanIPRuleSource::Port(PortRuleConfig {
                    protocol: L4ProtoMatch::Tcp,
                    start_port: p,
                    end_port: p,
                })
            })
            .collect();
        cap_ok.source.push(WanIPRuleSource::Port(PortRuleConfig {
            protocol: L4ProtoMatch::Tcp,
            start_port: 1000,
            end_port: 1000,
        }));
        assert!(crate::database::validator::ValidatableConfig::validate(&cap_ok).is_ok());

        let mut cap_over = cap_ok;
        cap_over.source.push(WanIPRuleSource::Port(PortRuleConfig {
            protocol: L4ProtoMatch::Tcp,
            start_port: 2000,
            end_port: 2000,
        }));
        assert!(matches!(
            crate::database::validator::ValidatableConfig::validate(&cap_over),
            Err(ServiceConfigError::DstIpRule(DstIpRuleConfigError::TooManyPortEntries {
                count: 33,
                max: 32
            }))
        ));
    }
}
