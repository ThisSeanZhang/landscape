use std::net::IpAddr;

use landscape_macro::LdApiError;

use crate::database::ConfigId;
use crate::database::error::DbError;

/// Pure flow rule configuration/validation error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum FlowRuleConfigError {
    #[error("Flow rule '{0}' not found")]
    #[api_error(id = "flow_rule.not_found", status = 404)]
    NotFound(ConfigId),

    #[error("Flow {0} does not exist")]
    #[api_error(id = "flow_rule.flow_id_not_found", status = 404)]
    FlowIdNotFound(u32),

    #[error("flow_id {0} is already used by another flow")]
    #[api_error(id = "flow_rule.duplicate_flow_id", status = 400)]
    DuplicateFlowId(u32),

    #[error("Duplicate entry match rule: {0}")]
    #[api_error(id = "flow_rule.duplicate_entry", status = 400)]
    DuplicateEntryRule(String),

    #[error("Entry rule '{rule}' conflicts with flow '{flow_remark}' (ID: {flow_id})")]
    #[api_error(id = "flow_rule.conflict_entry", status = 400)]
    ConflictEntryRule { rule: String, flow_remark: String, flow_id: u32 },

    #[error("At least one configured flow target must have a positive weight")]
    #[api_error(id = "flow_rule.invalid_target_weight", status = 400)]
    InvalidTargetWeight,

    #[error("Flow rule cannot have more than 16 targets (load balancing uses 16 slots)")]
    #[api_error(id = "flow_rule.too_many_targets", status = 400)]
    TooManyTargets,

    #[error("Flow device target '{0}' not found")]
    #[api_error(id = "flow_rule.device_not_found", status = 404)]
    DeviceNotFound(ConfigId),

    #[error("flow_id {0} is reserved for the default flow and cannot be used by a flow config")]
    #[api_error(id = "flow_rule.reserved_flow_id", status = 400)]
    ReservedFlowId(u32),

    #[error("flow_id {flow_id} must be <= {max}")]
    #[api_error(id = "flow_rule.flow_id_out_of_range", status = 400)]
    FlowIdOutOfRange { flow_id: u32, max: u32 },

    #[error("flow entry rule prefix_len ({prefix_len}) must be <= {max_prefix_len} for {ip}")]
    #[api_error(id = "flow_rule.invalid_prefix_len", status = 400)]
    InvalidPrefixLen { ip: IpAddr, prefix_len: u8, max_prefix_len: u8 },
}

/// Application-layer flow rule error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum FlowRuleError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] FlowRuleConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}

/// Error returned when a DNS listener socket cannot be inserted into the
/// datapath map. Callers must close the listener on error so the kernel cannot
/// distribute traffic to a socket that is missing from the reuseport map.
///
/// Reuseport dispatcher attach failures are intentionally not represented
/// here: all listeners of a role share one reuseport group, so only the first
/// attach takes effect and later ones are logged and ignored.
#[derive(Debug, thiserror::Error)]
pub enum DnsSocketRegisterError {
    #[error("DNS flow id {flow_id} exceeds the supported 0..={max} range")]
    InvalidFlowId { flow_id: u32, max: u32 },

    #[error("failed to update dns_flow_socks: {0}")]
    MapUpdate(String),
}

/// Pure destination IP rule configuration error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DstIpRuleConfigError {
    #[error("Destination IP rule '{0}' not found")]
    #[api_error(id = "dst_ip_rule.not_found", status = 404)]
    NotFound(ConfigId),
    #[error(
        "Destination IP rule '{0}' cannot be moved to another flow; delete it and create a new rule in the target flow instead"
    )]
    #[api_error(id = "dst_ip_rule.cannot_change_flow", status = 400)]
    CannotChangeFlow(ConfigId),
    #[error(
        "Port rule range {start_port}..={end_port} is invalid (require 1 <= start_port <= end_port)"
    )]
    #[api_error(id = "dst_ip_rule.invalid_port_range", status = 422)]
    InvalidPortRange { start_port: u16, end_port: u16 },
    #[error("Port rule index {index} is out of range (require index < {max})")]
    #[api_error(id = "dst_ip_rule.port_rule_index_out_of_range", status = 422)]
    PortRuleIndexOutOfRange { index: u32, max: u16 },
    #[error("Port rule defines {count} distinct port entries (maximum {max} per flow)")]
    #[api_error(id = "dst_ip_rule.too_many_port_entries", status = 422)]
    TooManyPortEntries { count: usize, max: usize },
    #[error("Flow {flow_id} has {count} enabled distinct port rules (maximum {max})")]
    #[api_error(id = "dst_ip_rule.flow_port_rule_limit_exceeded", status = 422)]
    FlowPortRuleLimitExceeded { flow_id: u32, count: usize, max: usize },
}

/// Application-layer destination IP rule error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum DstIpRuleError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] DstIpRuleConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}
