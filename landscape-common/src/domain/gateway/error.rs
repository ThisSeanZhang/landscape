use landscape_macro::LdApiError;

use crate::database::ConfigId;

/// Pure gateway rule configuration error.
///
/// This type deliberately carries no storage or runtime dependencies: it is
/// produced by validation and route compilation only. That keeps it safe to
/// aggregate into a config error later without creating a type cycle through
/// `DbError`.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum GatewayRuleConfigError {
    #[error("Gateway health check durations and thresholds must be positive and representable")]
    #[api_error(id = "gateway.invalid_health_check", status = 400)]
    InvalidHealthCheck,
    #[error("Invalid gateway upstream address or port")]
    #[api_error(id = "gateway.invalid_upstream_endpoint", status = 400)]
    InvalidUpstreamEndpoint,
    #[error("Stored gateway rule '{id}' is invalid: {reason}")]
    #[api_error(id = "gateway.invalid_stored_rule", status = 500)]
    InvalidStoredRule { id: ConfigId, reason: String },
    #[error("Gateway rule '{0}' not found")]
    #[api_error(id = "gateway.rule_not_found", status = 404)]
    NotFound(ConfigId),
    #[error("Gateway rule type 'legacy_path_prefix' is read-only and cannot be created or updated")]
    #[api_error(id = "gateway.legacy_path_prefix_unsupported", status = 400)]
    LegacyPathPrefixUnsupported,
    #[error("Gateway rule '{rule_name}' requires at least one domain")]
    #[api_error(id = "gateway.domains_required", status = 400)]
    DomainsRequired { rule_name: String },
    #[error("Host domain conflict: domain '{domain}' already used by rule '{rule_name}'")]
    #[api_error(id = "gateway.host_conflict", status = 409)]
    HostConflict { domain: String, rule_name: String },
    #[error("Wildcard domain '{wildcard}' covers specific domain '{domain}' in rule '{rule_name}'")]
    #[api_error(id = "gateway.wildcard_covers_domain", status = 409)]
    WildcardCoversDomain { wildcard: String, domain: String, rule_name: String },
    #[error("Domain pattern '{domain}' overlaps with '{other_domain}' in rule '{rule_name}'")]
    #[api_error(id = "gateway.domain_pattern_overlap", status = 409)]
    DomainPatternOverlap { domain: String, other_domain: String, rule_name: String },
    #[error("Path prefix '{new_prefix}' overlaps with '{existing_prefix}' in rule '{rule_name}'")]
    #[api_error(id = "gateway.path_prefix_overlap", status = 409)]
    PathPrefixOverlap { new_prefix: String, existing_prefix: String, rule_name: String },
    #[error("Path prefix '{prefix}' is invalid")]
    #[api_error(id = "gateway.invalid_path_prefix", status = 400)]
    InvalidPathPrefix { prefix: String },
    #[error("Duplicate path prefix '{prefix}' in rule '{rule_name}'")]
    #[api_error(id = "gateway.duplicate_path_group_prefix", status = 409)]
    DuplicatePathGroupPrefix { prefix: String, rule_name: String },
    #[error("SNI passthrough rules do not support request header injection or client IP headers")]
    #[api_error(id = "gateway.sni_proxy_header_unsupported", status = 400)]
    SniProxyHeaderUnsupported,
    #[error("Invalid request header name '{name}'")]
    #[api_error(id = "gateway.invalid_header_name", status = 400)]
    InvalidHeaderName { name: String },
    #[error("Invalid request header value for '{name}'")]
    #[api_error(id = "gateway.invalid_header_value", status = 400)]
    InvalidHeaderValue { name: String },
}

/// Gateway runtime service error, produced by the gateway server lifecycle.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum GatewayServiceError {
    #[error("gateway is not supported on this target architecture")]
    #[api_error(id = "gateway.unsupported_target", status = 501)]
    Unsupported,
    #[error("Gateway did not stop within {timeout_ms}ms; the previous server is still retained")]
    #[api_error(id = "gateway.stop_timeout", status = 504)]
    StopTimeout { timeout_ms: u64 },
    #[error("Failed to stop gateway: {reason}")]
    #[api_error(id = "gateway.stop_failed", status = 500)]
    StopFailed { reason: String },
}

/// Application-layer gateway error: aggregates pure config errors with the
/// storage, certificate, and runtime failures that surround them.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum GatewayError {
    #[error(transparent)]
    #[api_error(transparent)]
    Rule(#[from] GatewayRuleConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Service(#[from] GatewayServiceError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(crate::database::error::DbError),
    #[error(transparent)]
    #[api_error(transparent)]
    Certificate(#[from] crate::domain::cert::CertError),
}

impl From<crate::database::error::DbError> for GatewayError {
    fn from(err: crate::database::error::DbError) -> Self {
        match err {
            crate::database::error::DbError::Validation(
                crate::database::ServiceConfigError::Gateway(rule_err),
            ) => Self::Rule(rule_err),
            other => Self::Database(other),
        }
    }
}
