use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use landscape_common::api_response::LandscapeApiResp as CommonLandscapeApiResp;
use landscape_common::domain::cert::CertError;
use landscape_common::domain::ddns::DdnsError;
use landscape_common::domain::device::EnrolledDeviceError;
use landscape_common::domain::dns::error::{DnsConfigError, DnsError, DnsServiceError};
use landscape_common::domain::dns::provider_profile::DnsProviderProfileError;
use landscape_common::domain::dns::redirect::DnsRedirectError;
use landscape_common::domain::dns::rule::DnsRuleError;
use landscape_common::domain::dns::upstream::DnsUpstreamError;
use landscape_common::domain::flow::FlowRuleError;
use landscape_common::domain::flow::ip_mark::DstIpRuleError;
use landscape_common::domain::gateway::GatewayError;
use landscape_common::domain::geo::GeoError;
use landscape_common::domain::init::InitConfigError;
use landscape_common::domain::lan::dhcpv4::DhcpError;
use landscape_common::domain::lan::ipv6::LanIPv6Error;
use landscape_common::domain::static_nat::error::StaticNatError;
use landscape_common::domain::wan::firewall::FirewallError;
use landscape_common::domain::wan::nat::error::NatServiceError;
use landscape_common::error::LdApiErrorInfo;
use landscape_common::service::ServiceConfigError;
use landscape_common::system::config::{ConfigUpdateError, LanHostnameError};
use landscape_common::system::time::time_sync::TimeSyncError;

use crate::api::LandscapeApiResp;
use crate::auth::error::AuthError;
use crate::docker::error::DockerError;
use landscape_common::database::error::DbError;

#[derive(thiserror::Error, Debug)]
pub enum LandscapeApiError {
    #[error(transparent)]
    ConfigUpdate(#[from] ConfigUpdateError),
    // Domain errors — each carries its own error_id and HTTP status
    #[error(transparent)]
    Cert(#[from] CertError),
    #[error(transparent)]
    DnsRule(#[from] DnsRuleError),
    #[error(transparent)]
    DnsCheck(#[from] DnsServiceError),
    #[error(transparent)]
    DnsConfig(#[from] DnsConfigError),
    #[error(transparent)]
    Dns(#[from] DnsError),
    #[error(transparent)]
    DnsUpstream(#[from] DnsUpstreamError),
    #[error(transparent)]
    DnsRedirect(#[from] DnsRedirectError),
    #[error(transparent)]
    DnsProviderProfile(#[from] DnsProviderProfileError),
    #[error(transparent)]
    Ddns(#[from] DdnsError),
    #[error(transparent)]
    FlowRule(#[from] FlowRuleError),
    #[error(transparent)]
    Firewall(#[from] FirewallError),
    #[error(transparent)]
    Dhcp(#[from] DhcpError),
    #[error(transparent)]
    LanIPv6(#[from] LanIPv6Error),
    #[error(transparent)]
    Geo(#[from] GeoError),
    #[error(transparent)]
    StaticNat(#[from] StaticNatError),
    #[error(transparent)]
    NatService(#[from] NatServiceError),
    #[error(transparent)]
    DstIpRule(#[from] DstIpRuleError),
    #[error(transparent)]
    EnrolledDevice(#[from] EnrolledDeviceError),
    #[error(transparent)]
    ServiceConfig(#[from] ServiceConfigError),
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Docker(#[from] DockerError),
    #[error(transparent)]
    Gateway(#[from] GatewayError),
    #[error(transparent)]
    LanHostname(#[from] LanHostnameError),
    #[error(transparent)]
    TimeSync(#[from] TimeSyncError),
    #[error(transparent)]
    InitConfig(#[from] InitConfigError),
    #[error(transparent)]
    Database(#[from] DbError),

    // Generic errors
    #[error("Invalid JSON: {0}")]
    JsonError(#[from] serde_json::Error),
    #[error("Invalid request body: {0}")]
    JsonRejection(JsonRejection),
}

impl LandscapeApiError {
    pub fn error_id(&self) -> &str {
        match self {
            Self::Cert(e) => e.error_id(),
            Self::DnsRule(e) => e.error_id(),
            Self::DnsCheck(e) => e.error_id(),
            Self::DnsConfig(e) => e.error_id(),
            Self::Dns(e) => e.error_id(),
            Self::DnsUpstream(e) => e.error_id(),
            Self::DnsRedirect(e) => e.error_id(),
            Self::DnsProviderProfile(e) => e.error_id(),
            Self::Ddns(e) => e.error_id(),
            Self::FlowRule(e) => e.error_id(),
            Self::Firewall(e) => e.error_id(),
            Self::Dhcp(e) => e.error_id(),
            Self::LanIPv6(e) => e.error_id(),
            Self::Geo(e) => e.error_id(),
            Self::StaticNat(e) => e.error_id(),
            Self::NatService(e) => e.error_id(),
            Self::DstIpRule(e) => e.error_id(),
            Self::EnrolledDevice(e) => e.error_id(),
            Self::ServiceConfig(e) => e.error_id(),
            Self::Auth(e) => e.error_id(),
            Self::Docker(e) => e.error_id(),
            Self::Gateway(e) => e.error_id(),
            Self::LanHostname(e) => e.error_id(),
            Self::TimeSync(e) => e.error_id(),
            Self::ConfigUpdate(e) => e.error_id(),
            Self::InitConfig(e) => e.error_id(),
            Self::Database(e) => e.error_id(),
            Self::JsonError(_) => "request.invalid_json",
            Self::JsonRejection(_) => "request.invalid_body",
        }
    }

    pub fn http_status(&self) -> StatusCode {
        match self {
            Self::Cert(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::DnsRule(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::DnsCheck(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::DnsConfig(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::Dns(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::DnsUpstream(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::DnsRedirect(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::DnsProviderProfile(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::Ddns(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::FlowRule(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::Firewall(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::Dhcp(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::LanIPv6(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::Geo(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::StaticNat(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::NatService(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::DstIpRule(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::EnrolledDevice(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::ServiceConfig(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::Auth(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::Docker(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::Gateway(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::LanHostname(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::TimeSync(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::ConfigUpdate(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::InitConfig(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::Database(e) => StatusCode::from_u16(e.http_status_code()).unwrap(),
            Self::JsonError(_) => StatusCode::BAD_REQUEST,
            Self::JsonRejection(r) => r.status(),
        }
    }

    pub fn error_args(&self) -> serde_json::Value {
        match self {
            Self::Cert(e) => e.error_args(),
            Self::DnsRule(e) => e.error_args(),
            Self::DnsCheck(e) => e.error_args(),
            Self::DnsConfig(e) => e.error_args(),
            Self::Dns(e) => e.error_args(),
            Self::DnsUpstream(e) => e.error_args(),
            Self::DnsRedirect(e) => e.error_args(),
            Self::DnsProviderProfile(e) => e.error_args(),
            Self::Ddns(e) => e.error_args(),
            Self::FlowRule(e) => e.error_args(),
            Self::Firewall(e) => e.error_args(),
            Self::Dhcp(e) => e.error_args(),
            Self::LanIPv6(e) => e.error_args(),
            Self::Geo(e) => e.error_args(),
            Self::StaticNat(e) => e.error_args(),
            Self::NatService(e) => e.error_args(),
            Self::DstIpRule(e) => e.error_args(),
            Self::EnrolledDevice(e) => e.error_args(),
            Self::ServiceConfig(e) => e.error_args(),
            Self::Auth(e) => e.error_args(),
            Self::Docker(e) => e.error_args(),
            Self::Gateway(e) => e.error_args(),
            Self::LanHostname(e) => e.error_args(),
            Self::TimeSync(e) => e.error_args(),
            Self::ConfigUpdate(e) => e.error_args(),
            Self::InitConfig(e) => e.error_args(),
            Self::Database(e) => e.error_args(),
            Self::JsonError(_) | Self::JsonRejection(_) => {
                serde_json::json!({})
            }
        }
    }

    /// Public-safe message: database errors only get a generic hint, full details go to logs.
    /// Domain errors forward to their own `to_public_message` so transparently-wrapped
    /// `DbError`s keep their redaction (e.g. nested `DbError::Database`).
    pub fn to_public_message(&self) -> String {
        match self {
            Self::Cert(e) => e.to_public_message(),
            Self::DnsRule(e) => e.to_public_message(),
            Self::DnsCheck(e) => e.to_public_message(),
            Self::DnsConfig(e) => e.to_public_message(),
            Self::Dns(e) => e.to_public_message(),
            Self::DnsUpstream(e) => e.to_public_message(),
            Self::DnsRedirect(e) => e.to_public_message(),
            Self::DnsProviderProfile(e) => e.to_public_message(),
            Self::Ddns(e) => e.to_public_message(),
            Self::FlowRule(e) => e.to_public_message(),
            Self::Firewall(e) => e.to_public_message(),
            Self::Dhcp(e) => e.to_public_message(),
            Self::LanIPv6(e) => e.to_public_message(),
            Self::Geo(e) => e.to_public_message(),
            Self::StaticNat(e) => e.to_public_message(),
            Self::NatService(e) => e.to_public_message(),
            Self::DstIpRule(e) => e.to_public_message(),
            Self::EnrolledDevice(e) => e.to_public_message(),
            Self::ServiceConfig(e) => e.to_public_message(),
            Self::Auth(e) => e.to_public_message(),
            Self::Docker(e) => e.to_public_message(),
            Self::Gateway(e) => e.to_public_message(),
            Self::LanHostname(e) => e.to_public_message(),
            Self::TimeSync(e) => e.to_public_message(),
            Self::ConfigUpdate(e) => e.to_public_message(),
            Self::InitConfig(e) => e.to_public_message(),
            Self::Database(e) => e.to_public_message(),
            Self::JsonError(_) | Self::JsonRejection(_) => self.to_string(),
        }
    }
}

impl IntoResponse for LandscapeApiError {
    fn into_response(self) -> axum::response::Response {
        let status = self.http_status();
        let args = self.error_args();
        let resp = CommonLandscapeApiResp::<()>::error_with_args(
            self.error_id(),
            self.to_public_message(),
            args,
        );
        (status, Json(resp)).into_response()
    }
}

pub type LandscapeApiResult<T> = Result<LandscapeApiResp<T>, LandscapeApiError>;

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::database::ConfigId;
    use landscape_common::database::error::DbError;
    use landscape_common::domain::cert::{CertConfigError, CertError};
    use landscape_common::domain::ddns::{DdnsConfigError, DdnsError};
    use landscape_common::domain::dns::provider_profile::{
        DnsProviderProfileConfigError, DnsProviderProfileError,
    };
    use landscape_common::domain::dns::rule::DnsRuleConfigError;
    use landscape_common::domain::flow::FlowRuleError;
    use landscape_common::domain::gateway::{GatewayRuleConfigError, GatewayServiceError};
    use landscape_common::domain::geo::{GeoConfigError, GeoError};
    use landscape_common::domain::lan::ipv6::{LanIPv6ConfigError, LanIPv6Error};
    use landscape_common::domain::static_nat::error::StaticNatError;
    use sea_orm::DbErr;

    #[tokio::test]
    async fn unsupported_gateway_preserves_http_error_contract() {
        let error =
            LandscapeApiError::from(GatewayError::Service(GatewayServiceError::Unsupported));
        assert_eq!(error.error_id(), "gateway.unsupported_target");
        assert_eq!(error.http_status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(error.error_args(), serde_json::json!({}));
        assert_eq!(
            error.to_public_message(),
            "gateway is not supported on this target architecture"
        );
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "data": null,
                "error_id": "gateway.unsupported_target",
                "message": "gateway is not supported on this target architecture",
            })
        );
    }

    #[tokio::test]
    async fn gateway_stop_timeout_preserves_http_error_contract() {
        let error =
            LandscapeApiError::from(GatewayError::Service(GatewayServiceError::StopTimeout {
                timeout_ms: 10_000,
            }));
        assert_eq!(error.error_id(), "gateway.stop_timeout");
        assert_eq!(error.http_status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(error.error_args(), serde_json::json!({ "timeout_ms": 10_000 }));

        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "data": null,
                "error_id": "gateway.stop_timeout",
                "message": "Gateway did not stop within 10000ms; the previous server is still retained",
                "args": { "timeout_ms": 10_000 },
            })
        );
    }

    #[tokio::test]
    async fn gateway_stop_failure_preserves_http_error_contract() {
        let error =
            LandscapeApiError::from(GatewayError::Service(GatewayServiceError::StopFailed {
                reason: "completion channel closed".to_string(),
            }));
        assert_eq!(error.error_id(), "gateway.stop_failed");
        assert_eq!(error.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            error.error_args(),
            serde_json::json!({ "reason": "completion channel closed" })
        );

        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "data": null,
                "error_id": "gateway.stop_failed",
                "message": "Failed to stop gateway: completion channel closed",
                "args": { "reason": "completion channel closed" },
            })
        );
    }

    #[tokio::test]
    async fn invalid_stored_gateway_rule_preserves_safe_http_error_contract() {
        let id = landscape_common::database::ConfigId::from_u128(1);
        let reason = "invalid 'upstream' configuration";
        let error = LandscapeApiError::from(GatewayError::Rule(
            GatewayRuleConfigError::InvalidStoredRule { id, reason: reason.to_string() },
        ));
        assert_eq!(error.error_id(), "gateway.invalid_stored_rule");
        assert_eq!(error.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.error_args(), serde_json::json!({ "id": id, "reason": reason }));

        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        // Expose the row ID and column diagnostic without any stored JSON payload.
        assert_eq!(
            body,
            serde_json::json!({
                "data": null,
                "error_id": "gateway.invalid_stored_rule",
                "message": format!("Stored gateway rule '{id}' is invalid: {reason}"),
                "args": { "id": id, "reason": reason },
            })
        );
    }

    #[test]
    fn direct_db_error_conflict_maps_to_409_conflict() {
        let e = LandscapeApiError::Database(DbError::Conflict);
        assert_eq!(e.error_id(), "config.conflict");
        assert_eq!(e.http_status(), StatusCode::CONFLICT);
        assert_eq!(
            e.to_public_message(),
            "Configuration has been modified by others. Please refresh and try again."
        );
    }

    #[test]
    fn nested_db_error_conflict_delegates_id_status_and_message() {
        for e in [
            LandscapeApiError::Ddns(DdnsError::Database(DbError::Conflict)),
            LandscapeApiError::FlowRule(FlowRuleError::Database(DbError::Conflict)),
            LandscapeApiError::StaticNat(StaticNatError::Database(DbError::Conflict)),
            LandscapeApiError::LanIPv6(LanIPv6Error::Database(DbError::Conflict)),
            LandscapeApiError::DnsProviderProfile(DnsProviderProfileError::Database(
                DbError::Conflict,
            )),
            LandscapeApiError::DnsRule(DnsRuleError::Database(DbError::Conflict)),
            LandscapeApiError::Geo(GeoError::Database(DbError::Conflict)),
            LandscapeApiError::Cert(CertError::Database(DbError::Conflict)),
        ] {
            assert_eq!(e.error_id(), "config.conflict");
            assert_eq!(e.http_status(), StatusCode::CONFLICT);
            assert_eq!(
                e.to_public_message(),
                "Configuration has been modified by others. Please refresh and try again."
            );
        }
    }

    #[test]
    fn nested_lan_ipv6_config_error_preserves_id_and_status() {
        let e =
            LandscapeApiError::LanIPv6(LanIPv6Error::Config(LanIPv6ConfigError::ConfigConflict));
        assert_eq!(e.error_id(), "lan_ipv6.config_conflict");
        assert_eq!(e.http_status(), StatusCode::CONFLICT);
    }

    #[test]
    fn nested_ddns_config_error_preserves_id_and_status() {
        let e = LandscapeApiError::ServiceConfig(ServiceConfigError::Ddns(
            DdnsConfigError::InvalidConfig("bad".to_string()),
        ));
        assert_eq!(e.error_id(), "ddns.invalid_config");
        assert_eq!(e.http_status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[test]
    fn nested_cert_config_error_preserves_id_and_status() {
        let e = LandscapeApiError::ServiceConfig(ServiceConfigError::Cert(
            CertConfigError::StagingNotSupported,
        ));
        assert_eq!(e.error_id(), "cert.staging_not_supported");
        assert_eq!(e.http_status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn nested_geo_config_error_preserves_id_and_status() {
        let e = LandscapeApiError::Geo(GeoError::Config(GeoConfigError::IpInvalidLookupAddress(
            "nope".to_string(),
        )));
        assert_eq!(e.error_id(), "geo_ip.invalid_lookup_address");
        assert_eq!(e.http_status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn nested_dns_config_errors_preserve_ids_and_statuses() {
        let cases = [
            (
                LandscapeApiError::DnsProviderProfile(DnsProviderProfileError::Config(
                    DnsProviderProfileConfigError::NameConflict("dup".to_string()),
                )),
                "dns_provider_profile.name_conflict",
                StatusCode::CONFLICT,
            ),
            (
                LandscapeApiError::DnsRule(DnsRuleError::Config(
                    DnsRuleConfigError::CannotChangeFlow(ConfigId::from_u128(1)),
                )),
                "dns_rule.cannot_change_flow",
                StatusCode::BAD_REQUEST,
            ),
        ];
        for (e, id, status) in cases {
            assert_eq!(e.error_id(), id);
            assert_eq!(e.http_status(), status);
        }
    }

    #[test]
    fn nested_db_error_database_is_redacted() {
        let db_err = DbError::Database(DbErr::Custom("secret constraint detail".to_string()));
        let e = LandscapeApiError::Ddns(DdnsError::Database(db_err));
        assert_eq!(e.error_id(), "database.error");
        assert_eq!(e.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
        let msg = e.to_public_message();
        assert!(!msg.contains("secret"));
        assert_eq!(msg, "Database operation failed, please try again later");
    }

    #[test]
    fn nested_db_error_conflict_response_is_409() {
        let e = LandscapeApiError::Ddns(DdnsError::Database(DbError::Conflict));
        let resp = e.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }
    #[test]
    fn config_update_errors_preserve_domain_and_storage_metadata() {
        let dns =
            LandscapeApiError::from(ConfigUpdateError::from(DnsConfigError::DohPortConflict {
                port: 53,
            }));
        assert_eq!(dns.error_id(), "dns_service.doh_port_conflict");
        assert_eq!(dns.http_status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(dns.error_args()["port"], 53);
        let metric = LandscapeApiError::from(ConfigUpdateError::from(
            landscape_common::system::metric::MetricError::InvalidCleanupTimeBudget { value: 61 },
        ));
        assert_eq!(metric.error_id(), "metric.invalid_cleanup_time_budget");
        assert_eq!(metric.http_status(), StatusCode::UNPROCESSABLE_ENTITY);
        let conflict = LandscapeApiError::from(ConfigUpdateError::from(DbError::Conflict));
        assert_eq!(conflict.error_id(), "config.conflict");
        assert_eq!(conflict.http_status(), StatusCode::CONFLICT);
    }
}
