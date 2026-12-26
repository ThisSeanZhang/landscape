use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use landscape_common::api_response::LandscapeApiResp as CommonLandscapeApiResp;
use landscape_common::database::ServiceConfigError;
use landscape_common::database::error::DbError;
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
use landscape_common::domain::iface::IfaceError;
use landscape_common::domain::init::InitConfigError;
use landscape_common::domain::lan::dhcpv4::DhcpError;
use landscape_common::domain::lan::ipv6::LanIPv6Error;
use landscape_common::domain::static_nat::error::StaticNatError;
use landscape_common::domain::wan::firewall::FirewallError;
use landscape_common::domain::wan::link::WanLinkError;
use landscape_common::error::LdApiErrorInfo;
use landscape_common::system::auth::AuthError;
use landscape_common::system::config::{ConfigUpdateError, LanHostnameError};
use landscape_common::system::container::ContainerApiError;
use landscape_common::system::docker::DockerError;
use landscape_common::system::time::TimeSyncError;

use crate::api::LandscapeApiResp;

macro_rules! define_landscape_api_error {
    ($($variant:ident($ty:ty)),* $(,)?) => {
        #[derive(thiserror::Error, Debug)]
        pub enum LandscapeApiError {
            $(
                #[error(transparent)]
                $variant(#[from] $ty),
            )*

            // Generic request parsing errors
            #[error("Invalid JSON: {0}")]
            JsonError(#[from] serde_json::Error),
            #[error("Invalid request body: {0}")]
            JsonRejection(JsonRejection),
        }

        impl LandscapeApiError {
            pub fn error_id(&self) -> &str {
                match self {
                    $( Self::$variant(e) => e.error_id(), )*
                    Self::JsonError(_) => "request.invalid_json",
                    Self::JsonRejection(_) => "request.invalid_body",
                }
            }

            pub fn http_status(&self) -> StatusCode {
                match self {
                    $( Self::$variant(e) => StatusCode::from_u16(e.http_status_code()).unwrap(), )*
                    Self::JsonError(_) => StatusCode::BAD_REQUEST,
                    Self::JsonRejection(r) => r.status(),
                }
            }

            pub fn error_args(&self) -> serde_json::Value {
                match self {
                    $( Self::$variant(e) => e.error_args(), )*
                    Self::JsonError(_) | Self::JsonRejection(_) => serde_json::json!({}),
                }
            }

            /// Public-safe message: database/internal errors only get a generic hint,
            /// full details go to server logs. Domain errors forward to their own
            /// `to_public_message` so transparently-wrapped `DbError`s and redacted
            /// `*ServiceError`s keep their redaction.
            pub fn to_public_message(&self) -> String {
                match self {
                    $( Self::$variant(e) => e.to_public_message(), )*
                    Self::JsonError(_) | Self::JsonRejection(_) => self.to_string(),
                }
            }
        }
    };
}

define_landscape_api_error! {
    ConfigUpdate(ConfigUpdateError),
    Cert(CertError),
    DnsRule(DnsRuleError),
    DnsService(DnsServiceError),
    DnsConfig(DnsConfigError),
    Dns(DnsError),
    DnsUpstream(DnsUpstreamError),
    DnsRedirect(DnsRedirectError),
    DnsProviderProfile(DnsProviderProfileError),
    Ddns(DdnsError),
    FlowRule(FlowRuleError),
    Firewall(FirewallError),
    WanLink(WanLinkError),
    Dhcp(DhcpError),
    LanIPv6(LanIPv6Error),
    Geo(GeoError),
    Iface(IfaceError),
    StaticNat(StaticNatError),
    DstIpRule(DstIpRuleError),
    EnrolledDevice(EnrolledDeviceError),
    ServiceConfig(ServiceConfigError),
    Auth(AuthError),
    Container(ContainerApiError),
    Docker(DockerError),
    Gateway(GatewayError),
    LanHostname(LanHostnameError),
    TimeSync(TimeSyncError),
    InitConfig(InitConfigError),
    Database(DbError),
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
            LandscapeApiError::DstIpRule(DstIpRuleError::Database(DbError::Conflict)),
            LandscapeApiError::Dhcp(DhcpError::Database(DbError::Conflict)),
            LandscapeApiError::EnrolledDevice(EnrolledDeviceError::Database(DbError::Conflict)),
            LandscapeApiError::WanLink(WanLinkError::Database(DbError::Conflict)),
            LandscapeApiError::Iface(IfaceError::Database(DbError::Conflict)),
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
            DdnsConfigError::DuplicateRecord {
                record: "www".to_string(),
                zone_name: "example.com".to_string(),
            },
        ));
        assert_eq!(e.error_id(), "ddns.duplicate_record");
        assert_eq!(e.http_status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            e.error_args(),
            serde_json::json!({ "record": "www", "zone_name": "example.com" })
        );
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
    fn nested_enrolled_device_config_error_preserves_id_and_status() {
        use landscape_common::domain::device::EnrolledDeviceConfigError;

        let e = LandscapeApiError::ServiceConfig(ServiceConfigError::EnrolledDevice(
            EnrolledDeviceConfigError::HostnameConflict { hostname: "nas".to_string() },
        ));
        assert_eq!(e.error_id(), "enrolled_device.hostname_conflict");
        assert_eq!(e.http_status(), StatusCode::CONFLICT);
        assert_eq!(e.error_args(), serde_json::json!({ "hostname": "nas" }));
    }

    #[test]
    fn nested_lan_and_static_nat_config_errors_preserve_ids_and_statuses() {
        use landscape_common::domain::flow::FlowRuleConfigError;
        use landscape_common::domain::lan::dhcpv4::DhcpConfigError;
        use landscape_common::domain::lan::wifi::WifiConfigError;
        use landscape_common::domain::static_nat::error::StaticNatConfigError;

        let cases = [
            (
                LandscapeApiError::ServiceConfig(ServiceConfigError::Flow(
                    FlowRuleConfigError::FlowIdNotFound(42),
                )),
                "flow_rule.flow_id_not_found",
                StatusCode::NOT_FOUND,
                serde_json::json!({ "0": "42" }),
            ),
            (
                LandscapeApiError::ServiceConfig(ServiceConfigError::Wifi(
                    WifiConfigError::ConfigTooLong { len: 9000, max: 8192 },
                )),
                "wifi.config_too_long",
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({ "len": 9000, "max": 8192 }),
            ),
            (
                LandscapeApiError::ServiceConfig(ServiceConfigError::Dhcp(
                    DhcpConfigError::InvalidNetworkMask { mask: 31 },
                )),
                "dhcp.invalid_network_mask",
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({ "mask": 31 }),
            ),
            (
                LandscapeApiError::ServiceConfig(ServiceConfigError::StaticNat(
                    StaticNatConfigError::DuplicatePort { port: 8080, index: 1 },
                )),
                "static_nat.duplicate_port",
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({ "port": 8080, "index": 1 }),
            ),
            (
                LandscapeApiError::ServiceConfig(ServiceConfigError::LanIpv6(
                    LanIPv6ConfigError::DuplicateGroupId { group_id: "g1".to_string() },
                )),
                "lan_ipv6.duplicate_group_id",
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({ "group_id": "g1" }),
            ),
        ];

        for (err, expected_id, expected_status, expected_args) in cases {
            assert_eq!(err.error_id(), expected_id);
            assert_eq!(err.http_status(), expected_status);
            assert_eq!(err.error_args(), expected_args);
        }
    }

    #[test]
    fn nested_wan_link_errors_preserve_ids_and_statuses() {
        use landscape_common::domain::wan::link::{WanLinkConfigError, WanLinkServiceError};

        let cfg_err = LandscapeApiError::ServiceConfig(ServiceConfigError::WanLink(
            WanLinkConfigError::DuplicateEthernetLink { iface_name: "eth0".to_string() },
        ));
        assert_eq!(cfg_err.error_id(), "wan_link.duplicate_ethernet_link");
        assert_eq!(cfg_err.http_status(), StatusCode::CONFLICT);
        assert_eq!(cfg_err.error_args(), serde_json::json!({ "iface_name": "eth0" }));

        let svc_err = LandscapeApiError::WanLink(WanLinkError::Service(
            WanLinkServiceError::DeleteEnabledPppdLink(ConfigId::from_u128(7)),
        ));
        assert_eq!(svc_err.error_id(), "wan_link.delete_enabled_pppd");
        assert_eq!(svc_err.http_status(), StatusCode::CONFLICT);
    }

    #[test]
    fn nested_iface_errors_preserve_ids_and_statuses() {
        use landscape_common::domain::iface::zone::ServiceKind;
        use landscape_common::domain::iface::{
            IfaceConfigError, IfaceServiceError, VlanCreateError,
        };

        let cfg_err = LandscapeApiError::ServiceConfig(ServiceConfigError::Iface(
            IfaceConfigError::BridgeAlreadyExists { name: "br0".to_string() },
        ));
        assert_eq!(cfg_err.error_id(), "iface.bridge_already_exists");
        assert_eq!(cfg_err.http_status(), StatusCode::CONFLICT);
        assert_eq!(cfg_err.error_args(), serde_json::json!({ "name": "br0" }));

        let zone_err = LandscapeApiError::ServiceConfig(ServiceConfigError::Iface(
            IfaceConfigError::ZoneMismatch {
                service_name: ServiceKind::WanLink,
                iface_name: "br0".to_string(),
            },
        ));
        assert_eq!(zone_err.error_id(), "iface.zone_mismatch");
        assert_eq!(zone_err.http_status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            zone_err.error_args(),
            serde_json::json!({ "service_name": "wan_link", "iface_name": "br0" })
        );

        let svc_err =
            LandscapeApiError::Iface(IfaceError::Service(IfaceServiceError::CreateBridgeFailed {
                name: "br0".to_string(),
            }));
        assert_eq!(svc_err.error_id(), "iface.create_bridge_failed");
        assert_eq!(svc_err.http_status(), StatusCode::INTERNAL_SERVER_ERROR);

        let vlan_unsupported = LandscapeApiError::Iface(IfaceError::Service(
            IfaceServiceError::VlanCreate(VlanCreateError::KernelUnsupported {
                name: "eth0.100".to_string(),
                detail: "Module 8021q not found".to_string(),
            }),
        ));
        assert_eq!(vlan_unsupported.error_id(), "iface.vlan.create_vlan_kernel_unsupported");
        assert_eq!(vlan_unsupported.http_status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(
            vlan_unsupported.error_args(),
            serde_json::json!({
                "name": "eth0.100",
                "detail": "Module 8021q not found",
            })
        );

        let vlan_failed = LandscapeApiError::Iface(IfaceError::Service(
            IfaceServiceError::VlanCreate(VlanCreateError::Failed {
                name: "eth0.100".to_string(),
                detail: "operation not supported (errno -95)".to_string(),
            }),
        ));
        assert_eq!(vlan_failed.error_id(), "iface.vlan.create_vlan_failed");
        assert_eq!(vlan_failed.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            vlan_failed.error_args(),
            serde_json::json!({
                "name": "eth0.100",
                "detail": "operation not supported (errno -95)",
            })
        );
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
        let db_err = DbError::database_msg("secret constraint detail");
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

    #[test]
    fn internal_500_service_errors_redact_messages_and_args() {
        use landscape_common::domain::geo::GeoServiceError;

        let cases = [
            (
                LandscapeApiError::DnsService(DnsServiceError::Internal),
                "dns_service.internal",
                "DNS service internal error",
            ),
            (
                LandscapeApiError::Dns(DnsError::Service(DnsServiceError::Io(
                    std::io::Error::other("/var/lib/secret"),
                ))),
                "dns_service.io",
                "DNS service I/O error",
            ),
            (
                LandscapeApiError::DnsService(DnsServiceError::Cache),
                "dns_service.cache",
                "DNS cache error",
            ),
            (
                LandscapeApiError::Geo(GeoError::Service(GeoServiceError::raw_dat_read_failed(
                    "/root/.landscape/geo.dat permission denied",
                ))),
                "geo.raw_dat_read_failed",
                "Failed to read Geo source file",
            ),
            (
                LandscapeApiError::Database(DbError::Internal(
                    "toml parse diagnostic detail".to_string(),
                )),
                "internal.error",
                "Internal error, please try again later",
            ),
            (
                LandscapeApiError::Auth(AuthError::JwtCreationFailed),
                "auth.token_creation_failed",
                "Token creation failed",
            ),
            (
                LandscapeApiError::InitConfig(InitConfigError::ExportSerialization),
                "init_config.export_serialization_failed",
                "Failed to serialize the exported configuration",
            ),
        ];

        for (err, expected_id, expected_msg) in cases {
            assert_eq!(err.error_id(), expected_id);
            assert_eq!(err.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(err.to_public_message(), expected_msg);
            assert_eq!(err.error_args(), serde_json::json!({}));
        }
    }

    #[test]
    fn all_api_error_ids_have_en_and_zh_i18n_entries() {
        use std::path::{Path, PathBuf};

        fn collect_files(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else { return };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    collect_files(&path, ext, out);
                } else if path.extension().and_then(|s| s.to_str()) == Some(ext) {
                    out.push(path);
                }
            }
        }

        fn extract_api_error_ids(src: &str) -> Vec<String> {
            let mut ids = Vec::new();
            let mut rest = src;
            while let Some(pos) = rest.find("#[api_error(") {
                let after = &rest[pos + "#[api_error(".len()..];
                let Some(end) = after.find(")]") else { break };
                let attr_body = &after[..end];
                if let Some(id_pos) = attr_body.find("id") {
                    let after_id = &attr_body[id_pos + 2..];
                    if let Some(eq_pos) = after_id.find('=') {
                        let after_eq = after_id[eq_pos + 1..].trim_start();
                        if let Some(stripped) = after_eq.strip_prefix('"')
                            && let Some(q_end) = stripped.find('"')
                        {
                            ids.push(stripped[..q_end].to_string());
                        }
                    }
                }
                rest = &after[end + 2..];
            }
            ids
        }

        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut rs_files = Vec::new();
        collect_files(&workspace_root.join("landscape-common/src"), "rs", &mut rs_files);
        collect_files(&workspace_root.join("landscape-webserver/src"), "rs", &mut rs_files);

        let mut error_ids = std::collections::BTreeSet::new();
        for file in rs_files {
            // Skip macro test fixtures if any
            let content = std::fs::read_to_string(&file).unwrap();
            for id in extract_api_error_ids(&content) {
                error_ids.insert(id);
            }
        }
        error_ids.insert("request.invalid_json".to_string());
        error_ids.insert("request.invalid_body".to_string());

        for locale in ["en", "zh"] {
            let mut ts_files = Vec::new();
            collect_files(
                &workspace_root.join("landscape-webui/src/i18n").join(locale),
                "ts",
                &mut ts_files,
            );
            let combined: String =
                ts_files.iter().map(|p| std::fs::read_to_string(p).unwrap()).collect();

            let missing: Vec<_> = error_ids
                .iter()
                .filter(|id| {
                    !combined.contains(&format!("\"{id}\""))
                        && !combined.contains(&format!("'{id}'"))
                })
                .cloned()
                .collect();
            assert!(
                missing.is_empty(),
                "missing `{locale}` webui i18n translations for api_error ids: {missing:?}"
            );
        }
    }
}
