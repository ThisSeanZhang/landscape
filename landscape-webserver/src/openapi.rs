use axum::{Router, body::Bytes, http::header, response::Redirect, routing::get};
use utoipa::openapi::PathItem;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};
use utoipa_axum::router::OpenApiRouter;

use crate::LandscapeApp;
use crate::auth::get_auth_openapi_router;
use crate::cert::accounts::get_cert_account_paths;
use crate::cert::certs::get_cert_paths;
#[cfg(feature = "container")]
use crate::container::get_container_paths;
use crate::devices::get_enrolled_device_config_paths;
use crate::dns::ddns::get_ddns_paths;
use crate::dns::provider_profiles::get_dns_provider_profile_paths;
use crate::dns::redirects::get_dns_redirect_config_paths;
use crate::dns::rules::get_dns_rule_config_paths;
use crate::dns::service::get_dns_service_paths;
use crate::dns::upstreams::get_dns_upstream_config_paths;
use crate::docker::get_docker_paths;
use crate::firewall::blacklists::get_firewall_blacklist_config_paths;
use crate::flow::dst_ip_rules::get_dst_ip_rule_config_paths;
use crate::flow::rules::get_flow_rule_config_paths;
use crate::gateway::get_gateway_paths;
use crate::geo::ips::get_geo_ip_config_paths;
use crate::geo::sites::get_geo_site_config_paths;
use crate::interfaces::get_iface_paths;
use crate::metrics::get_metric_paths;
use crate::nat::static_nat4_mappings::get_static_nat_mapping_v4_paths;
use crate::nat::static_nat6_mappings::get_static_nat_mapping_v6_paths;
use crate::self_monitor::memory::get_memory_paths;
use crate::services::client::get_client_paths;
use crate::services::dhcp_v4::get_dhcp_v4_service_paths;
use crate::services::ip::get_iface_ipconfig_paths;
use crate::services::ipv6pd::get_iface_pdclient_paths;
use crate::services::lan::get_route_lan_paths;
use crate::services::lan_device::get_lan_device_paths;
use crate::services::lan_ipv6::get_lan_ipv6_paths;
use crate::services::lan_network::get_lan_network_paths;
use crate::services::routing::get_route_paths;
use crate::services::wan::get_route_wan_paths;
use crate::services::wan_link::get_wan_link_paths;
use crate::services::wan_shaper::get_wan_shaper_paths;
use crate::services::wifi::get_wifi_service_paths;
use crate::system::config::get_sys_config_paths;
use crate::system::info::get_sys_info_paths;

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer_auth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some("Login via /api/auth/login, then paste the token here"))
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    modifiers(&SecurityAddon),
    security(("bearer_auth" = [])),
    info(
        title = "Landscape Router API",
        version = env!("CARGO_PKG_VERSION"),
        description = "Landscape Router REST API"
    ),
    tags(
        (name = "Auth", description = "Authentication"),
        (name = "Interfaces", description = "Network interface management"),
        (name = "System Config", description = "System configuration management"),
        (name = "System Info", description = "System information and status"),
        (name = "Self-Monitor", description = "Router process self-monitoring (memory, CPU later)"),
        (name = "Route", description = "Route tracing and cache management"),
        (name = "Route WAN", description = "WAN route service management"),
        (name = "LAN Network", description = "LAN network and interface membership configuration"),
        (name = "Route LAN", description = "LAN route service management"),
        (name = "WAN Link", description = "WAN link service (aggregated per-link WAN services)"),
        (name = "WAN Shaper", description = "Per-WAN-link egress shaper (HTB + cake)"),
        (name = "IP Config", description = "Interface IP configuration service"),
        (name = "Client", description = "Current API caller identity lookup"),
        (name = "DHCPv4", description = "DHCPv4 server service"),
        (name = "WiFi", description = "WiFi service"),
        (name = "IPv6 PD", description = "IPv6 prefix delegation service"),
        (name = "LAN IPv6", description = "LAN IPv6 service (RA + DHCPv6)"),
        (name = "DNS Service", description = "DNS service management"),
        (name = "DDNS", description = "Dynamic DNS job management"),
        (name = "DNS Provider Profiles", description = "Reusable DNS provider credentials"),
        (name = "DNS Rules", description = "DNS rule configuration"),
        (name = "DNS Redirects", description = "DNS redirect configuration"),
        (name = "DNS Upstreams", description = "DNS upstream configuration"),
        (name = "Firewall Blacklists", description = "Firewall blacklist configuration"),
        (name = "Flow Rules", description = "Flow rule configuration"),
        (name = "Destination IP Rules", description = "Destination IP rule configuration"),
        (name = "Static NAT Mappings", description = "Static NAT mapping configuration"),
        (name = "Geo Sites", description = "Geo site configuration"),
        (name = "Geo IPs", description = "Geo IP configuration"),
        (name = "Enrolled Devices", description = "Enrolled device management"),
        (name = "Certificate Accounts", description = "ACME certificate account management"),
        (name = "Certificates", description = "Certificate management"),
        (name = "Docker", description = "Docker container management"),
        (name = "Docker Images", description = "Docker image management"),
        (name = "Docker Networks", description = "Docker network management"),
        (name = "Container", description = "Native container management"),
        (name = "Container Images", description = "Native container image management"),
        (name = "Metric", description = "Metric data and statistics"),
        (name = "Gateway", description = "HTTP/HTTPS reverse proxy gateway"),
    ),
    components(schemas(
        landscape_common::domain::geo::GeoFileCacheKey,
        landscape_common::domain::geo::QueryGeoKey,
        landscape_common::domain::geo::GeoDomainConfig,
        landscape_common::domain::geo::GeoIpConfig,
        // Auth types
        landscape_common::system::auth::LoginResult,
        landscape_common::system::auth::AuthStatusResponse,
        landscape_common::system::auth::InitAdminRequest,
        landscape_common::system::auth::AuthSessionInfo,
        landscape_common::system::auth::ResetLocalPasswordRequest,
        landscape_common::system::config::ChangePasswordRequest,
        // Schemas referenced by IntoParams but not auto-registered
        landscape_common::system::metric::connect::ConnectSortKey,
        landscape_common::system::metric::connect::SortOrder,
        landscape_common::system::metric::dns::DnsSortKey,
        landscape_common::system::metric::dns::DnsOutcome,
        landscape_common::domain::dns::rule::LandscapeDnsRecordType,
        landscape_common::domain::dns::FlowDnsPhase,
        landscape_common::domain::dns::FlowDnsStatus,
        landscape_common::domain::dns::DnsServicePhase,
        landscape_common::domain::dns::DnsServiceStatus,
        // WebSocket types (no endpoint, registered for ORVAL codegen)
        landscape_common::system::docker::image::ImgPullEvent,
        // Native container image API/websocket types
        landscape_common::system::container::ContainerImageContainerRef,
        landscape_common::system::container::ContainerImageSummary,
        landscape_common::system::container::ContainerRegistryAuth,
        landscape_common::system::container::ContainerRegistry,
        landscape_common::system::container::ContainerRegistryKind,
        landscape_common::system::container::ContainerRegistryRoute,
        landscape_common::system::container::ContainerImagePullReq,
        landscape_common::system::container::ContainerImageTask,
        landscape_common::system::container::ContainerImageTaskItem,
        landscape_common::system::container::ContainerImageEvent,
        landscape_common::system::pty::LandscapePtySize,
        landscape_common::system::pty::LandscapePtyConfig,
        landscape_common::system::pty::PtyInMessage,
        landscape_common::system::pty::PtyOutMessage,
        // UI Config
        landscape_common::system::config::LandscapeThemeStyleConfig,
        landscape_common::system::ui::dashboard::DashboardProfile,
        // System capabilities
        landscape_common::system::capability::Capability,
        // Route status view
        landscape_common::route::RouteStatusView,
        landscape_common::route::WanRouteEntry,
        landscape_common::domain::wan::link::WanLinkHealthState,
        landscape_common::route::Ipv4LanRouteEntry,
        landscape_common::route::Ipv6LanRouteEntry,
        landscape_common::route::RouteOwner,
        landscape_common::route::RouteTargetInfo,
        landscape_common::route::LanRouteInfo,
        landscape_common::route::LanRouteMode,
        landscape_common::route::LanIPv6RouteKey,
    ))
)]
pub struct ApiDoc;

// ── Domain-based OpenApiRouter builders ──────────────────────────────

/// /interfaces — network interface management
pub fn build_interfaces_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_iface_paths())
}

/// /system — system info and global config
pub fn build_system_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_sys_config_paths()).merge(get_sys_info_paths())
}

/// /self-monitor — router process self-monitoring (memory now, CPU later)
pub fn build_self_monitor_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_memory_paths())
}

/// /services — per-interface network services
pub fn build_services_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .merge(get_route_paths())
        .merge(get_route_wan_paths())
        .merge(get_route_lan_paths())
        .merge(get_lan_network_paths())
        .merge(get_wan_link_paths())
        .merge(crate::services::portal_profiles::get_portal_profile_paths())
        .merge(get_wan_shaper_paths())
        .merge(get_client_paths())
        .merge(get_iface_ipconfig_paths())
        .merge(get_dhcp_v4_service_paths())
        .merge(get_wifi_service_paths())
        .merge(get_iface_pdclient_paths())
        .merge(get_lan_device_paths())
        .merge(get_lan_ipv6_paths())
}

/// /dns — DNS service + rules + redirects + upstreams
pub fn build_dns_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .merge(get_dns_service_paths())
        .merge(get_ddns_paths())
        .merge(get_dns_provider_profile_paths())
        .merge(get_dns_rule_config_paths())
        .merge(get_dns_redirect_config_paths())
        .merge(get_dns_upstream_config_paths())
}

/// /firewall — firewall blacklists (rules temporarily disabled)
pub fn build_firewall_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_firewall_blacklist_config_paths())
}

/// /flow — flow rules + destination IP rules
pub fn build_flow_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_flow_rule_config_paths()).merge(get_dst_ip_rule_config_paths())
}

/// /nat — static NAT mappings
pub fn build_nat_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .merge(get_static_nat_mapping_v4_paths())
        .merge(get_static_nat_mapping_v6_paths())
}

/// /geo — geo sites + geo IPs
pub fn build_geo_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_geo_site_config_paths()).merge(get_geo_ip_config_paths())
}

/// /devices — enrolled devices
pub fn build_devices_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_enrolled_device_config_paths())
}

/// /cert — certificate accounts + orders
pub fn build_cert_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_cert_account_paths()).merge(get_cert_paths())
}

/// /docker — Docker service + containers + images + networks
pub fn build_docker_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_docker_paths())
}

/// /container — native container images
#[cfg(feature = "container")]
pub fn build_container_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_container_paths())
}

/// /metrics — monitoring metrics
pub fn build_metrics_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_metric_paths())
}

/// /gateway — HTTP/HTTPS reverse proxy gateway
pub fn build_gateway_openapi_router() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new().merge(get_gateway_paths())
}

// ── OpenAPI spec assembly ────────────────────────────────────────────

/// Prepend a prefix to all OpenAPI paths in the spec.
fn prefix_paths(openapi: &mut utoipa::openapi::OpenApi, prefix: &str) {
    let old_paths: std::collections::BTreeMap<String, PathItem> =
        std::mem::take(&mut openapi.paths.paths);
    for (path, item) in old_paths {
        openapi.paths.paths.insert(format!("{prefix}{path}"), item);
    }
}

/// Build the full OpenAPI spec with correct URL prefixes matching actual served routes.
/// Always includes `POST /api/auth/init` so compile-time schema export covers all endpoints.
#[cfg(test)]
pub fn build_full_openapi_spec() -> utoipa::openapi::OpenApi {
    build_runtime_openapi_spec(true)
}

/// Build the OpenAPI spec served at `/api/docs`, omitting `POST /api/auth/init` when disabled.
pub fn build_runtime_openapi_spec(include_web_init: bool) -> utoipa::openapi::OpenApi {
    // We need one router that carries the ApiDoc base spec
    let (_, mut spec) =
        OpenApiRouter::<LandscapeApp>::with_openapi(ApiDoc::openapi()).split_for_parts();

    // Auth (state = AuthService)
    let (_, mut auth_openapi) = get_auth_openapi_router(include_web_init).split_for_parts();
    prefix_paths(&mut auth_openapi, "/api/auth");
    spec.merge(auth_openapi);

    // /api/v1/system
    let (_, mut system_openapi) = build_system_openapi_router().split_for_parts();
    prefix_paths(&mut system_openapi, "/api/v1/system");
    spec.merge(system_openapi);

    // /api/v1/self-monitor — process self-monitoring
    let (_, mut self_monitor_openapi) = build_self_monitor_openapi_router().split_for_parts();
    prefix_paths(&mut self_monitor_openapi, "/api/v1/self-monitor");
    spec.merge(self_monitor_openapi);

    // /api/v1/interfaces
    let (_, mut interfaces_openapi) = build_interfaces_openapi_router().split_for_parts();
    prefix_paths(&mut interfaces_openapi, "/api/v1/interfaces");
    spec.merge(interfaces_openapi);

    // /api/v1/services
    let (_, mut services_openapi) = build_services_openapi_router().split_for_parts();
    prefix_paths(&mut services_openapi, "/api/v1/services");
    spec.merge(services_openapi);

    // /api/v1/dns
    let (_, mut dns_openapi) = build_dns_openapi_router().split_for_parts();
    prefix_paths(&mut dns_openapi, "/api/v1/dns");
    spec.merge(dns_openapi);

    // /api/v1/firewall
    let (_, mut firewall_openapi) = build_firewall_openapi_router().split_for_parts();
    prefix_paths(&mut firewall_openapi, "/api/v1/firewall");
    spec.merge(firewall_openapi);

    // /api/v1/flow
    let (_, mut flow_openapi) = build_flow_openapi_router().split_for_parts();
    prefix_paths(&mut flow_openapi, "/api/v1/flow");
    spec.merge(flow_openapi);

    // /api/v1/nat
    let (_, mut nat_openapi) = build_nat_openapi_router().split_for_parts();
    prefix_paths(&mut nat_openapi, "/api/v1/nat");
    spec.merge(nat_openapi);

    // /api/v1/geo
    let (_, mut geo_openapi) = build_geo_openapi_router().split_for_parts();
    prefix_paths(&mut geo_openapi, "/api/v1/geo");
    spec.merge(geo_openapi);

    // /api/v1/devices
    let (_, mut devices_openapi) = build_devices_openapi_router().split_for_parts();
    prefix_paths(&mut devices_openapi, "/api/v1/devices");
    spec.merge(devices_openapi);

    // /api/v1/cert
    let (_, mut cert_openapi) = build_cert_openapi_router().split_for_parts();
    prefix_paths(&mut cert_openapi, "/api/v1/cert");
    spec.merge(cert_openapi);

    // /api/v1/docker
    let (_, mut docker_openapi) = build_docker_openapi_router().split_for_parts();
    prefix_paths(&mut docker_openapi, "/api/v1/docker");
    spec.merge(docker_openapi);

    // /api/v1/container
    #[cfg(feature = "container")]
    {
        let (_, mut container_openapi) = build_container_openapi_router().split_for_parts();
        prefix_paths(&mut container_openapi, "/api/v1/container");
        spec.merge(container_openapi);
    }

    // /api/v1/metrics
    let (_, mut metrics_openapi) = build_metrics_openapi_router().split_for_parts();
    prefix_paths(&mut metrics_openapi, "/api/v1/metrics");
    spec.merge(metrics_openapi);

    // /api/v1/gateway
    let (_, mut gateway_openapi) = build_gateway_openapi_router().split_for_parts();
    prefix_paths(&mut gateway_openapi, "/api/v1/gateway");
    spec.merge(gateway_openapi);

    // Group related tags for documentation viewers.
    let tag_groups = serde_json::json!([
        {
            "name": "Auth",
            "tags": ["Auth"]
        },
        {
            "name": "System",
            "tags": [
                "System Config",
                "System Info"
            ]
        },
        {
            "name": "Self-Monitor",
            "tags": ["Self-Monitor"]
        },
        {
            "name": "Network Interfaces",
            "tags": ["Interfaces"]
        },
        {
            "name": "Interface Services",
            "tags": [
                "Route",
                "Route WAN",
                "LAN Network",
                "Route LAN",
                "WAN Link",
                "WAN Shaper",
                "Client",
                "IP Config",
                "DHCPv4",
                "WiFi",
                "IPv6 PD",
                "LAN IPv6"
            ]
        },
        {
            "name": "DNS",
            "tags": [
                "DNS Service",
                "DNS Rules",
                "DNS Redirects",
                "DNS Upstreams"
            ]
        },
        {
            "name": "Firewall",
            "tags": [
                "Firewall Blacklists"
            ]
        },
        {
            "name": "Flow",
            "tags": [
                "Flow Rules",
                "Destination IP Rules"
            ]
        },
        {
            "name": "NAT",
            "tags": ["Static NAT Mappings"]
        },
        {
            "name": "Geo",
            "tags": [
                "Geo Sites",
                "Geo IPs"
            ]
        },
        {
            "name": "Devices",
            "tags": ["Enrolled Devices"]
        },
        {
            "name": "Certificate",
            "tags": ["Certificate Accounts", "Certificates"]
        },
        {
            "name": "Docker",
            "tags": [
                "Docker",
                "Docker Images",
                "Docker Networks"
            ]
        },
        {
            "name": "Container",
            "tags": [
                "Container",
                "Container Images"
            ]
        },
        {
            "name": "Metrics",
            "tags": ["Metric"]
        },
        {
            "name": "Gateway",
            "tags": ["Gateway"]
        }
    ]);
    spec.extensions
        .get_or_insert_with(Default::default)
        .insert("x-tagGroups".to_string(), tag_groups);

    spec
}

/// Serve the same feature-dependent schema to the Web UI and external clients.
/// Pre-serializes once so each request only clones a `Bytes` buffer. When initial
/// web setup is pending at startup, both variants are cached so `/api/auth/init`
/// disappears from the advertised OpenAPI documents immediately once setup completes.
pub fn documentation_router(
    auth: landscape::sys_service::auth_service::AuthService,
) -> anyhow::Result<Router> {
    let docs = OpenApiDocs::build(auth.need_web_init())?;
    Ok(docs.into_router(move || {
        let auth = auth.clone();
        async move { auth.check_need_web_init().await }
    }))
}

#[derive(Clone)]
struct SerializedOpenApi {
    json: Bytes,
    yaml: Bytes,
}

impl SerializedOpenApi {
    fn from_spec(spec: &utoipa::openapi::OpenApi) -> anyhow::Result<Self> {
        Ok(Self {
            json: Bytes::from(spec.to_json()?),
            yaml: Bytes::from(yaml_serde::to_string(spec)?),
        })
    }
}

#[derive(Clone)]
struct OpenApiDocs {
    without_init: SerializedOpenApi,
    with_init: Option<SerializedOpenApi>,
}

impl OpenApiDocs {
    fn build(initial_need_web_init: bool) -> anyhow::Result<Self> {
        let without_init = SerializedOpenApi::from_spec(&build_runtime_openapi_spec(false))?;
        let with_init = if initial_need_web_init {
            Some(SerializedOpenApi::from_spec(&build_runtime_openapi_spec(true))?)
        } else {
            None
        };
        Ok(Self { without_init, with_init })
    }

    fn into_router<F, Fut>(self, check_need_init: F) -> Router
    where
        F: Fn() -> Fut + Clone + Send + Sync + 'static,
        Fut: std::future::Future<Output = bool> + Send + 'static,
    {
        let json_headers = [
            (header::CONTENT_TYPE, "application/json"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"openapi.json\""),
        ];
        let yaml_headers = [
            (header::CONTENT_TYPE, "application/yaml"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"openapi.yaml\""),
        ];

        let json_docs = self.clone();
        let json_check = check_need_init.clone();
        let yaml_docs = self;
        let yaml_check = check_need_init;

        Router::new()
            .route("/docs", get(Redirect::temporary("/docs/")))
            .route(
                "/openapi.json",
                get(move || {
                    let docs = json_docs.clone();
                    let check = json_check.clone();
                    async move {
                        let body = match docs.with_init {
                            Some(with_init) if check().await => with_init.json,
                            _ => docs.without_init.json,
                        };
                        (json_headers, body)
                    }
                }),
            )
            .route(
                "/openapi.yaml",
                get(move || {
                    let docs = yaml_docs.clone();
                    let check = yaml_check.clone();
                    async move {
                        let body = match docs.with_init {
                            Some(with_init) if check().await => with_init.yaml,
                            _ => docs.without_init.yaml,
                        };
                        (yaml_headers, body)
                    }
                }),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    #[test]
    fn every_documented_operation_has_a_summary() {
        let spec = serde_json::to_value(build_full_openapi_spec()).unwrap();
        for (path, item) in spec["paths"].as_object().unwrap() {
            for (method, op) in item.as_object().unwrap() {
                if op.get("responses").is_some() {
                    assert!(
                        op["summary"].as_str().is_some_and(|s| !s.trim().is_empty()),
                        "missing OpenAPI summary for {method} {path}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn downloadable_documents_match_the_runtime_schema() {
        let need_init = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let checker = need_init.clone();
        let app = Router::new().nest(
            "/api",
            OpenApiDocs::build(true).unwrap().into_router(move || {
                let flag = checker.clone();
                async move { flag.load(std::sync::atomic::Ordering::Acquire) }
            }),
        );
        let expected_with_init = serde_json::to_value(build_full_openapi_spec()).unwrap();
        let expected_without_init =
            serde_json::to_value(build_runtime_openapi_spec(false)).unwrap();
        for (active_init, expected) in [(true, expected_with_init), (false, expected_without_init)]
        {
            need_init.store(active_init, std::sync::atomic::Ordering::Release);
            for format in ["json", "yaml"] {
                let filename = format!("openapi.{format}");
                let request = Request::get(format!("/api/{filename}")).body(Body::empty()).unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    response.headers()[header::CONTENT_TYPE],
                    format!("application/{format}")
                );
                assert_eq!(
                    response.headers()[header::CONTENT_DISPOSITION],
                    format!("attachment; filename=\"{filename}\"")
                );
                let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                let actual: serde_json::Value = if format == "json" {
                    serde_json::from_slice(&bytes).unwrap()
                } else {
                    yaml_serde::from_slice(&bytes).unwrap()
                };
                assert_eq!(actual, expected);
            }
        }
    }

    #[tokio::test]
    async fn legacy_docs_url_redirects_to_the_web_ui() {
        let app = Router::new()
            .nest("/api", OpenApiDocs::build(false).unwrap().into_router(|| async { false }));
        let request = Request::get("/api/docs").body(Body::empty()).unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(response.headers()[header::LOCATION], "/docs/");
    }

    #[test]
    fn system_info_routes_are_registered_without_starting_services() {
        let spec = build_full_openapi_spec();
        for path in [
            "/api/v1/system/info",
            "/api/v1/system/info/interval",
            "/api/v1/system/info/cpu_count",
            "/api/v1/system/info/net_dev",
            "/api/v1/system/info/capabilities",
            "/api/v1/system/info/xdp_redirect_able",
            "/api/v1/system/info/xdp_redirect_able/{ifname}",
        ] {
            assert!(spec.paths.paths[path].get.is_some(), "missing GET {path}");
        }
    }

    #[test]
    fn config_writes_use_distinct_create_and_update_routes() {
        let spec = build_full_openapi_spec();
        let paths = &spec.paths.paths;
        for collection in [
            "cert/accounts",
            "cert/certs",
            "devices/tags",
            "dns/ddns",
            "dns/provider_profiles",
            "dns/redirects",
            "dns/rules",
            "dns/upstreams",
            "firewall/blacklists",
            "flow/dst_ip_rules",
            "flow/rules",
            "gateway/rules",
            "geo/ips",
            "geo/sites",
            "nat/static_mappings/v4",
            "nat/static_mappings/v6",
            "services/wan-link-shapers",
            "services/wan-links",
            "services/dhcp_v4",
            "services/lan_ipv6",
            "services/wan",
            "services/wifi",
            #[cfg(feature = "container")]
            "container/containers",
            #[cfg(feature = "container")]
            "container/networks",
            #[cfg(feature = "container")]
            "container/registries",
        ] {
            let key = match collection {
                "services/dhcp_v4" | "services/lan_ipv6" => "lan_network_id",
                "services/wan" | "services/wifi" => "iface_name",
                _ => "id",
            };
            let base = format!("/api/v1/{collection}");
            let single = format!("{base}/{{{key}}}");
            let create = &paths[&base];
            let edit = &paths[&single];
            assert!(create.post.is_some() && create.put.is_none(), "{base}");
            assert!(edit.put.is_some() && edit.post.is_none(), "{single}");
            assert!(edit.get.is_some() && edit.delete.is_some(), "{single}");
        }
        assert!(paths["/api/v1/devices/all"].post.is_some());
        assert!(paths["/api/v1/devices/{id}"].put.is_some());
        for (path, methods) in paths.iter().filter(|(path, _)| path.ends_with("/batch")) {
            assert!(methods.post.is_some() && methods.put.is_none(), "{path}");
        }
    }

    #[test]
    fn lan_network_management_and_existing_choices_are_registered() {
        let spec = build_full_openapi_spec();
        let paths = &spec.paths.paths;
        let networks = &paths["/api/v1/services/lan-networks"];
        assert!(networks.get.is_some() && networks.post.is_some());
        assert!(paths["/api/v1/services/lan-networks/status"].get.is_some());
        let topology = &paths["/api/v1/services/lan-networks/topology"];
        assert!(topology.get.is_some() && topology.put.is_none());
        assert!(!paths.contains_key("/api/v1/services/lan-networks/topology/validate"));
        let iface = &paths["/api/v1/services/lan-networks/ifaces/{iface_name}"];
        assert!(iface.get.is_some() && iface.put.is_some());
        let network = &paths["/api/v1/services/lan-networks/{id}"];
        assert!(network.get.is_some() && network.put.is_some() && network.delete.is_some());
        assert!(paths["/api/v1/services/lan-networks/{id}/members"].get.is_some());
        let member = &paths["/api/v1/services/lan-networks/{id}/members/{iface_name}"];
        assert!(member.put.is_some() && member.delete.is_some());
        assert!(paths["/api/v1/services/lan/networks"].get.is_some());
        assert!(paths["/api/v1/services/lan/orphans"].get.is_some());
    }

    #[cfg(feature = "container")]
    #[test]
    fn container_image_paths_are_registered() {
        let spec = build_full_openapi_spec();
        for path in [
            "/api/v1/container/containers/{id}/reset-rootfs",
            "/api/v1/container/containers/{id}/files",
            "/api/v1/container/containers/{id}/files/preview",
            "/api/v1/container/containers/{id}/files/download",
            "/api/v1/container/images",
            "/api/v1/container/images/pull",
            "/api/v1/container/images/gc",
            "/api/v1/container/images/{id}",
            "/api/v1/container/images/tasks",
            "/api/v1/container/images/tasks/{id}/cancel",
            "/api/v1/container/images/import",
            "/api/v1/container/registries",
            "/api/v1/container/registries/{id}",
        ] {
            assert!(spec.paths.paths.contains_key(path), "missing OpenAPI path {path}");
        }
    }

    #[test]
    #[ignore = "writes the OpenAPI schema for client generation"]
    fn export_openapi_json() {
        let openapi = build_full_openapi_spec();
        let json = openapi.to_pretty_json().expect("Failed to serialize OpenAPI spec");

        let out_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../landscape-types/openapi.json");
        std::fs::write(&out_path, json).expect("Failed to write openapi.json");
        println!("OpenAPI spec written to {}", out_path.display());
    }
}
