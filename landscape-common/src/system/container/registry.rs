//! Persisted container registry / mirror source definitions.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::database::validator::ValidatableConfig;
use crate::domain::flow::DEFAULT_FLOW_ID;
use crate::domain::flow::config::MAX_FLOW_ID;
use crate::system::container::ContainerApiError;
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

fn default_true() -> bool {
    true
}

fn default_priority() -> i32 {
    100
}

/// Role of a configured container image source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ContainerRegistryKind {
    /// Pull-through mirror for an upstream registry (local ref is stored under
    /// the canonical upstream reference, e.g. `docker.io/library/nginx:alpine`).
    #[default]
    Mirror,
    /// Standalone custom or private OCI registry (local ref is stored under
    /// this registry's own host).
    Registry,
}

/// Outbound transport routing strategy for a container registry source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ContainerRegistryRoute {
    /// Use the host's default routing directly.
    #[default]
    Direct,
    /// Route outbound TCP connections through a Landscape Flow (`SO_MARK = flow_id`).
    Flow { flow_id: u32 },
    /// Route outbound HTTP/HTTPS requests through an explicit proxy URL.
    Proxy { url: String },
}

/// A managed container image registry or mirror source stored in SQLite.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerRegistry {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub kind: ContainerRegistryKind,
    /// Endpoint host or URL (e.g. `https://mirror.example.com` or `http://192.168.1.10:5000`).
    pub endpoint: String,
    /// Upstream registry host accelerated when `kind == mirror` (e.g. `docker.io`, `ghcr.io`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub upstream_host: Option<String>,
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Lower numbers are tried first when multiple mirrors match in automatic mode.
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// Allow self-signed or invalid TLS certificates for this source only.
    #[serde(default)]
    pub accept_invalid_certs: bool,
    /// Outbound routing strategy (`direct`, `flow`, or `proxy`).
    #[serde(default)]
    pub route: ContainerRegistryRoute,
    /// Optional saved registry username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub auth_username: Option<String>,
    /// Optional saved registry password. Omitted/redacted in read responses;
    /// retained only for the same origin and username unless explicitly cleared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub auth_password: Option<String>,
    /// Indicates in API responses whether a password is saved for this source.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub has_password: bool,
    /// Write-only flag: when true on update, clears any saved password.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[cfg_attr(feature = "openapi", schema(required = false, write_only))]
    pub clear_password: bool,
    #[serde(default)]
    pub remark: String,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl fmt::Debug for ContainerRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_route = match &self.route {
            ContainerRegistryRoute::Proxy { url } => {
                ContainerRegistryRoute::Proxy { url: redact_proxy_url(url) }
            }
            other => other.clone(),
        };
        f.debug_struct("ContainerRegistry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("endpoint", &self.endpoint)
            .field("upstream_host", &self.upstream_host)
            .field("enable", &self.enable)
            .field("priority", &self.priority)
            .field("accept_invalid_certs", &self.accept_invalid_certs)
            .field("route", &redacted_route)
            .field("auth_username", &self.auth_username)
            .field("auth_password", &self.auth_password.as_ref().map(|_| "******"))
            .field("has_password", &self.has_password)
            .field("remark", &self.remark)
            .finish()
    }
}

impl ContainerRegistry {
    /// Parse `endpoint` into `(use_http, host, path_prefix)`.
    pub fn parse_endpoint(&self) -> Option<(bool, String, String)> {
        parse_registry_endpoint(&self.endpoint)
    }

    /// Return a copy safe for API responses (password stripped, `has_password` set,
    /// and any legacy proxy userinfo redacted).
    pub fn into_public(mut self) -> Self {
        let has_pw = self.auth_password.as_deref().is_some_and(|s| !s.is_empty());
        self.has_password = has_pw || self.has_password;
        self.auth_password = None;
        self.clear_password = false;
        if let ContainerRegistryRoute::Proxy { ref mut url } = self.route {
            *url = redact_proxy_url(url);
        }
        self
    }

    /// Normalize user input before persistence.
    pub fn normalize(&mut self) {
        self.name = self.name.trim().to_string();
        self.endpoint = self.endpoint.trim().trim_end_matches('/').to_string();
        self.upstream_host = match self.kind {
            ContainerRegistryKind::Mirror => self
                .upstream_host
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty()),
            ContainerRegistryKind::Registry => None,
        };
        if let ContainerRegistryRoute::Proxy { ref mut url } = self.route {
            *url = url.trim().to_string();
        }
        self.auth_username = self
            .auth_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if self.clear_password {
            self.auth_password = None;
            self.has_password = false;
        }
        self.remark = self.remark.trim().to_string();
    }
}

impl LandscapeDBStore<Uuid> for ContainerRegistry {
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

fn authority(host: &str) -> Option<http::uri::Authority> {
    let parsed = host.parse::<http::uri::Authority>().ok()?;
    let name = parsed.host();
    if name.is_empty()
        || host.contains('@')
        || (name.len() != host.len() && parsed.port_u16().is_none_or(|port| port == 0))
    {
        return None;
    }
    if name.starts_with('[') {
        name.strip_prefix('[')?.strip_suffix(']')?.parse::<std::net::Ipv6Addr>().ok()?;
    } else if name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(parsed)
}

pub fn validate_registry_host(raw: &str) -> Option<String> {
    let host = raw.trim();
    // OCI image references cannot express bracketed IPv6 registries.
    if host.starts_with('[') {
        return None;
    }
    authority(host)?;
    (host.contains(['.', ':']) || host.eq_ignore_ascii_case("localhost"))
        .then(|| host.to_ascii_lowercase())
}

pub fn credential_scope(endpoint: &str) -> Option<(bool, String, u16)> {
    let (http, host, _) = parse_registry_endpoint(endpoint)?;
    let parsed = authority(&host)?;
    Some((http, parsed.host().to_owned(), parsed.port_u16().unwrap_or(if http { 80 } else { 443 })))
}

pub fn parse_registry_endpoint(raw: &str) -> Option<(bool, String, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let (use_http, rest) = if let Some(s) = trimmed.strip_prefix("http://") {
        (true, s)
    } else if let Some(s) = trimmed.strip_prefix("https://") {
        (false, s)
    } else if trimmed.contains("://") {
        return None;
    } else {
        (false, trimmed)
    };
    let (host, prefix) = match rest.split_once('/') {
        Some((h, p)) => (h, p),
        None => (rest, ""),
    };
    static PREFIX: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^[a-z0-9]+(?:(?:[._/]|__|-+)[a-z0-9]+)*$").unwrap()
    });
    validate_registry_host(host)?;
    if !prefix.is_empty() && (prefix.len() > 255 || !PREFIX.is_match(prefix)) {
        return None;
    }
    Some((use_http, host.to_ascii_lowercase(), prefix.to_string()))
}

pub fn redact_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return trimmed.to_string();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    if let Some((_, host_part)) = authority.rsplit_once('@') {
        format!("{scheme}://******@{host_part}{tail}")
    } else {
        trimmed.to_string()
    }
}

pub fn validate_proxy_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    // `oci-client`/`reqwest` is built without the `socks` feature, so only
    // `http://` and `https://` proxies are supported.
    let rest = trimmed.strip_prefix("http://").or_else(|| trimmed.strip_prefix("https://"))?;
    authority(rest.strip_suffix('/').unwrap_or(rest))?;
    Some(trimmed.to_string())
}

impl ValidatableConfig for ContainerRegistry {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.name.trim().is_empty() {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if parse_registry_endpoint(&self.endpoint).is_none() {
            return Err(ContainerApiError::InvalidConfig.into());
        }
        if self.kind == ContainerRegistryKind::Mirror {
            let valid_upstream =
                self.upstream_host.as_deref().and_then(validate_registry_host).is_some();
            if !valid_upstream {
                return Err(ContainerApiError::InvalidConfig.into());
            }
        }
        match &self.route {
            ContainerRegistryRoute::Direct => {}
            ContainerRegistryRoute::Flow { flow_id } => {
                if *flow_id == DEFAULT_FLOW_ID || *flow_id > MAX_FLOW_ID {
                    return Err(ContainerApiError::InvalidConfig.into());
                }
            }
            ContainerRegistryRoute::Proxy { url } => {
                if validate_proxy_url(url).is_none() {
                    return Err(ContainerApiError::InvalidConfig.into());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_authorities_are_only_supported_for_proxies() {
        assert!(parse_registry_endpoint("https://[::1]:5000").is_none());
        let mut mirror = sample_mirror();
        mirror.upstream_host = Some("[::1]".into());
        assert!(mirror.validate().is_err());
        assert!(validate_proxy_url("http://[::1]:5000").is_some());
    }

    fn sample_mirror() -> ContainerRegistry {
        ContainerRegistry {
            id: Uuid::new_v4(),
            name: "Docker Mirror".to_string(),
            kind: ContainerRegistryKind::Mirror,
            endpoint: "https://mirror.example.com/".to_string(),
            upstream_host: Some("Docker.IO".to_string()),
            enable: true,
            priority: 10,
            accept_invalid_certs: false,
            route: ContainerRegistryRoute::Flow { flow_id: 1 },
            auth_username: Some("alice".to_string()),
            auth_password: Some("super-secret".to_string()),
            has_password: false,
            clear_password: false,
            remark: String::new(),
            update_at: 0.0,
        }
    }

    #[test]
    fn validates_and_redacts_container_registry() {
        let mut reg = sample_mirror();
        reg.normalize();
        reg.validate().unwrap();
        assert_eq!(reg.endpoint, "https://mirror.example.com");
        assert_eq!(reg.upstream_host.as_deref(), Some("docker.io"));

        let dbg = format!("{reg:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(dbg.contains("******"));

        let public = reg.into_public();
        assert!(public.has_password);
        assert!(public.auth_password.is_none());
    }

    #[test]
    fn rejects_invalid_mirror_route_and_endpoints() {
        for bad in [
            ":5000",
            "example.com:",
            "example.com:65536",
            "example.com:x",
            "example.com?foo",
            "example.com#frag",
            "user@example.com",
            "example.com/../x",
            "example.com/Bad",
            "example.com/a//b",
        ] {
            assert!(parse_registry_endpoint(bad).is_none(), "{bad}");
            assert!(validate_proxy_url(&format!("http://{bad}")).is_none(), "{bad}");
        }
        let mut bad = sample_mirror();
        bad.upstream_host = None;
        assert!(bad.validate().is_err());

        let mut bad = sample_mirror();
        bad.endpoint = "ftp://mirror.example.com".to_string();
        assert!(bad.validate().is_err());

        let mut bad = sample_mirror();
        bad.route = ContainerRegistryRoute::Flow { flow_id: 0 };
        assert!(bad.validate().is_err());

        let mut bad = sample_mirror();
        bad.route = ContainerRegistryRoute::Flow { flow_id: 256 };
        assert!(bad.validate().is_err());

        let mut bad = sample_mirror();
        bad.route = ContainerRegistryRoute::Proxy { url: "not-a-proxy".to_string() };
        assert!(bad.validate().is_err());

        // Unsupported SOCKS scheme is rejected cleanly.
        let mut bad_socks = sample_mirror();
        bad_socks.route = ContainerRegistryRoute::Proxy { url: "socks5h://127.0.0.1:1080".into() };
        assert!(bad_socks.validate().is_err());

        // Single-label endpoints without `.` or `:` are ambiguous under OCI parsing.
        let mut bad = sample_mirror();
        bad.endpoint = "https://registry".to_string();
        assert!(bad.validate().is_err());

        // Single-label with explicit port or localhost is unambiguous and allowed.
        let mut ok_local = sample_mirror();
        ok_local.endpoint = "http://registry:5000".to_string();
        assert!(ok_local.validate().is_ok());

        // Proxy URLs with embedded userinfo are rejected and redacted in public/Debug views.
        let mut bad_proxy = sample_mirror();
        bad_proxy.route = ContainerRegistryRoute::Proxy {
            url: "http://alice:topsecret@127.0.0.1:7890".into(),
        };
        assert!(bad_proxy.validate().is_err());
        assert!(!format!("{bad_proxy:?}").contains("topsecret"));
        let pub_view = bad_proxy.into_public();
        assert!(matches!(
            pub_view.route,
            ContainerRegistryRoute::Proxy { ref url } if url == "http://******@127.0.0.1:7890"
        ));
    }
}
