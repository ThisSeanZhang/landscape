//! Declarative HTTP exchanges and built-in campus Portal protocols for one WAN.
//! Request destinations are literal. Only values in headers, query parameters
//! and bodies are templated.
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::WanLinkConfigError;
use crate::database::{
    ServiceConfigError, repository::LandscapeDBStore, validator::ValidatableConfig,
};
use crate::utils::{id::gen_database_uuid, time::get_f64_timestamp};
use landscape_macro::{LdCreate, LdUpdate};
use uuid::Uuid;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(default, deny_unknown_fields)]
pub struct WanLinkPortalConfig {
    pub enable: bool,
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub dns_servers: Vec<Ipv4Addr>,
    pub interval_secs: Option<u16>,
    pub retry_interval_secs: Option<u16>,
    pub credentials: PortalCredentials,
    pub profile_id: Option<Uuid>,
    /// Write-only version of the profile whose destinations the user confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(write_only))]
    pub expected_profile_update_at: Option<f64>,
    /// Per-link overrides for profile parameters (e.g. `isp`, `ac_id`, `service`).
    #[serde(default)]
    pub params: BTreeMap<String, String>,
}

/// Reusable Portal authentication template. Credentials and scheduling belong to the link.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, LdCreate, LdUpdate)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalProfile {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    pub name: String,
    pub remark: Option<String>,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
    pub config: PortalProfileConfig,
    /// Write-only snapshot of the WAN links confirmed for a workflow change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(write_only))]
    pub expected_linked_wan_ids: Option<Vec<Uuid>>,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalProfileConfig {
    /// Generic declarative multi-step HTTP exchange.
    Http {
        /// Default template parameters referenced as `${param.<key>}` and overridable per WAN link.
        #[serde(default)]
        params: BTreeMap<String, String>,
        probe: PortalProbe,
        login: Vec<PortalHttpStep>,
        keepalive: Option<PortalKeepalive>,
        logout: Option<PortalHttpStep>,
    },
    /// Built-in SRun 4000 campus Portal protocol (`get_challenge` + `xencode`/`HMAC-MD5`/`SHA1` + `srun_portal`).
    Srun4000 {
        /// Portal base URL, e.g. `https://portal.example.com`.
        url: String,
        /// Campus/network `ac_id` (overridable via `WanLinkPortalConfig.params["ac_id"]`).
        ac_id: String,
        /// Optional IPv4 override for the portal host (preserves HTTP Host and TLS SNI).
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
        server_ip: Option<Ipv4Addr>,
        /// Optional connectivity probe. When omitted, checks `{url}/cgi-bin/rad_user_info`.
        #[serde(default)]
        probe: Option<PortalProbe>,
        #[serde(default = "default_srun_n")]
        n: String,
        #[serde(default = "default_srun_type")]
        enc_type: String,
        #[serde(default = "default_srun_os")]
        os: String,
        #[serde(default = "default_srun_name")]
        device_name: String,
        #[serde(default = "default_srun_double_stack")]
        double_stack: String,
    },
    /// Built-in Ruijie ePortal protocol (`InterFace.do?method=pageInfo|login|logout`).
    RuijieEportal {
        /// Base ePortal URL, e.g. `http://portal.example.com/eportal`.
        url: String,
        /// Connectivity probe URL (204 when online; 302 or HTML `index.jsp?<queryString>` when captive).
        probe_url: String,
        /// Optional service/ISP field (overridable via `WanLinkPortalConfig.params["service"]`).
        #[serde(default)]
        service: String,
        #[serde(default)]
        password_mode: RuijiePasswordMode,
        /// Optional IPv4 override for the ePortal host (preserves HTTP Host and TLS SNI).
        #[serde(default)]
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
        server_ip: Option<Ipv4Addr>,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RuijiePasswordMode {
    /// Submit plaintext password with `passwordEncrypt=false`.
    Plain,
    /// Fetch RSA public key from `pageInfo` and encrypt `"{password}>{mac}"`.
    #[default]
    RsaWithMac,
    /// Fetch RSA public key from `pageInfo` and encrypt `"{password}"`.
    Rsa,
}

fn default_srun_n() -> String {
    "200".to_owned()
}
fn default_srun_type() -> String {
    "1".to_owned()
}
fn default_srun_os() -> String {
    "Linux".to_owned()
}
fn default_srun_name() -> String {
    "Linux".to_owned()
}
fn default_srun_double_stack() -> String {
    "0".to_owned()
}
fn default_regex_group() -> usize {
    1
}

impl LandscapeDBStore<Uuid> for PortalProfile {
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

impl ValidatableConfig for PortalProfile {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        self.validate_profile(true, true).map_err(Into::into)
    }
}

// Request templates and profile configs can contain confidential values or internal URLs.
impl std::fmt::Debug for PortalProfileConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            Self::Http { .. } => "http",
            Self::Srun4000 { .. } => "srun4000",
            Self::RuijieEportal { .. } => "ruijie_eportal",
        };
        f.debug_struct("PortalProfileConfig").field("t", &kind).finish_non_exhaustive()
    }
}
impl std::fmt::Debug for PortalHttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalHttpRequest").finish_non_exhaustive()
    }
}
impl std::fmt::Debug for WanLinkPortalConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WanLinkPortalConfig").field("enable", &self.enable).finish_non_exhaustive()
    }
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(default, deny_unknown_fields)]
pub struct PortalCredentials {
    pub username: String,
    /// Omitted from WAN REST responses. On update, omission preserves the stored
    /// value only when `profile_id` and `username` are unchanged and
    /// `clear_password` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Read-only indicator populated in WAN REST responses when a password is stored.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_password: bool,
    /// Write-only update flag to explicitly remove a stored password.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub clear_password: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalProbe {
    pub request: PortalHttpRequest,
    pub online: PortalResponseMatch,
    pub login_required: PortalResponseMatch,
    /// Only evaluated on a login_required response.
    #[serde(default)]
    pub extract: BTreeMap<String, PortalExtract>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalKeepalive {
    pub interval_secs: u16,
    pub step: PortalHttpStep,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalHttpStep {
    pub name: String,
    pub request: PortalHttpRequest,
    #[serde(default)]
    pub extract: BTreeMap<String, PortalExtract>,
    /// Defaults to any 2xx response.
    pub expect: Option<PortalResponseMatch>,
    /// A definitive login rejection pauses authentication until the section restarts.
    pub rejected: Option<PortalResponseMatch>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct PortalHttpRequest {
    pub method: PortalHttpMethod,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default)]
    pub body: PortalRequestBody,
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "UPPERCASE")]
pub enum PortalHttpMethod {
    Get,
    Post,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalRequestBody {
    #[default]
    None,
    Form {
        fields: BTreeMap<String, String>,
    },
    Json {
        value: Value,
    },
    Raw {
        content_type: String,
        content: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalExtract {
    LocationQuery {
        key: String,
    },
    Header {
        name: String,
    },
    Json {
        path: String,
    },
    BodyRegex {
        pattern: String,
        #[serde(default = "default_regex_group")]
        group: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalResponseMatch {
    Status { code: u16 },
    BodyContains { text: String },
    JsonEq { path: String, value: Value },
}

fn invalid(reason: &'static str) -> WanLinkConfigError {
    WanLinkConfigError::InvalidPortal { reason }
}

const MAX_FIELDS: usize = 64;
const MAX_TEMPLATE_BYTES: usize = 8192;
const MAX_PROFILE_BYTES: usize = 128 * 1024;

// Stop serialization at the limit without buffering another copy of the profile.
struct SizeLimit(usize);

impl std::io::Write for SizeLimit {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.checked_sub(bytes.len()).ok_or(std::io::ErrorKind::InvalidData)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn validate_params(params: &BTreeMap<String, String>) -> Result<(), WanLinkConfigError> {
    if params.len() > MAX_FIELDS || params.iter().any(|(k, v)| !identifier(k) || v.len() > 4096) {
        return Err(invalid("invalid or oversized parameters"));
    }
    Ok(())
}

fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_unicast_ipv4(ip: Ipv4Addr, reason: &'static str) -> Result<(), WanLinkConfigError> {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err(invalid(reason));
    }
    Ok(())
}

const MAX_DNS_SERVERS: usize = 8;
const MAX_CREDENTIAL_LEN: usize = 1024;

fn validate_fixed_http_url(url: &str, allow_query: bool) -> Result<(), WanLinkConfigError> {
    let uri = url.parse::<http::Uri>().map_err(|_| invalid("invalid URL"))?;
    let Some(host) = uri.host().filter(|h| !h.is_empty()) else {
        return Err(invalid("expected a fixed HTTP(S) URL without userinfo or fragment"));
    };
    let bare = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    if bare.parse::<std::net::Ipv6Addr>().is_ok() {
        return Err(invalid("IPv6 URLs are not supported by Portal authentication"));
    }
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.authority().is_none_or(|a| {
            a.as_str().contains('@') || (a.as_str() != a.host() && a.port().is_none())
        })
        || url.contains(['{', '}', '#', '\\'])
        || (!allow_query && uri.query().is_some())
    {
        return Err(invalid("expected a fixed HTTP(S) URL without userinfo or fragment"));
    }
    Ok(())
}

fn url_host_is_ip(url: &str) -> bool {
    url.parse::<http::Uri>().ok().and_then(|uri| uri.host().map(str::to_owned)).is_some_and(
        |host| {
            let bare = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(&host);
            bare.parse::<IpAddr>().is_ok()
        },
    )
}

fn any_json_template(value: &Value, matches: &impl Fn(&str) -> bool) -> bool {
    match value {
        Value::String(s) => matches(s),
        Value::Array(items) => items.iter().any(|v| any_json_template(v, matches)),
        Value::Object(map) => map.values().any(|v| any_json_template(v, matches)),
        _ => false,
    }
}

impl PortalHttpRequest {
    /// Returns true when any header, query parameter, or body field references
    /// `${username}` or `${password}`.
    pub fn uses_credentials(&self) -> bool {
        self.any_template(|s| s.contains("${username}") || s.contains("${password}"))
    }

    pub fn uses_step_output(&self, name: &str) -> bool {
        let prefix = format!("${{{name}.");
        self.any_template(|s| s.contains(&prefix))
    }

    fn any_template(&self, matches: impl Fn(&str) -> bool) -> bool {
        self.headers.values().chain(self.query.values()).any(|v| matches(v))
            || match &self.body {
                PortalRequestBody::None => false,
                PortalRequestBody::Form { fields } => fields.values().any(|v| matches(v)),
                PortalRequestBody::Json { value } => any_json_template(value, &matches),
                PortalRequestBody::Raw { content, .. } => matches(content),
            }
    }
}

impl PortalResponseMatch {
    fn valid(&self) -> bool {
        match self {
            Self::Status { code } => (100..=599).contains(code),
            Self::BodyContains { text } => !text.is_empty(),
            Self::JsonEq { path, .. } => path.is_empty() || path.starts_with('/'),
        }
    }
}

/// Decimal range for `${random:N}`. The exclusive upper bound must fit in u64.
pub fn portal_random_range(key: &str) -> Option<std::ops::Range<u64>> {
    let digits = key.strip_prefix("random:")?;
    if !matches!(digits.as_bytes().first(), Some(b'1'..=b'9')) {
        return None;
    }
    let end = 10_u64.checked_pow(digits.parse().ok()?)?;
    Some(end / 10..end)
}

fn check_template(mut input: &str, known: &HashSet<String>) -> Result<(), WanLinkConfigError> {
    if input.len() > MAX_TEMPLATE_BYTES {
        return Err(invalid("template string too long"));
    }
    while let Some((_, rest)) = input.split_once("${") {
        let (key, tail) =
            rest.split_once('}').ok_or_else(|| invalid("unclosed template variable"))?;
        if !known.contains(key) && portal_random_range(key).is_none() {
            return Err(invalid("unknown or unavailable template variable"));
        }
        input = tail;
    }
    Ok(())
}

fn check_json(value: &Value, known: &HashSet<String>) -> Result<(), WanLinkConfigError> {
    match value {
        Value::String(s) => check_template(s, known),
        Value::Array(a) => a.iter().try_for_each(|v| check_json(v, known)),
        Value::Object(m) => m.values().try_for_each(|v| check_json(v, known)),
        _ => Ok(()),
    }
}

impl PortalHttpRequest {
    fn validate(&self, known: &HashSet<String>) -> Result<(), WanLinkConfigError> {
        validate_fixed_http_url(&self.url, true)?;
        if self.method == PortalHttpMethod::Get && self.body != PortalRequestBody::None {
            return Err(invalid("GET must not have a body"));
        }
        if self.headers.len() > MAX_FIELDS || self.query.len() > MAX_FIELDS {
            return Err(invalid("too many request fields"));
        }
        for value in self.query.values().chain(self.headers.values()) {
            check_template(value, known)?;
        }
        match &self.body {
            PortalRequestBody::None => {}
            PortalRequestBody::Form { fields } => {
                if fields.len() > MAX_FIELDS {
                    return Err(invalid("too many form fields"));
                }
                for value in fields.values() {
                    check_template(value, known)?;
                }
            }
            PortalRequestBody::Json { value } => check_json(value, known)?,
            PortalRequestBody::Raw { content_type, content } => {
                if http::HeaderValue::from_str(content_type).is_err() {
                    return Err(invalid("invalid content type"));
                }
                check_template(content, known)?;
            }
        }
        for (name, value) in &self.headers {
            let name =
                name.parse::<http::HeaderName>().map_err(|_| invalid("invalid header name"))?;
            if matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "cookie"
                    | "upgrade"
            ) || http::HeaderValue::from_str(value).is_err()
            {
                return Err(invalid("invalid or reserved request header"));
            }
        }
        Ok(())
    }
}

fn validate_extract(fields: &BTreeMap<String, PortalExtract>) -> Result<(), WanLinkConfigError> {
    if fields.len() > 16 {
        return Err(invalid("too many extraction rules"));
    }
    for (key, source) in fields {
        let valid = match source {
            PortalExtract::LocationQuery { key } => !key.is_empty(),
            PortalExtract::Header { name } => {
                !name.eq_ignore_ascii_case("set-cookie") && name.parse::<http::HeaderName>().is_ok()
            }
            PortalExtract::Json { path } => path.is_empty() || path.starts_with('/'),
            PortalExtract::BodyRegex { pattern, group } => {
                !pattern.is_empty()
                    && pattern.len() <= 512
                    && regex::RegexBuilder::new(pattern)
                        .size_limit(64 * 1024)
                        .build()
                        .is_ok_and(|re| *group < re.captures_len())
            }
        };
        if !identifier(key) || !valid {
            return Err(invalid("invalid variable or extraction rule"));
        }
    }
    Ok(())
}

fn validate_probe(probe: &PortalProbe, known: &HashSet<String>) -> Result<(), WanLinkConfigError> {
    probe.request.validate(known)?;
    if probe.request.method != PortalHttpMethod::Get
        || !probe.online.valid()
        || !probe.login_required.valid()
        || probe.online == probe.login_required
    {
        return Err(invalid("expected a GET probe with distinct online and login rules"));
    }
    validate_extract(&probe.extract)
}

impl WanLinkPortalConfig {
    pub fn interval_secs(&self) -> u16 {
        self.interval_secs.unwrap_or(60)
    }

    pub fn retry_interval_secs(&self) -> u16 {
        self.retry_interval_secs.unwrap_or(15)
    }

    /// A write precondition or an explicit default does not change a running session.
    pub fn same_runtime_as(&self, other: &Self) -> bool {
        self.enable == other.enable
            && self.profile_id == other.profile_id
            && self.credentials == other.credentials
            && self.params == other.params
            && self.dns_servers == other.dns_servers
            && self.interval_secs() == other.interval_secs()
            && self.retry_interval_secs() == other.retry_interval_secs()
    }

    pub fn validate(&self) -> Result<(), WanLinkConfigError> {
        validate_params(&self.params)?;
        if self.dns_servers.len() > MAX_DNS_SERVERS {
            return Err(invalid("too many DNS servers"));
        }
        if self.credentials.username.len() > MAX_CREDENTIAL_LEN
            || self.credentials.password.as_deref().is_some_and(|p| p.len() > MAX_CREDENTIAL_LEN)
        {
            return Err(invalid("credential too long"));
        }
        if !self.enable {
            return Ok(());
        }
        if self.profile_id.is_none() {
            return Err(invalid("profile required"));
        }
        if self.interval_secs == Some(0) || self.retry_interval_secs == Some(0) {
            return Err(invalid("intervals must be positive"));
        }
        for &ip in &self.dns_servers {
            validate_unicast_ipv4(ip, "invalid DNS server address")?;
        }
        Ok(())
    }
}

impl PortalProfile {
    pub fn validate_binding(&self, link: &WanLinkPortalConfig) -> Result<(), WanLinkConfigError> {
        if link.profile_id != Some(self.id) {
            return Err(invalid("profile ID mismatch"));
        }
        if matches!(self.config, PortalProfileConfig::Srun4000 { .. })
            && link.params.get("ac_id").is_some_and(|v| v.trim().is_empty())
        {
            return Err(invalid("ac_id must not be empty"));
        }
        let username_available = !link.enable || !link.credentials.username.trim().is_empty();
        let password_available =
            !link.enable || link.credentials.password.as_deref().is_some_and(|p| !p.is_empty());
        self.validate_profile(username_available, password_available)
    }

    fn validate_profile(
        &self,
        username_available: bool,
        password_available: bool,
    ) -> Result<(), WanLinkConfigError> {
        serde_json::to_writer(SizeLimit(MAX_PROFILE_BYTES), self)
            .map_err(|_| invalid("profile too large"))?;
        if self.name.trim().is_empty() {
            return Err(invalid("profile name required"));
        }
        let mut base_vars: HashSet<String> = ["wan.ipv4", "wan.mac", "wan.mac_plain", "timestamp"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        match &self.config {
            PortalProfileConfig::Http { params, probe, login, keepalive, logout } => {
                validate_params(params)?;
                if keepalive.as_ref().is_some_and(|k| k.interval_secs == 0) {
                    return Err(invalid("keepalive interval must be positive"));
                }
                base_vars.extend(params.keys().map(|k| format!("param.{k}")));
                validate_probe(probe, &base_vars)?;
                let mut known = base_vars;
                known.extend(probe.extract.keys().map(|k| format!("probe.{k}")));
                if username_available {
                    known.insert("username".into());
                }
                if password_available {
                    known.insert("password".into());
                }
                if login.is_empty() || login.len() > 16 {
                    return Err(invalid("expected 1 to 16 login steps"));
                }
                let mut names = HashSet::from(["probe", "wan", "param"]);
                for (index, step) in login
                    .iter()
                    .chain(keepalive.iter().map(|k| &k.step))
                    .chain(logout.iter())
                    .enumerate()
                {
                    if !identifier(&step.name) || !names.insert(&step.name) {
                        return Err(invalid("step names must be unique alphanumeric identifiers"));
                    }
                    step.request.validate(&known)?;
                    if index < login.len() {
                        known.extend(step.extract.keys().map(|k| format!("{}.{k}", step.name)));
                    }
                    validate_extract(&step.extract)?;
                    if step.expect.iter().chain(&step.rejected).any(|rule| !rule.valid()) {
                        return Err(invalid("invalid response match"));
                    }
                }
            }
            PortalProfileConfig::Srun4000 { url, ac_id, server_ip, probe, n, enc_type, .. } => {
                validate_fixed_http_url(url, false)?;
                if ac_id.trim().is_empty() || n.trim().is_empty() || enc_type.trim().is_empty() {
                    return Err(invalid("ac_id, n and enc_type are required"));
                }
                if let Some(ip) = *server_ip {
                    if url_host_is_ip(url) {
                        return Err(invalid(
                            "server_ip cannot be set when URL already uses an IP address",
                        ));
                    }
                    validate_unicast_ipv4(ip, "invalid server IP address")?;
                }
                if let Some(probe) = probe {
                    validate_probe(probe, &base_vars)?;
                }
                if !username_available || !password_available {
                    return Err(invalid("username and password required"));
                }
            }
            PortalProfileConfig::RuijieEportal { url, probe_url, server_ip, .. } => {
                validate_fixed_http_url(url, false)?;
                validate_fixed_http_url(probe_url, true)?;
                if let Some(ip) = *server_ip {
                    if url_host_is_ip(url) {
                        return Err(invalid(
                            "server_ip cannot be set when URL already uses an IP address",
                        ));
                    }
                    validate_unicast_ipv4(ip, "invalid server IP address")?;
                }
                if !username_available || !password_available {
                    return Err(invalid("username and password required"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn http_profile() -> PortalProfile {
        serde_json::from_value(json!({
            "name": "test",
            "config": {
                "t": "http",
                "probe": {
                    "request": {"method":"GET", "url":"http://probe.test/"},
                    "online": {"t":"status","code":204},
                    "login_required": {"t":"status","code":302}
                },
                "login": [{"name":"login","request":{"method":"POST","url":"https://portal.test/login"}}]
            }
        })).unwrap()
    }

    #[test]
    fn random_templates_require_a_supported_decimal_width() {
        assert_eq!(portal_random_range("random:1"), Some(1..10));
        assert_eq!(portal_random_range("random:4"), Some(1000..10000));
        let known = HashSet::new();
        check_template("v=${random:4}&id=${random:19}", &known).unwrap();
        for width in ["", "0", "04", "-1", "+1", "4:5", "4a", "20", "4294967296"] {
            assert!(check_template(&format!("${{random:{width}}}"), &known).is_err());
        }
    }

    #[test]
    fn binding_requires_only_credentials_used_by_the_protocol() {
        let mut profile = http_profile();
        let mut link = WanLinkPortalConfig {
            enable: true,
            profile_id: Some(profile.id),
            ..Default::default()
        };
        link.credentials.username = "  ".into();
        link.credentials.password = Some(String::new());
        profile.validate_binding(&link).unwrap();
        let PortalProfileConfig::Http { login, .. } = &mut profile.config else { unreachable!() };
        login[0].request.headers.insert("x-user".into(), "${username}".into());
        assert!(profile.validate_binding(&link).is_err());
        link.credentials.username = "user".into();
        profile.validate_binding(&link).unwrap();
        let PortalProfileConfig::Http { login, .. } = &mut profile.config else { unreachable!() };
        login[0].request.headers.insert("x-pass".into(), "${password}".into());
        for config in [
            profile.config.clone(),
            serde_json::from_value(json!({"t":"srun4000","url":"https://portal.test","ac_id":"1"})).unwrap(),
            serde_json::from_value(json!({"t":"ruijie_eportal","url":"http://portal.test/eportal","probe_url":"http://probe.test/"})).unwrap(),
        ] {
            profile.config = config;
            link.credentials.username = "user".into();
            link.credentials.password = Some(String::new());
            assert!(profile.validate_binding(&link).is_err());
            link.credentials.password = Some("secret".into());
            profile.validate_binding(&link).unwrap();
            link.credentials.username = "  ".into();
            assert!(profile.validate_binding(&link).is_err());
            link.enable = false;
            profile.validate_binding(&link).unwrap();
            link.enable = true;
        }
    }

    #[test]
    fn limits_profile_size_parameters_templates_and_rule_counts() {
        let mut profile = http_profile();
        profile.validate().unwrap();
        profile.remark = Some("x".repeat(MAX_PROFILE_BYTES));
        assert!(profile.validate().is_err());
        let fields: BTreeMap<_, _> =
            (0..=MAX_FIELDS).map(|i| (format!("k{i}"), "v".to_owned())).collect();
        assert!(validate_params(&fields).is_err());
        assert!(validate_params(&BTreeMap::from([("k".into(), "x".repeat(4097))])).is_err());
        assert!(check_template(&"x".repeat(MAX_TEMPLATE_BYTES + 1), &HashSet::new()).is_err());
        let extracts =
            (0..17).map(|i| (format!("k{i}"), PortalExtract::Json { path: "/v".into() })).collect();
        assert!(validate_extract(&extracts).is_err());
        let PortalProfileConfig::Http { mut login, .. } = profile.config else { unreachable!() };
        let req = &mut login[0].request;
        req.query = fields;
        assert!(req.validate(&HashSet::new()).is_err());
        req.headers = std::mem::take(&mut req.query);
        assert!(req.validate(&HashSet::new()).is_err());
        req.body = PortalRequestBody::Form { fields: std::mem::take(&mut req.headers) };
        assert!(req.validate(&HashSet::new()).is_err());
    }
}
