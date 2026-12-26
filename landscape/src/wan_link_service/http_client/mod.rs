//! HTTP/1.1 over a single WAN link. No proxy or automatic redirects.
//! Each client owns its pool. Clones share that pool, so replace the client
//! when the link session, source address or chain changes.

mod connector;
mod cookies;
mod resolver;
#[cfg(test)]
mod tests;

use std::error::Error;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{HttpsConnector, MaybeHttpsStream};
use hyper_util::client::legacy::{self, Client};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use landscape_common::domain::wan::link::WanLinkStateHandle;
use tokio::net::TcpStream;
use tower::timeout::Timeout;
use tower::util::BoxCloneSyncService;

pub use super::socket::WanSocketBinding;
use connector::WanConnector;
pub use connector::{SystemResolver, WanHttpResolver};
pub use resolver::WanLinkResolver;

const DEFAULT_POOL_MAX_IDLE_PER_HOST: usize = 2;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

enum LinkClientMode {
    Standard,
    Portal,
}

#[derive(Clone)]
pub struct WanHttpOptions {
    /// Shared deadline for name resolution, TCP connect and TLS handshake.
    pub connect_timeout: Duration,
    /// End-to-end deadline, including reading the entire response body.
    pub request_timeout: Duration,
    /// Maximum buffered response body size. Defaults to 1 MiB.
    pub max_response_bytes: usize,
    /// Set to zero when routing may change between requests.
    pub pool_max_idle_per_host: usize,
    /// Defaults to system DNS. Supply a link-specific resolver for split DNS.
    pub resolver: Arc<dyn WanHttpResolver>,
}

impl Default for WanHttpOptions {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: Duration::from_secs(15),
            max_response_bytes: 1024 * 1024,
            pool_max_idle_per_host: DEFAULT_POOL_MAX_IDLE_PER_HOST,
            resolver: Arc::new(SystemResolver),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WanHttpError {
    #[error("a WAN interface and source address are required")]
    InvalidBinding,
    #[error("invalid WAN DNS server address: {0}")]
    InvalidDnsServer(Ipv4Addr),
    #[error("expected an absolute HTTP or HTTPS URI without userinfo")]
    InvalidUri,
    #[error("invalid HTTP request: {0}")]
    Request(#[from] http::Error),
    #[error("TLS configuration failed: {0}")]
    Tls(#[from] rustls::Error),
    #[error("WAN session changed")]
    SessionChanged,
    #[error("WAN connection timed out")]
    ConnectTimeout,
    #[error("WAN HTTP request timed out")]
    RequestTimeout,
    #[error("WAN HTTP transport failed: {0}")]
    Transport(#[source] legacy::Error),
    #[error("response body exceeds {0} bytes")]
    ResponseTooLarge(usize),
    #[error("reading WAN HTTP response failed: {0}")]
    Body(#[source] tower::BoxError),
}

type HttpConnector =
    BoxCloneSyncService<Uri, MaybeHttpsStream<TokioIo<TcpStream>>, tower::BoxError>;

#[derive(Clone)]
pub struct WanHttpClient {
    client: Client<HttpConnector, Full<Bytes>>,
    cookies: Option<Arc<cookies::CookieJar>>,
    session_guard: Option<resolver::SessionGuard>,
    request_timeout: Duration,
    max_response_bytes: usize,
}

struct HostOverrideResolver {
    host: String,
    ip: Ipv4Addr,
    inner: Arc<dyn WanHttpResolver>,
}

#[async_trait::async_trait]
impl WanHttpResolver for HostOverrideResolver {
    async fn resolve(&self, binding: &WanSocketBinding, host: &str) -> io::Result<Vec<IpAddr>> {
        self.resolve_until(binding, host, tokio::time::Instant::now() + DEFAULT_CONNECT_TIMEOUT)
            .await
    }

    async fn resolve_until(
        &self,
        binding: &WanSocketBinding,
        host: &str,
        deadline: tokio::time::Instant,
    ) -> io::Result<Vec<IpAddr>> {
        if host.eq_ignore_ascii_case(&self.host) {
            return Ok(vec![IpAddr::V4(self.ip)]);
        }
        self.inner.resolve_until(binding, host, deadline).await
    }
}

impl WanHttpClient {
    /// Bind every TCP connection to this link. Name resolution uses system DNS.
    /// As with HC, chain ID zero leaves the socket unmarked. Use the active
    /// link's assigned chain ID for policy routing.
    pub fn new(binding: WanSocketBinding) -> Result<Self, WanHttpError> {
        Self::with_options(binding, WanHttpOptions::default())
    }

    /// Build a client for the current IPv4 session. Each new connection reads
    /// the link's latest DNS servers. Rebuild on an address or session change.
    pub fn for_link(link: &WanLinkStateHandle, chain_id: u16) -> Result<Self, WanHttpError> {
        Self::for_link_with_dns(link, chain_id, &[])
    }

    /// A nonempty list restricts this client to the specified DNS servers.
    /// An empty list uses the link's DNS, or system DNS when the link has none.
    pub fn for_link_with_dns(
        link: &WanLinkStateHandle,
        chain_id: u16,
        dns_servers: &[Ipv4Addr],
    ) -> Result<Self, WanHttpError> {
        Self::for_link_with_dns_and_override(link, chain_id, dns_servers, None)
    }

    /// Like [`Self::for_link_with_dns`], with an optional static IPv4 override for one
    /// hostname (preserves HTTP Host and TLS SNI while bypassing DNS for that host).
    pub fn for_link_with_dns_and_override(
        link: &WanLinkStateHandle,
        chain_id: u16,
        dns_servers: &[Ipv4Addr],
        host_override: Option<(&str, Ipv4Addr)>,
    ) -> Result<Self, WanHttpError> {
        Self::link_client(link, chain_id, dns_servers, host_override, LinkClientMode::Standard)
    }

    /// Portal must never resolve a name through another WAN. Also dial a fresh
    /// connection per request since a pre-login DNAT mapping can outlive login.
    pub(super) fn for_portal(
        link: &WanLinkStateHandle,
        chain_id: u16,
        dns_servers: &[Ipv4Addr],
        host_override: Option<(&str, Ipv4Addr)>,
    ) -> Result<Self, WanHttpError> {
        Self::link_client(link, chain_id, dns_servers, host_override, LinkClientMode::Portal)
    }

    fn link_client(
        link: &WanLinkStateHandle,
        chain_id: u16,
        dns_servers: &[Ipv4Addr],
        host_override: Option<(&str, Ipv4Addr)>,
        mode: LinkClientMode,
    ) -> Result<Self, WanHttpError> {
        let state = link.snapshot();
        let iface = state.session.iface().ok_or(WanHttpError::InvalidBinding)?;
        let binding = WanSocketBinding {
            iface_name: iface.iface_name.clone(),
            ifindex: iface.ifindex,
            src: state.session.v4_ip().ok_or(WanHttpError::InvalidBinding)?,
            chain_id,
        };
        let resolver = WanLinkResolver::new(link, &state.session).with_dns_servers(dns_servers)?;
        let (resolver, pool_max_idle_per_host) = match mode {
            LinkClientMode::Standard => (resolver, DEFAULT_POOL_MAX_IDLE_PER_HOST),
            LinkClientMode::Portal => (resolver.without_system_dns(), 0),
        };
        let resolver: Arc<dyn WanHttpResolver> = match host_override {
            Some((host, ip)) if !host.is_empty() => {
                let bare_host =
                    host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
                if bare_host.parse::<IpAddr>().is_ok() {
                    return Err(WanHttpError::InvalidUri);
                }
                if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
                    return Err(WanHttpError::InvalidDnsServer(ip));
                }
                Arc::new(HostOverrideResolver {
                    host: host.to_owned(),
                    ip,
                    inner: Arc::new(resolver),
                })
            }
            _ => Arc::new(resolver),
        };
        let guard = resolver::SessionGuard::new(link, &state.session, Arc::new(binding.clone()));
        let options = WanHttpOptions {
            resolver,
            pool_max_idle_per_host,
            ..Default::default()
        };
        let mut client = Self::with_options(binding, options)?;
        client.session_guard = Some(guard);
        Ok(client)
    }

    pub fn with_options(
        binding: WanSocketBinding,
        options: WanHttpOptions,
    ) -> Result<Self, WanHttpError> {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots(binding, options, roots)
    }

    fn with_roots(
        binding: WanSocketBinding,
        options: WanHttpOptions,
        roots: rustls::RootCertStore,
    ) -> Result<Self, WanHttpError> {
        // Linux treats an empty SO_BINDTODEVICE name as a request to unbind
        // and can truncate a name at NUL or IFNAMSIZ.
        if binding.iface_name.is_empty()
            || binding.iface_name.contains('\0')
            || binding.iface_name.len() >= libc::IFNAMSIZ
            || binding.src.is_unspecified()
        {
            return Err(WanHttpError::InvalidBinding);
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tcp = WanConnector {
            binding: Arc::new(binding),
            resolver: options.resolver,
            connect_timeout: options.connect_timeout,
        };
        let https = HttpsConnector::from((tcp, tls));
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_max_idle_per_host(options.pool_max_idle_per_host)
            .build(HttpConnector::new(Timeout::new(https, options.connect_timeout)));
        Ok(Self {
            client,
            cookies: None,
            session_guard: None,
            request_timeout: options.request_timeout,
            max_response_bytes: options.max_response_bytes,
        })
    }

    /// Start an isolated, in-memory cookie session shared only by subsequent clones.
    pub fn with_cookie_jar(mut self) -> Self {
        self.cookies = Some(Arc::default());
        self
    }

    pub async fn get(&self, url: &str) -> Result<Response<Bytes>, WanHttpError> {
        self.request(Request::get(url).body(Bytes::new())?).await
    }

    pub async fn post(
        &self,
        url: &str,
        body: impl Into<Bytes>,
    ) -> Result<Response<Bytes>, WanHttpError> {
        self.request(Request::post(url).body(body.into())?).await
    }

    /// Send a request with caller-provided headers and body. Return all HTTP
    /// statuses (including redirects) to the caller for interpretation.
    pub async fn request(
        &self,
        mut request: Request<Bytes>,
    ) -> Result<Response<Bytes>, WanHttpError> {
        let uri = request.uri();
        let authority = uri.authority().ok_or(WanHttpError::InvalidUri)?;
        if !matches!(uri.scheme_str(), Some("http" | "https"))
            || authority.as_str().contains('@')
            || authority.host().is_empty()
            || (authority.as_str() != authority.host() && authority.port().is_none())
        {
            return Err(WanHttpError::InvalidUri);
        }
        if let Some(guard) = &self.session_guard {
            guard.check().map_err(|_| WanHttpError::SessionChanged)?;
        }
        let cookie_uri = self.cookies.as_ref().map(|jar| (jar, uri.clone()));
        if let Some((jar, uri)) = &cookie_uri
            && !request.headers().contains_key(http::header::COOKIE)
            && let Some(value) = jar.header(uri)
        {
            request.headers_mut().insert(http::header::COOKIE, value);
        }
        let send = async {
            let response = self.client.request(request.map(Full::new)).await.map_err(|err| {
                if err.source().is_some_and(|e| e.is::<tower::timeout::error::Elapsed>()) {
                    WanHttpError::ConnectTimeout
                } else {
                    WanHttpError::Transport(err)
                }
            })?;
            let (parts, body) = response.into_parts();
            let body =
                Limited::new(body, self.max_response_bytes).collect().await.map_err(|err| {
                    if err.is::<http_body_util::LengthLimitError>() {
                        WanHttpError::ResponseTooLarge(self.max_response_bytes)
                    } else {
                        WanHttpError::Body(err)
                    }
                })?;
            if let Some(guard) = &self.session_guard {
                guard.check().map_err(|_| WanHttpError::SessionChanged)?;
            }
            if let Some((jar, uri)) = cookie_uri {
                jar.store(&uri, &parts.headers);
            }
            Ok(Response::from_parts(parts, body.to_bytes()))
        };
        tokio::time::timeout(self.request_timeout, async {
            if let Some(guard) = &self.session_guard {
                tokio::select! {
                    biased;
                    _ = guard.invalidated() => Err(WanHttpError::SessionChanged),
                    result = send => result,
                }
            } else {
                send.await
            }
        })
        .await
        .map_err(|_| WanHttpError::RequestTimeout)?
    }
}
