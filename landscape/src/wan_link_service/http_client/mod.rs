//! HTTP/1.1 over a single WAN link. No proxy or automatic redirects.
//! Each client owns its pool. Clones share that pool, so replace the client
//! when the link session, source address or chain changes.

mod connector;
mod resolver;
#[cfg(test)]
mod tests;

use std::error::Error;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{HttpsConnector, MaybeHttpsStream};
use hyper_util::client::legacy::{self, Client};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use landscape_common::domain::wan::link::LinkStateHandle;
use tokio::net::TcpStream;
use tower::timeout::Timeout;
use tower::util::BoxCloneSyncService;

pub use super::socket::WanSocketBinding;
use connector::WanConnector;
pub use connector::{SystemResolver, WanHttpResolver};
pub use resolver::WanLinkResolver;

#[derive(Clone)]
pub struct WanHttpOptions {
    /// Shared deadline for name resolution, TCP connect and TLS handshake.
    pub connect_timeout: Duration,
    /// End-to-end deadline, including reading the entire response body.
    pub request_timeout: Duration,
    /// Maximum buffered response body size. Defaults to 1 MiB.
    pub max_response_bytes: usize,
    /// Defaults to system DNS. Supply a link-specific resolver for split DNS.
    pub resolver: Arc<dyn WanHttpResolver>,
}

impl Default for WanHttpOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
            max_response_bytes: 1024 * 1024,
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
    request_timeout: Duration,
    max_response_bytes: usize,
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
    pub fn for_link(link: &LinkStateHandle, chain_id: u16) -> Result<Self, WanHttpError> {
        Self::for_link_with_dns(link, chain_id, &[])
    }

    /// A nonempty list restricts this client to the specified DNS servers.
    /// An empty list uses the link's DNS, or system DNS when the link has none.
    pub fn for_link_with_dns(
        link: &LinkStateHandle,
        chain_id: u16,
        dns_servers: &[Ipv4Addr],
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
        let options = WanHttpOptions { resolver: Arc::new(resolver), ..Default::default() };
        Self::with_options(binding, options)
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
            .pool_max_idle_per_host(2)
            .build(HttpConnector::new(Timeout::new(https, options.connect_timeout)));
        Ok(Self {
            client,
            request_timeout: options.request_timeout,
            max_response_bytes: options.max_response_bytes,
        })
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
    pub async fn request(&self, request: Request<Bytes>) -> Result<Response<Bytes>, WanHttpError> {
        let uri = request.uri();
        let authority = uri.authority().ok_or(WanHttpError::InvalidUri)?;
        if !matches!(uri.scheme_str(), Some("http" | "https"))
            || authority.as_str().contains('@')
            || authority.host().is_empty()
            || (authority.as_str() != authority.host() && authority.port().is_none())
        {
            return Err(WanHttpError::InvalidUri);
        }
        tokio::time::timeout(self.request_timeout, async {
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
            Ok(Response::from_parts(parts, body.to_bytes()))
        })
        .await
        .map_err(|_| WanHttpError::RequestTimeout)?
    }
}
