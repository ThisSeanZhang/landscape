use bytes::{Bytes, BytesMut};
use std::collections::VecDeque;
use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use landscape_common::domain::gateway::{
    ClientIpHeaderPolicy, HttpUpstreamTarget, PathRewriteMode, ProxyHeaderConflictMode,
};
use pingora::http::authority::{RawTargetAuthority, raw_target_authority};
use pingora::http::{RequestHeader, ResponseHeader, StatusCode};
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;

use crate::SharedGatewayRoutes;
use crate::health::GatewayHealth;
use crate::routes::{
    CompiledHttpRoute, CompiledRequestHeader, CompiledUpstream, path_matches_prefix,
};
use crate::upstream::{LoadBalancer, literal_address};

const GATEWAY_ROUTE_NOT_MATCHED: pingora::ErrorType =
    pingora::ErrorType::new_code("GatewayRouteNotMatched", 404);
const GATEWAY_NO_UPSTREAM_TARGETS: pingora::ErrorType =
    pingora::ErrorType::new_code("GatewayNoUpstreamTargets", 503);
const GATEWAY_NO_HEALTHY_UPSTREAMS: pingora::ErrorType =
    pingora::ErrorType::new_code("GatewayNoHealthyUpstreams", 503);
const GATEWAY_PATH_REWRITE_FAILED: pingora::ErrorType =
    pingora::ErrorType::new_code("GatewayPathRewriteFailed", 500);
const GATEWAY_TRAILING_SLASH_REDIRECT: pingora::ErrorType =
    pingora::ErrorType::new_code("GatewayTrailingSlashRedirect", 308);

pub struct LandscapeReverseProxy {
    routes: SharedGatewayRoutes,
    health: GatewayHealth,
    balancer: LoadBalancer,
}

impl LandscapeReverseProxy {
    pub fn new(routes: SharedGatewayRoutes) -> Self {
        Self::with_health(routes, GatewayHealth::default())
    }

    pub(crate) fn with_health(routes: SharedGatewayRoutes, health: GatewayHealth) -> Self {
        Self { routes, health, balancer: LoadBalancer::default() }
    }

    fn route_for_request(
        &self,
        ctx: &mut ProxyCtx,
        host: Option<&str>,
        path: &str,
    ) -> pingora::Result<Arc<CompiledHttpRoute>> {
        // Retries and later callbacks must use the same route generation as the
        // first upstream selection, even if rules are published in between.
        if let Some(route) = &ctx.matched_route {
            return Ok(route.clone());
        }
        let route =
            self.routes.load().match_http_route(host, path).ok_or_else(route_not_matched_error)?;
        ctx.matched_rule_name = Some(route.rule_name.clone());
        ctx.matched_route = Some(route.clone());
        Ok(route)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectedTarget {
    address: String,
    port: u16,
    tls: bool,
    skip_cert_verify: bool,
}

impl SelectedTarget {
    fn from_target(target: &HttpUpstreamTarget) -> Self {
        Self {
            address: target.address.clone(),
            port: target.port,
            tls: target.tls,
            skip_cert_verify: target.skip_cert_verify,
        }
    }

    fn display(&self) -> String {
        format!(
            "{}:{} tls={} skip_cert_verify={}",
            self.address, self.port, self.tls, self.skip_cert_verify
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GatewayErrorResponse {
    status_code: u16,
    reason_code: &'static str,
    user_message: &'static str,
}

pub struct ProxyCtx {
    remaining_peers: VecDeque<HttpPeer>,
    pub matched_rule_name: Option<String>,
    request_host: Option<String>,
    request_path: Option<String>,
    rewritten_path: Option<String>,
    redirect_location: Option<String>,
    selected_target: Option<SelectedTarget>,
    matched_route: Option<Arc<CompiledHttpRoute>>,
}

#[async_trait]
impl ProxyHttp for LandscapeReverseProxy {
    type CTX = ProxyCtx;

    fn new_ctx(&self) -> Self::CTX {
        ProxyCtx {
            remaining_peers: VecDeque::new(),
            matched_rule_name: None,
            request_host: None,
            request_path: None,
            rewritten_path: None,
            redirect_location: None,
            selected_target: None,
            matched_route: None,
        }
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<Box<HttpPeer>> {
        if let Some(peer) = ctx.remaining_peers.pop_front() {
            return Ok(Box::new(peer));
        }
        let req = session.req_header();
        let host = extract_host(req)?;
        let path = req.uri.path();
        let path_and_query = req.uri.path_and_query().map(|value| value.as_str()).unwrap_or(path);

        ctx.request_path = Some(path_and_query.to_owned());
        ctx.rewritten_path = None;
        ctx.redirect_location = None;
        ctx.selected_target = None;

        let matched_route = self.route_for_request(ctx, host.as_deref(), path);
        ctx.request_host = host;
        let matched_route = matched_route?;

        if let Some(location) = trailing_slash_redirect_location(
            path_and_query,
            matched_route.matched_prefix.as_deref(),
        ) {
            ctx.redirect_location = Some(location);
            return Err(trailing_slash_redirect_error());
        }

        let (peer, selected_target) = resolve_peers(
            &matched_route.upstream,
            &self.health,
            &self.balancer,
            ctx.request_host.as_deref().unwrap_or(""),
            &mut ctx.remaining_peers,
        )
        .await?;
        ctx.selected_target = Some(selected_target);
        Ok(Box::new(peer))
    }

    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut error: Box<pingora::Error>,
    ) -> Box<pingora::Error> {
        if !ctx.remaining_peers.is_empty() {
            // Try the next address of this same upstream before a request has been sent.
            error.set_retry(true);
        }
        error
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<()> {
        ctx.remaining_peers.clear();
        let Some(matched_route) = ctx.matched_route.as_ref() else {
            return Ok(());
        };

        ctx.rewritten_path = apply_path_rewrite(upstream_request, matched_route)?;

        if matches!(matched_route.upstream.client_ip_headers, ClientIpHeaderPolicy::Standard)
            && let Some(client_addr) = session.client_addr().and_then(|addr| addr.as_inet())
        {
            apply_client_ip_headers(upstream_request, client_addr.ip())?;
        }

        apply_configured_headers(
            upstream_request,
            &matched_route.upstream.request_headers,
            &matched_route.upstream.header_conflict_mode,
        )?;

        Ok(())
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &pingora::Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        if is_trailing_slash_redirect_error(e) {
            if session.response_written().is_none()
                && let Some(location) = ctx.redirect_location.as_deref()
                && let Err(write_err) = write_redirect_response(session, location).await
            {
                tracing::error!(
                    location,
                    original_error = %e,
                    write_error = %write_err,
                    "Failed to write trailing slash redirect response"
                );
            }

            return FailToProxy { error_code: 308, can_reuse_downstream: false };
        }

        let classified = classify_proxy_error(e);
        log_proxy_error(ctx, e, &classified);

        if classified.status_code > 0
            && session.response_written().is_none()
            && let Err(write_err) = write_gateway_error_response(session, &classified).await
        {
            tracing::error!(
                reason_code = classified.reason_code,
                error_type = e.etype().as_str(),
                error_source = e.esource().as_str(),
                original_error = %e,
                write_error = %write_err,
                "Failed to write gateway error response"
            );
        }

        FailToProxy {
            error_code: classified.status_code,
            can_reuse_downstream: false,
        }
    }
}

fn route_not_matched_error() -> pingora::BError {
    pingora::Error::explain(GATEWAY_ROUTE_NOT_MATCHED, "No matching upstream rule found").into_in()
}

fn no_upstream_targets_error() -> pingora::BError {
    pingora::Error::explain(GATEWAY_NO_UPSTREAM_TARGETS, "No upstream targets configured").into_in()
}

fn path_rewrite_failed_error() -> pingora::BError {
    pingora::Error::explain(GATEWAY_PATH_REWRITE_FAILED, "Failed to rewrite upstream request path")
        .into_in()
}

fn trailing_slash_redirect_error() -> pingora::BError {
    pingora::Error::explain(
        GATEWAY_TRAILING_SLASH_REDIRECT,
        "Redirected request path to the trailing slash variant",
    )
    .into_in()
}

fn is_trailing_slash_redirect_error(error: &pingora::Error) -> bool {
    error.etype() == &GATEWAY_TRAILING_SLASH_REDIRECT
}

fn invalid_host_error() -> pingora::BError {
    pingora::Error::explain(pingora::ErrorType::InvalidHTTPHeader, "Invalid request authority")
        .into_down()
}

fn is_reg_name(host: &str) -> bool {
    // RFC 3986 §3.2.2 permits unreserved characters, sub-delimiters and
    // percent-encoded octets. HTTP requires a nonempty host.
    let mut bytes = host.as_bytes();
    while !bytes.is_empty() {
        bytes = match bytes {
            [b'%', hi, lo, rest @ ..] if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() => rest,
            [b, rest @ ..] if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(b) => rest,
            _ => return false,
        };
    }
    !host.is_empty()
}

fn validated_host(authority: &str) -> pingora::Result<&str> {
    // A trailing ']' closes an IPv6 literal without a port. In all other
    // cases the last colon, if present, must introduce a decimal port.
    let host = if !authority.ends_with(']')
        && let Some((host, port)) = authority.rsplit_once(':')
    {
        if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
            return Err(invalid_host_error());
        }
        host
    } else {
        authority
    };
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<std::net::Ipv6Addr>().map_err(|_| invalid_host_error())?;
    } else if !is_reg_name(host) {
        return Err(invalid_host_error());
    }
    Ok(host)
}

fn extract_host(req: &RequestHeader) -> pingora::Result<Option<String>> {
    // Pingora keeps H1 absolute-form authority in raw_path(), while uri.path()
    // already contains just the path used for routing.
    let uri_host = req.uri.authority().map(|a| validated_host(a.as_str())).transpose()?;
    let raw_host = match raw_target_authority(req.raw_path()) {
        RawTargetAuthority::None => None,
        RawTargetAuthority::Absolute { authority, .. } => {
            let value = std::str::from_utf8(authority).map_err(|_| invalid_host_error())?;
            Some(validated_host(value)?)
        }
        RawTargetAuthority::AmbiguousAuthority => return Err(invalid_host_error()),
    };

    // RFC 9112 §3.2 requires exactly one Host in HTTP/1.1, even for absolute-form.
    let mut headers = req.headers.get_all(http::header::HOST).iter();
    let host = match (headers.next(), headers.next()) {
        (Some(header), None) => {
            let value = header.to_str().map_err(|_| invalid_host_error())?.trim();
            Some(validated_host(value)?)
        }
        (None, None) if req.version != http::Version::HTTP_11 => uri_host.or(raw_host),
        _ => return Err(invalid_host_error()),
    };
    if host.is_none() && req.version != http::Version::HTTP_10 {
        return Err(invalid_host_error());
    }
    Ok(host.map(str::to_ascii_lowercase))
}

fn apply_path_rewrite(
    upstream_request: &mut RequestHeader,
    matched_route: &CompiledHttpRoute,
) -> pingora::Result<Option<String>> {
    if !matches!(matched_route.rewrite_mode, PathRewriteMode::StripPrefix) {
        return Ok(None);
    }

    let Some(prefix) = matched_route.matched_prefix.as_deref() else {
        return Ok(None);
    };
    if prefix == "/" {
        return Ok(None);
    }

    let path_and_query = upstream_request
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or_else(|| upstream_request.uri.path());

    let rewritten = rewrite_path_and_query(path_and_query, prefix);
    if rewritten == path_and_query {
        return Ok(None);
    }

    upstream_request.set_raw_path(rewritten.as_bytes()).map_err(|_| path_rewrite_failed_error())?;

    Ok(Some(rewritten))
}

fn rewrite_path_and_query(path_and_query: &str, prefix: &str) -> String {
    let (path, query) = split_path_and_query(path_and_query);
    if prefix == "/" || !path_matches_prefix(path, prefix) {
        return path_and_query.to_owned();
    }
    if path == prefix {
        return query.map_or_else(|| "/".to_owned(), |query| format!("/?{query}"));
    }
    // The segment-boundary check above guarantees a leading slash.
    path_and_query[prefix.len()..].to_owned()
}

fn trailing_slash_redirect_location(
    path_and_query: &str,
    matched_prefix: Option<&str>,
) -> Option<String> {
    let prefix = matched_prefix?;
    let (path, _) = split_path_and_query(path_and_query);
    if prefix == "/" || path != prefix {
        return None;
    }

    let mut location = String::with_capacity(path_and_query.len() + 1);
    location.push_str(path);
    location.push('/');
    location.push_str(&path_and_query[path.len()..]);
    Some(location)
}

fn split_path_and_query(path_and_query: &str) -> (&str, Option<&str>) {
    match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    }
}

fn apply_client_ip_headers(
    upstream_request: &mut RequestHeader,
    client_ip: IpAddr,
) -> pingora::Result<()> {
    // Format once into the final header storage. Both IP headers can share
    // the address portion of Forwarded, excluding its IPv6 quotes/brackets.
    let (prefix, suffix) = if client_ip.is_ipv6() { ("for=\"[", "]\"") } else { ("for=", "") };
    // Maximum textual IPv6 width, including a dotted-decimal IPv4 tail.
    const MAX_IP_LEN: usize = 45;
    let mut buf = BytesMut::with_capacity(prefix.len() + MAX_IP_LEN + suffix.len());
    write!(buf, "{prefix}{client_ip}{suffix}").expect("writing to BytesMut is infallible");
    let forwarded = buf.freeze();
    let ip = http::HeaderValue::from_maybe_shared(
        forwarded.slice(prefix.len()..forwarded.len() - suffix.len()),
    )
    .map_err(|_| pingora::Error::new_str("Invalid client IP header"))?;
    let forwarded = http::HeaderValue::from_maybe_shared(forwarded)
        .map_err(|_| pingora::Error::new_str("Invalid Forwarded header"))?;

    upstream_request
        .append_header("X-Forwarded-For", ip.clone())
        .map_err(|_| pingora::Error::new_str("Failed to append X-Forwarded-For"))?;
    upstream_request
        .insert_header("X-Real-IP", ip)
        .map_err(|_| pingora::Error::new_str("Failed to insert X-Real-IP"))?;
    upstream_request
        .append_header("Forwarded", forwarded)
        .map_err(|_| pingora::Error::new_str("Failed to append Forwarded"))?;

    Ok(())
}

fn apply_configured_headers(
    upstream_request: &mut RequestHeader,
    headers: &[CompiledRequestHeader],
    mode: &ProxyHeaderConflictMode,
) -> pingora::Result<()> {
    for header in headers {
        match mode {
            ProxyHeaderConflictMode::Set => {
                upstream_request
                    .insert_header(header.name.clone(), header.value.clone())
                    .map_err(|_| pingora::Error::new_str("Failed to insert configured header"))?;
            }
            ProxyHeaderConflictMode::Append => {
                upstream_request
                    .append_header(header.name.clone(), header.value.clone())
                    .map_err(|_| pingora::Error::new_str("Failed to append configured header"))?;
            }
        }
    }

    Ok(())
}

async fn resolve_peers(
    upstream: &CompiledUpstream,
    health: &GatewayHealth,
    balancer: &LoadBalancer,
    host: &str,
    remaining: &mut VecDeque<HttpPeer>,
) -> pingora::Result<(HttpPeer, SelectedTarget)> {
    let seed = balancer.seed(upstream, host);
    let target = health.select(upstream, seed).ok_or_else(|| {
        if upstream.targets.is_empty() {
            no_upstream_targets_error()
        } else {
            pingora::Error::new(GATEWAY_NO_HEALTHY_UPSTREAMS)
        }
    })?;
    let timeout = std::time::Duration::from_secs(10);
    let connection_host = target.connection_host();
    // An IPv6 zone selects the socket interface. Certificates identify the IP itself.
    let tls_name = match connection_host.split_once('%') {
        Some((ip, _)) if ip.contains(':') => ip,
        _ => connection_host,
    };
    let make_peer = |address: SocketAddr| {
        let mut peer = HttpPeer::new(address, target.tls, tls_name.to_owned());
        if target.tls && target.skip_cert_verify {
            peer.options.verify_cert = false;
            peer.options.verify_hostname = false;
        }
        peer.options.connection_timeout = Some(timeout);
        peer
    };
    if let Some(address) = literal_address(connection_host, target.port) {
        return Ok((make_peer(address), SelectedTarget::from_target(target)));
    }
    let mut addresses =
        tokio::time::timeout(timeout, tokio::net::lookup_host((connection_host, target.port)))
            .await
            .map_err(|_| pingora::Error::new_up(pingora::ErrorType::ConnectTimedout))?
            .map_err(|error| {
                pingora::Error::because(
                    pingora::ErrorType::ConnectError,
                    "resolving gateway upstream",
                    error,
                )
                .into_up()
            })?;
    let first = addresses.next().ok_or_else(|| {
        pingora::Error::explain(pingora::ErrorType::ConnectError, "upstream has no addresses")
            .into_up()
    })?;
    remaining.extend(addresses.map(make_peer));
    Ok((make_peer(first), SelectedTarget::from_target(target)))
}

fn classify_proxy_error(error: &pingora::Error) -> GatewayErrorResponse {
    if error.etype() == &GATEWAY_NO_HEALTHY_UPSTREAMS {
        return GatewayErrorResponse {
            status_code: 503,
            reason_code: "no_healthy_upstreams",
            user_message: "The matched route has no healthy upstream targets.",
        };
    }
    if error.etype() == &GATEWAY_ROUTE_NOT_MATCHED {
        return GatewayErrorResponse {
            status_code: 404,
            reason_code: "route_not_matched",
            user_message: "No gateway route matches this host and path.",
        };
    }

    if error.etype() == &GATEWAY_NO_UPSTREAM_TARGETS {
        return GatewayErrorResponse {
            status_code: 503,
            reason_code: "no_upstream_targets",
            user_message: "The matched route has no upstream targets configured.",
        };
    }

    if error.etype() == &GATEWAY_PATH_REWRITE_FAILED {
        return GatewayErrorResponse {
            status_code: 500,
            reason_code: "path_rewrite_failed",
            user_message: "The gateway failed to rewrite the upstream request path.",
        };
    }

    if let pingora::ErrorType::HTTPStatus(code) = error.etype() {
        return GatewayErrorResponse {
            status_code: normalize_status_code(*code),
            reason_code: "http_status",
            user_message: "The gateway returned an HTTP error response.",
        };
    }

    match error.esource() {
        pingora::ErrorSource::Upstream => classify_upstream_error(error.etype()),
        pingora::ErrorSource::Downstream => classify_downstream_error(error.etype()),
        pingora::ErrorSource::Internal | pingora::ErrorSource::Unset => GatewayErrorResponse {
            status_code: 500,
            reason_code: "internal_error",
            user_message: "The gateway encountered an internal error.",
        },
    }
}

fn classify_upstream_error(error_type: &pingora::ErrorType) -> GatewayErrorResponse {
    match error_type {
        pingora::ErrorType::ConnectTimedout
        | pingora::ErrorType::TLSHandshakeTimedout
        | pingora::ErrorType::ReadTimedout
        | pingora::ErrorType::WriteTimedout => GatewayErrorResponse {
            status_code: 504,
            reason_code: "upstream_timeout",
            user_message: "The upstream service timed out.",
        },
        pingora::ErrorType::ConnectRefused => GatewayErrorResponse {
            status_code: 503,
            reason_code: "upstream_connect_refused",
            user_message: "The upstream service refused the connection.",
        },
        pingora::ErrorType::ConnectNoRoute => GatewayErrorResponse {
            status_code: 503,
            reason_code: "upstream_no_route",
            user_message: "The upstream service is unreachable on the network.",
        },
        pingora::ErrorType::ConnectError
        | pingora::ErrorType::SocketError
        | pingora::ErrorType::ConnectProxyFailure => GatewayErrorResponse {
            status_code: 503,
            reason_code: "upstream_connect_failed",
            user_message: "The gateway could not connect to the upstream service.",
        },
        pingora::ErrorType::TLSHandshakeFailure
        | pingora::ErrorType::InvalidCert
        | pingora::ErrorType::HandshakeError
        | pingora::ErrorType::TLSWantX509Lookup => GatewayErrorResponse {
            status_code: 502,
            reason_code: "upstream_tls_failed",
            user_message: "The upstream TLS handshake failed.",
        },
        pingora::ErrorType::InvalidHTTPHeader
        | pingora::ErrorType::H1Error
        | pingora::ErrorType::H2Error
        | pingora::ErrorType::InvalidH2
        | pingora::ErrorType::H2Downgrade => GatewayErrorResponse {
            status_code: 502,
            reason_code: "upstream_invalid_response",
            user_message: "The upstream service returned an invalid HTTP response.",
        },
        pingora::ErrorType::ReadError
        | pingora::ErrorType::WriteError
        | pingora::ErrorType::ConnectionClosed => GatewayErrorResponse {
            status_code: 502,
            reason_code: "upstream_io_failed",
            user_message: "The upstream connection closed unexpectedly.",
        },
        _ => GatewayErrorResponse {
            status_code: 502,
            reason_code: "upstream_error",
            user_message: "The gateway could not complete the upstream request.",
        },
    }
}

fn classify_downstream_error(error_type: &pingora::ErrorType) -> GatewayErrorResponse {
    match error_type {
        pingora::ErrorType::ReadError
        | pingora::ErrorType::WriteError
        | pingora::ErrorType::ConnectionClosed => GatewayErrorResponse {
            status_code: 0,
            reason_code: "downstream_closed",
            user_message: "The client connection closed before the response was sent.",
        },
        _ => GatewayErrorResponse {
            status_code: 400,
            reason_code: "downstream_error",
            user_message: "The client request could not be processed.",
        },
    }
}

fn normalize_status_code(code: u16) -> u16 {
    if StatusCode::from_u16(code).is_ok() { code } else { 500 }
}

fn status_line(code: u16) -> String {
    match StatusCode::from_u16(code) {
        Ok(status) => {
            let reason = status.canonical_reason().unwrap_or("Unknown Status");
            format!("{} {}", status.as_u16(), reason)
        }
        Err(_) => "500 Internal Server Error".to_string(),
    }
}

fn build_gateway_error_body(response: &GatewayErrorResponse) -> String {
    format!(
        "{}\nReason: {}\n{}\n",
        status_line(response.status_code),
        response.reason_code,
        response.user_message
    )
}

fn build_gateway_error_response_header(
    status_code: u16,
    body_len: usize,
) -> pingora::Result<ResponseHeader> {
    let mut response = ResponseHeader::build(normalize_status_code(status_code), None)
        .map_err(|e| e.more_context("Failed to build gateway error response header").into_in())?;
    response
        .set_content_length(body_len)
        .map_err(|e| e.more_context("Failed to set Content-Length header").into_in())?;
    response
        .insert_header("Content-Type", "text/plain; charset=utf-8")
        .map_err(|e| e.more_context("Failed to insert Content-Type header").into_in())?;
    response
        .insert_header("Cache-Control", "private, no-store")
        .map_err(|e| e.more_context("Failed to insert Cache-Control header").into_in())?;
    Ok(response)
}

fn build_redirect_response_header(location: &str) -> pingora::Result<ResponseHeader> {
    let mut response = ResponseHeader::build(StatusCode::PERMANENT_REDIRECT.as_u16(), None)
        .map_err(|e| e.more_context("Failed to build redirect response header").into_in())?;
    response
        .set_content_length(0)
        .map_err(|e| e.more_context("Failed to set redirect Content-Length header").into_in())?;
    response
        .insert_header("Location", location)
        .map_err(|e| e.more_context("Failed to insert redirect Location header").into_in())?;
    response
        .insert_header("Cache-Control", "private, no-store")
        .map_err(|e| e.more_context("Failed to insert redirect Cache-Control header").into_in())?;
    Ok(response)
}

async fn write_gateway_error_response(
    session: &mut Session,
    response: &GatewayErrorResponse,
) -> pingora::Result<()> {
    let body = Bytes::from(build_gateway_error_body(response));
    let header = build_gateway_error_response_header(response.status_code, body.len())?;

    session.set_keepalive(None);
    session.write_response_header(Box::new(header), false).await?;
    session.write_response_body(Some(body), true).await?;

    Ok(())
}

async fn write_redirect_response(session: &mut Session, location: &str) -> pingora::Result<()> {
    let header = build_redirect_response_header(location)?;

    session.set_keepalive(None);
    session.write_response_header(Box::new(header), true).await?;

    Ok(())
}

fn log_proxy_error(ctx: &ProxyCtx, error: &pingora::Error, response: &GatewayErrorResponse) {
    let matched_rule = ctx.matched_rule_name.as_deref().unwrap_or("-");
    let request_host = ctx.request_host.as_deref().unwrap_or("-");
    let request_path = ctx.request_path.as_deref().unwrap_or("-");
    let rewritten_path = ctx.rewritten_path.as_deref().unwrap_or("-");
    let selected_target =
        ctx.selected_target.as_ref().map_or_else(|| "-".to_string(), SelectedTarget::display);

    if matches!(error.esource(), pingora::ErrorSource::Internal | pingora::ErrorSource::Unset)
        && response.status_code >= 500
    {
        tracing::error!(
            reason_code = response.reason_code,
            status_code = response.status_code,
            error_type = error.etype().as_str(),
            error_source = error.esource().as_str(),
            matched_rule,
            request_host,
            request_path,
            rewritten_path,
            selected_target,
            error = %error,
            "Gateway proxy request failed"
        );
    } else {
        tracing::warn!(
            reason_code = response.reason_code,
            status_code = response.status_code,
            error_type = error.etype().as_str(),
            error_source = error.esource().as_str(),
            matched_rule,
            request_host,
            request_path,
            rewritten_path,
            selected_target,
            error = %error,
            "Gateway proxy request failed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use landscape_common::domain::gateway::{
        ClientIpHeaderPolicy, HttpPathGroup, HttpUpstreamConfig, HttpUpstreamMatchRule,
        HttpUpstreamRuleConfig, LoadBalanceMethod, ProxyHeaderConflictMode, ProxyRequestHeader,
    };

    use crate::routes::CompiledGatewayRoutes;

    fn match_http_route(
        rules: &[HttpUpstreamRuleConfig],
        host: Option<&str>,
        path: &str,
    ) -> Option<Arc<CompiledHttpRoute>> {
        CompiledGatewayRoutes::compile(rules).unwrap().match_http_route(host, path)
    }

    fn target(address: &str, port: u16, weight: u32) -> HttpUpstreamTarget {
        HttpUpstreamTarget {
            address: address.to_string(),
            port,
            weight,
            tls: false,
            skip_cert_verify: false,
        }
    }

    fn upstream_config() -> HttpUpstreamConfig {
        HttpUpstreamConfig {
            targets: vec![target("127.0.0.1", 8080, 1)],
            load_balance: LoadBalanceMethod::RoundRobin,
            health_check: None,
            request_headers: vec![],
            header_conflict_mode: ProxyHeaderConflictMode::Set,
            client_ip_headers: ClientIpHeaderPolicy::Standard,
        }
    }

    fn rule(
        name: &str,
        domains: &[&str],
        match_rule: HttpUpstreamMatchRule,
    ) -> HttpUpstreamRuleConfig {
        HttpUpstreamRuleConfig {
            id: uuid::Uuid::new_v4(),
            enable: true,
            name: name.to_string(),
            domains: domains.iter().map(|domain| domain.to_string()).collect(),
            match_rule,
            upstream: upstream_config(),
            update_at: 0.0,
        }
    }

    #[test]
    fn http2_uses_uri_authority_without_host_header() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.set_version(http::Version::HTTP_2);
        assert!(extract_host(&req).is_err());
        req.set_uri("https://[2001:DB8::1]:443/".parse().unwrap());
        assert_eq!(extract_host(&req).unwrap().as_deref(), Some("[2001:db8::1]"));
    }

    #[test]
    fn host_header_accepts_http_reg_names_and_ip_literals() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        for (value, expected) in [
            ("[::1]:8080", "[::1]"),
            ("  [2001:DB8::1] ", "[2001:db8::1]"),
            ("[2001:DB8::1]:443", "[2001:db8::1]"),
            ("127.0.0.1", "127.0.0.1"),
            ("127.0.0.1:8080", "127.0.0.1"),
            ("Example.COM", "example.com"),
            ("Example.COM.:443", "example.com."),
            ("  API.Example.COM:80  ", "api.example.com"),
            ("nas.123:65535", "nas.123"),
            ("a..example", "a..example"),
            ("x,y", "x,y"),
            ("dev_1~!$&'()*+;=", "dev_1~!$&'()*+;="),
            ("caf%c3%a9", "caf%c3%a9"),
        ] {
            req.insert_header("Host", value).unwrap();
            assert_eq!(extract_host(&req).unwrap().as_deref(), Some(expected), "{value}");
        }
    }

    #[test]
    fn host_header_rejects_invalid_authorities_and_duplicates() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        for invalid in [
            "",
            " ",
            ":80",
            "[::1",
            "[::1]junk:80",
            "[bad]",
            "bad:port",
            "host:65536",
            "host:+80",
            "host:",
            "user@example.com",
            "host:80:90",
            "::1",
            "x, y",
            "host\tname",
            "host/path",
            "host?query",
            "host#fragment",
            "host\\name",
            "host[1]",
            "host%",
            "host%0",
            "host%zz",
        ] {
            req.insert_header("Host", invalid).unwrap();
            assert!(extract_host(&req).is_err(), "{invalid}");
        }
        req.insert_header("Host", &b"\xff"[..]).unwrap();
        assert!(extract_host(&req).is_err());
        req.insert_header("Host", "api.example.com").unwrap();
        req.append_header("Host", "other.example.com").unwrap();
        assert!(extract_host(&req).is_err());
    }

    #[test]
    fn invalid_uri_authority_is_rejected_even_with_a_valid_host_header() {
        for uri in ["https://api.example.com:bad/", "https://[bad]/", "https://user@host/"] {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            req.set_version(http::Version::HTTP_2);
            req.set_uri(uri.parse().unwrap());
            assert!(extract_host(&req).is_err(), "{uri}");
            req.insert_header("Host", "api.example.com").unwrap();
            assert!(extract_host(&req).is_err(), "{uri}");

            req.set_version(http::Version::HTTP_11);
            req.set_raw_path(uri.as_bytes()).unwrap();
            assert!(extract_host(&req).is_err(), "{uri}");
        }
    }

    #[tokio::test]
    async fn http1_routes_by_authority_or_returns_400_before_legacy_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let routes = CompiledGatewayRoutes::compile(&[
            rule(
                "exact",
                &["api.example.com"],
                HttpUpstreamMatchRule::Host { path_groups: vec![] },
            ),
            rule("nas", &["nas.123"], HttpUpstreamMatchRule::Host { path_groups: vec![] }),
            rule(
                "files",
                &["files.example.com"],
                HttpUpstreamMatchRule::LegacyPathPrefix { prefix: "/foo".into() },
            ),
            rule("legacy", &[], HttpUpstreamMatchRule::LegacyPathPrefix { prefix: "/".into() }),
        ])
        .unwrap();
        let proxy = LandscapeReverseProxy::new(Arc::new(crate::routes::GatewayRoutes::new(routes)));
        for (request, expected_rule) in [
            ("GET / HTTP/1.1\r\nHost: Api.Example.COM.:80\r\n\r\n", Some("exact")),
            ("GET / HTTP/1.1\r\nHost: nas.123\r\n\r\n", Some("nas")),
            ("GET / HTTP/1.1\r\nHost: nas.123:8080\r\n\r\n", Some("nas")),
            ("GET / HTTP/1.0\r\n\r\n", Some("legacy")),
            ("GET /?next=http://api.example.com:bad/ HTTP/1.0\r\n\r\n", Some("legacy")),
            ("GET / HTTP/1.1\r\n\r\n", None),
            ("GET / HTTP/1.1\r\nHost: api.example.com:bad\r\n\r\n", None),
            ("GET / HTTP/1.1\r\nHost: [::1\r\n\r\n", None),
            ("GET / HTTP/1.1\r\nHost: [not-ipv6]:80\r\n\r\n", None),
            (
                "GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
                Some("exact"),
            ),
            ("GET http://api.example.com/ HTTP/1.0\r\n\r\n", Some("exact")),
            ("GET https://files.example.com:443/foo/item?q=1 HTTP/1.0\r\n\r\n", Some("files")),
            ("GET app+v1://api.example.com?q=1 HTTP/1.0\r\n\r\n", Some("exact")),
            ("GET http://api.example.com/ HTTP/1.1\r\n\r\n", None),
            ("GET http://api.example.com:bad/ HTTP/1.1\r\n\r\n", None),
            ("GET http://api.example.com:bad/ HTTP/1.1\r\nHost: api.example.com:bad\r\n\r\n", None),
            ("GET http://api.example.com:bad/ HTTP/1.0\r\n\r\n", None),
        ] {
            let (mut client, stream) = tokio::io::duplex(2048);
            let mut session = Session::new_h1(Box::new(stream));
            client.write_all(request.as_bytes()).await.unwrap();
            assert!(session.read_request().await.unwrap());
            let mut ctx = proxy.new_ctx();
            let result = proxy.upstream_peer(&mut session, &mut ctx).await;
            assert_eq!(ctx.matched_rule_name.as_deref(), expected_rule, "{request}");
            if expected_rule.is_some() {
                result.unwrap();
                continue;
            }
            assert!(ctx.matched_route.is_none() && ctx.selected_target.is_none());
            let error = result.unwrap_err();
            let failure = proxy.fail_to_proxy(&mut session, &error, &mut ctx).await;
            assert_eq!(failure.error_code, 400, "{request}");
            drop(session);
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{response}");
        }
    }

    #[tokio::test]
    async fn identical_http_requests_spread_with_random_and_stick_with_consistent() {
        let mut rule =
            rule("lb", &["example.com"], HttpUpstreamMatchRule::Host { path_groups: vec![] });
        rule.upstream.targets.push(target("127.0.0.2", 8080, 1));
        let health = GatewayHealth::default();
        let balancer = LoadBalancer::default();
        for (method, expected_targets) in
            [(LoadBalanceMethod::Random, 2), (LoadBalanceMethod::Consistent, 1)]
        {
            rule.upstream.load_balance = method;
            let route =
                match_http_route(std::slice::from_ref(&rule), Some("example.com"), "/").unwrap();
            let mut seen = std::collections::HashSet::new();
            for _ in 0..128 {
                let mut remaining = VecDeque::new();
                let (_, selected) = resolve_peers(
                    &route.upstream,
                    &health,
                    &balancer,
                    "example.com",
                    &mut remaining,
                )
                .await
                .unwrap();
                assert_eq!(remaining.capacity(), 0);
                seen.insert(selected.address);
            }
            assert_eq!(seen.len(), expected_targets);
        }
    }

    #[tokio::test]
    async fn ipv6_upstreams_keep_the_scope_on_the_socket_and_use_the_ip_for_tls() {
        use pingora::upstreams::peer::Peer;

        for (host, tls_name, socket) in [
            ("[::1]", "::1", "[::1]:8443"),
            ("::1", "::1", "[::1]:8443"),
            ("[fe80::1%1]", "fe80::1", "[fe80::1%1]:8443"),
            ("fe80::1%1", "fe80::1", "[fe80::1%1]:8443"),
        ] {
            let mut rule = rule(
                "ipv6",
                &["test.example"],
                HttpUpstreamMatchRule::Host { path_groups: vec![] },
            );
            rule.upstream.targets = vec![target(host, 8443, 1)];
            rule.upstream.targets[0].tls = true;
            let route = match_http_route(&[rule], Some("test.example"), "/").unwrap();
            let mut remaining = VecDeque::new();
            let (peer, _) = resolve_peers(
                &route.upstream,
                &GatewayHealth::default(),
                &LoadBalancer::default(),
                "test.example",
                &mut remaining,
            )
            .await
            .unwrap();
            assert!(remaining.is_empty());
            assert_eq!(peer.sni, tls_name);
            assert!(rustls::pki_types::ServerName::try_from(peer.sni.as_str()).is_ok());
            assert_eq!(peer.address().to_string(), socket);
        }
    }

    #[test]
    fn match_http_route_prefers_exact_host_before_wildcard() {
        let rules = vec![
            rule(
                "wildcard",
                &["*.example.com"],
                HttpUpstreamMatchRule::Host { path_groups: vec![] },
            ),
            rule(
                "exact",
                &["api.example.com"],
                HttpUpstreamMatchRule::Host { path_groups: vec![] },
            ),
        ];

        let matched = match_http_route(&rules, Some("api.example.com"), "/api/v1").unwrap();
        assert_eq!(matched.rule_name, "exact");
    }

    #[test]
    fn overlapping_domains_keep_declaration_order_within_each_class() {
        let host = |name, domain| {
            rule(name, &[domain], HttpUpstreamMatchRule::Host { path_groups: vec![] })
        };
        let routes = CompiledGatewayRoutes::compile(&[
            host("broad", "*.example.com"),
            host("narrow", "*.svc.example.com"),
            host("first", "api.svc.example.com"),
            host("duplicate", "API.svc.EXAMPLE.com."),
            host("narrow-first", "*.svc.example.net"),
            host("broad-last", "*.example.net"),
        ])
        .unwrap();
        for (domain, name) in [
            ("api.svc.example.com", "first"),
            ("OTHER.SVC.EXAMPLE.COM.", "broad"),
            ("other.svc.example.net", "narrow-first"),
        ] {
            assert_eq!(routes.match_http_route(Some(domain), "/").unwrap().rule_name, name);
        }
        assert!(routes.match_http_route(Some(".example.com"), "/").is_none());
    }

    #[test]
    fn legacy_order_is_independent_of_suffix_and_path_length() {
        let legacy = |name, domains: &[&str], prefix: &str| {
            rule(name, domains, HttpUpstreamMatchRule::LegacyPathPrefix { prefix: prefix.into() })
        };
        let routes = CompiledGatewayRoutes::compile(&[
            legacy("first fallback", &[], "/"),
            legacy("long fallback", &[], "/v1/items"),
            legacy("broad", &["*.example.com"], "/v1"),
            legacy("specific", &["*.svc.example.com"], "/v1/items"),
            legacy("other", &["*.svc.example.com"], "/other"),
            legacy("exact", &["api.svc.example.com"], "/v1/items"),
            legacy("exact second", &["api.svc.example.com"], "/v1/items/x"),
            legacy("shadowed", &["a.host.example"], "/"),
            rule("host", &["*.host.example"], HttpUpstreamMatchRule::Host { path_groups: vec![] }),
        ])
        .unwrap();
        for (host, path, expected) in [
            (None, "/v1/items", "first fallback"),
            (Some("api.svc.example.com"), "/v1/items/x", "exact"),
            (Some("api.svc.example.com"), "/v1/items2", "broad"),
            (Some("api.svc.example.com"), "/other", "other"),
            (Some("api.svc.example.com"), "/else", "first fallback"),
            (Some("x.svc.example.com"), "/v1/items", "broad"),
            (Some("a.host.example"), "/", "host"),
        ] {
            assert_eq!(routes.match_http_route(host, path).unwrap().rule_name, expected);
        }
        assert!(routes.match_http_route(None, "*").is_none());
    }

    #[test]
    fn path_index_handles_root_and_utf8_segment_boundaries() {
        let paths = ["/", "/ab", "/雪", "/雪/花/"].map(|prefix| HttpPathGroup {
            prefix: prefix.into(),
            rewrite_mode: PathRewriteMode::Preserve,
            upstream: upstream_config(),
        });
        let routes = CompiledGatewayRoutes::compile(&[rule(
            "utf8",
            &["example.com"],
            HttpUpstreamMatchRule::Host { path_groups: paths.into() },
        )])
        .unwrap();
        for (path, expected) in [
            ("/", Some("/")),
            ("/abx", Some("/")),
            ("/雪/花/🌷", Some("/雪/花")),
            ("/雪/🌷🌷", Some("/雪")),
            ("/ab//cd", Some("/ab")),
            ("*", None),
        ] {
            let selected = routes.match_http_route(Some("example.com"), path).unwrap();
            assert_eq!(selected.matched_prefix.as_deref(), expected);
        }
    }

    #[test]
    fn match_http_route_prefers_longest_path_group() {
        let rules = vec![rule(
            "host",
            &["api.example.com"],
            HttpUpstreamMatchRule::Host {
                path_groups: vec![
                    HttpPathGroup {
                        prefix: "/api".to_string(),
                        rewrite_mode: PathRewriteMode::Preserve,
                        upstream: upstream_config(),
                    },
                    HttpPathGroup {
                        prefix: "/api/v1".to_string(),
                        rewrite_mode: PathRewriteMode::StripPrefix,
                        upstream: upstream_config(),
                    },
                ],
            },
        )];

        let matched = match_http_route(&rules, Some("api.example.com"), "/api/v1/users").unwrap();
        assert_eq!(matched.matched_prefix.as_deref(), Some("/api/v1"));
        assert!(matches!(matched.rewrite_mode, PathRewriteMode::StripPrefix));
    }

    #[test]
    fn match_http_route_falls_back_to_default_upstream_when_no_group_matches() {
        let rules = vec![rule(
            "host",
            &["api.example.com"],
            HttpUpstreamMatchRule::Host {
                path_groups: vec![HttpPathGroup {
                    prefix: "/api".to_string(),
                    rewrite_mode: PathRewriteMode::Preserve,
                    upstream: upstream_config(),
                }],
            },
        )];

        let matched = match_http_route(&rules, Some("api.example.com"), "/about").unwrap();
        assert!(matched.matched_prefix.is_none());
        assert!(matches!(matched.rewrite_mode, PathRewriteMode::Preserve));
    }

    #[test]
    fn match_http_route_uses_legacy_fallback_without_host() {
        let rules = vec![rule(
            "legacy",
            &[],
            HttpUpstreamMatchRule::LegacyPathPrefix { prefix: "/api".to_string() },
        )];

        let matched = match_http_route(&rules, None, "/api/v1").unwrap();
        assert_eq!(matched.rule_name, "legacy");
    }

    #[test]
    fn legacy_domains_must_not_normalize_into_a_hostless_fallback() {
        let invalid = rule(
            "legacy",
            &[" ", "."],
            HttpUpstreamMatchRule::LegacyPathPrefix { prefix: "/api".to_string() },
        );
        assert!(matches!(
            CompiledGatewayRoutes::compile(&[invalid]),
            Err(landscape_common::domain::gateway::GatewayRuleConfigError::DomainsRequired { .. })
        ));
    }

    #[test]
    fn wildcard_without_suffix_is_neither_an_exact_domain_nor_a_fallback() {
        for kind in [
            HttpUpstreamMatchRule::SniProxy,
            HttpUpstreamMatchRule::Host { path_groups: vec![] },
            HttpUpstreamMatchRule::LegacyPathPrefix { prefix: "/".into() },
        ] {
            let old = rule("missing suffix", &["*."], kind.clone());
            let routes = CompiledGatewayRoutes::compile(std::slice::from_ref(&old)).unwrap();
            assert!(!routes.has_sni_routes());
            assert!(routes.match_http_route(None, "/").is_none());
            assert!(routes.match_http_route(Some("example.com"), "/").is_none());
            assert!(routes.match_http_route(Some("*"), "/").is_none());
            assert!(routes.match_sni_route("*").is_none());

            let is_sni = matches!(kind, HttpUpstreamMatchRule::SniProxy);
            let mixed = rule("mixed", &["example.com", "*."], kind);
            let routes = CompiledGatewayRoutes::compile(&[old, mixed]).unwrap();
            assert!(routes.match_http_route(None, "/").is_none());
            assert!(routes.match_http_route(Some("*"), "/").is_none());
            assert!(routes.match_sni_route("*").is_none());
            if is_sni {
                assert_eq!(routes.match_sni_route("EXAMPLE.com.").unwrap().rule_name, "mixed");
            } else {
                assert_eq!(
                    routes.match_http_route(Some("EXAMPLE.com."), "/").unwrap().rule_name,
                    "mixed"
                );
            }
        }
    }

    #[test]
    fn compiled_routes_normalize_domains_and_path_groups() {
        let rules = vec![rule(
            "normalized",
            &[" API.Example.Com. "],
            HttpUpstreamMatchRule::Host {
                path_groups: vec![HttpPathGroup {
                    prefix: " /api/ ".to_string(),
                    rewrite_mode: PathRewriteMode::StripPrefix,
                    upstream: upstream_config(),
                }],
            },
        )];
        let routes = CompiledGatewayRoutes::compile(&rules).unwrap();
        let route = routes.match_http_route(Some("Api.Example.Com."), "/api/items").unwrap();
        assert_eq!(route.matched_prefix.as_deref(), Some("/api"));
        let mut request = RequestHeader::build("GET", b"/api/items?q=1", None).unwrap();
        assert_eq!(
            apply_path_rewrite(&mut request, &route).unwrap().as_deref(),
            Some("/items?q=1")
        );
        assert_eq!(
            trailing_slash_redirect_location("/api?q=1", route.matched_prefix.as_deref())
                .as_deref(),
            Some("/api/?q=1")
        );
        assert!(
            routes
                .match_http_route(Some("api.example.com"), "/apix")
                .unwrap()
                .matched_prefix
                .is_none()
        );
    }

    #[test]
    fn compile_failure_keeps_the_published_http_and_sni_routes() {
        use landscape_common::domain::gateway::GatewayRuleConfigError;
        let http =
            rule("http", &["api.example.com"], HttpUpstreamMatchRule::Host { path_groups: vec![] });
        let sni = rule("sni", &["tls.example.com"], HttpUpstreamMatchRule::SniProxy);
        let initial = CompiledGatewayRoutes::compile(&[http.clone(), sni.clone()]).unwrap();
        let shared = Arc::new(crate::routes::GatewayRoutes::new(initial));
        let before = shared.load_full();
        let mut invalid = http;
        invalid.upstream.request_headers.push(ProxyRequestHeader {
            name: "X-Test".to_string(),
            value: "bad\r\nvalue".to_string(),
        });
        let result = CompiledGatewayRoutes::compile(&[invalid.clone(), sni]);
        assert!(matches!(result, Err(GatewayRuleConfigError::InvalidHeaderValue { .. })));
        assert!(Arc::ptr_eq(&before, &shared.load_full()));
        assert_eq!(
            before.match_http_route(Some("api.example.com"), "/").unwrap().rule_name,
            "http"
        );
        assert_eq!(before.match_sni_route("tls.example.com").unwrap().rule_name, "sni");

        invalid.upstream.request_headers[0].name = "bad name".to_string();
        invalid.upstream.request_headers[0].value = "valid".to_string();
        assert!(matches!(
            CompiledGatewayRoutes::compile(&[invalid]),
            Err(GatewayRuleConfigError::InvalidHeaderName { .. })
        ));
    }

    #[test]
    fn compilation_rejects_invalid_and_duplicate_path_groups() {
        use landscape_common::domain::gateway::GatewayRuleConfigError;
        let group = |prefix: &str| HttpPathGroup {
            prefix: prefix.to_string(),
            rewrite_mode: PathRewriteMode::Preserve,
            upstream: upstream_config(),
        };
        let invalid = rule(
            "bad",
            &["example.com"],
            HttpUpstreamMatchRule::Host { path_groups: vec![group("api")] },
        );
        assert!(matches!(
            CompiledGatewayRoutes::compile(&[invalid]),
            Err(GatewayRuleConfigError::InvalidPathPrefix { .. })
        ));
        let duplicate = rule(
            "duplicate",
            &["example.com"],
            HttpUpstreamMatchRule::Host { path_groups: vec![group("/api"), group(" /api/ ")] },
        );
        assert!(matches!(
            CompiledGatewayRoutes::compile(&[duplicate]),
            Err(GatewayRuleConfigError::DuplicatePathGroupPrefix { .. })
        ));
    }

    #[tokio::test]
    async fn request_pins_route_across_reload_and_retry() {
        let mut upstream = upstream_config();
        upstream.targets.push(target("127.0.0.2", 8080, 1));
        upstream.request_headers.push(ProxyRequestHeader {
            name: "X-Version".to_string(),
            value: "old".to_string(),
        });
        let mut old = rule(
            "old",
            &["api.example.com"],
            HttpUpstreamMatchRule::Host {
                path_groups: vec![HttpPathGroup {
                    prefix: "/api".to_string(),
                    rewrite_mode: PathRewriteMode::StripPrefix,
                    upstream,
                }],
            },
        );
        let shared = Arc::new(crate::routes::GatewayRoutes::new(
            CompiledGatewayRoutes::compile(&[old.clone()]).unwrap(),
        ));
        let proxy = LandscapeReverseProxy::new(shared.clone());
        let mut ctx = proxy.new_ctx();
        let selected =
            proxy.route_for_request(&mut ctx, Some("api.example.com"), "/api/items").unwrap();
        let (_, first_target) = resolve_peers(
            &selected.upstream,
            &proxy.health,
            &proxy.balancer,
            "api.example.com",
            &mut VecDeque::new(),
        )
        .await
        .unwrap();
        assert_eq!(first_target.address, "127.0.0.1");

        old.name = "new".to_string();
        old.match_rule = HttpUpstreamMatchRule::Host { path_groups: vec![] };
        old.upstream.targets = vec![target("127.0.0.3", 8080, 1), target("127.0.0.4", 8080, 1)];
        old.upstream.request_headers.push(ProxyRequestHeader {
            name: "X-Version".to_string(),
            value: "new".to_string(),
        });
        shared.store(Arc::new(CompiledGatewayRoutes::compile(&[old]).unwrap()));

        let retry =
            proxy.route_for_request(&mut ctx, Some("api.example.com"), "/api/items").unwrap();
        assert!(Arc::ptr_eq(&selected, &retry));
        let mut request = RequestHeader::build("GET", b"/api/items?q=1", None).unwrap();
        apply_path_rewrite(&mut request, ctx.matched_route.as_ref().unwrap()).unwrap();
        apply_configured_headers(
            &mut request,
            &retry.upstream.request_headers,
            &retry.upstream.header_conflict_mode,
        )
        .unwrap();
        assert_eq!(request.uri.path_and_query().unwrap().as_str(), "/items?q=1");
        assert_eq!(request.headers.get("x-version").unwrap(), "old");

        let next = proxy
            .route_for_request(&mut proxy.new_ctx(), Some("api.example.com"), "/api/items")
            .unwrap();
        assert_eq!(next.rule_name, "new");
        let (_, next_target) = resolve_peers(
            &next.upstream,
            &proxy.health,
            &proxy.balancer,
            "api.example.com",
            &mut VecDeque::new(),
        )
        .await
        .unwrap();
        // Updating configuration must not reset the long-lived proxy's counter.
        assert_eq!(next_target.address, "127.0.0.4");
    }

    #[test]
    fn path_matches_prefix_uses_segment_boundaries() {
        assert!(path_matches_prefix("/api", "/api"));
        assert!(path_matches_prefix("/api/users", "/api"));
        assert!(!path_matches_prefix("/apix", "/api"));
    }

    #[test]
    fn rewrite_path_and_query_strips_prefix_and_keeps_query() {
        assert_eq!(rewrite_path_and_query("/api/users?id=1", "/api"), "/users?id=1");
        assert_eq!(rewrite_path_and_query("/api", "/api"), "/");
        assert_eq!(rewrite_path_and_query("/foo", "/"), "/foo");
        assert_eq!(rewrite_path_and_query("/api?x=?foo", "/api"), "/?x=?foo");
        assert_eq!(rewrite_path_and_query("/api//file?", "/api"), "//file?");
        assert_eq!(rewrite_path_and_query("/apix?x", "/api"), "/apix?x");
    }

    #[test]
    fn trailing_slash_redirect_location_adds_slash_and_keeps_query() {
        assert_eq!(
            trailing_slash_redirect_location("/ai?mode=demo", Some("/ai")),
            Some("/ai/?mode=demo".to_string())
        );
        assert_eq!(trailing_slash_redirect_location("/ai", Some("/ai")), Some("/ai/".to_string()));
    }

    #[test]
    fn trailing_slash_redirect_location_ignores_root_and_already_suffixed_paths() {
        assert_eq!(trailing_slash_redirect_location("/", Some("/")), None);
        assert_eq!(trailing_slash_redirect_location("/ai/", Some("/ai")), None);
        assert_eq!(trailing_slash_redirect_location("/ai/assets/app.js", Some("/ai")), None);
        assert_eq!(trailing_slash_redirect_location("/about", None), None);
    }

    #[test]
    fn apply_client_ip_headers_sets_standard_proxy_headers() {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();

        apply_client_ip_headers(&mut request, "203.0.113.5".parse().unwrap()).unwrap();

        let xff: Vec<_> = request.headers.get_all("x-forwarded-for").iter().collect();
        let forwarded: Vec<_> = request.headers.get_all("forwarded").iter().collect();

        assert_eq!(xff.len(), 1);
        assert_eq!(xff[0], "203.0.113.5");
        assert_eq!(request.headers.get("x-real-ip").unwrap(), "203.0.113.5");
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0], "for=203.0.113.5");
    }

    #[test]
    fn ipv6_client_headers_quote_only_forwarded_and_keep_prior_hops() {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        request.insert_header("X-Forwarded-For", "192.0.2.1").unwrap();
        request.insert_header("Forwarded", "for=192.0.2.1").unwrap();
        request.insert_header("X-Real-IP", "192.0.2.1").unwrap();
        apply_client_ip_headers(&mut request, "2001:db8::1".parse().unwrap()).unwrap();
        let values = |name| {
            request.headers.get_all(name).iter().map(|v| v.to_str().unwrap()).collect::<Vec<_>>()
        };
        assert_eq!(values("x-forwarded-for"), ["192.0.2.1", "2001:db8::1"]);
        assert_eq!(values("x-real-ip"), ["2001:db8::1"]);
        assert_eq!(values("forwarded"), ["for=192.0.2.1", "for=\"[2001:db8::1]\""]);
    }

    #[test]
    fn apply_configured_headers_set_overrides_existing_value() {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        request.insert_header("X-Test", "old").unwrap();

        apply_configured_headers(
            &mut request,
            &[CompiledRequestHeader {
                name: "X-Test".parse().unwrap(),
                value: "new".parse().unwrap(),
            }],
            &ProxyHeaderConflictMode::Set,
        )
        .unwrap();

        let values: Vec<_> = request.headers.get_all("x-test").iter().collect();
        assert_eq!(values, vec!["new"]);
    }

    #[test]
    fn apply_configured_headers_append_keeps_existing_value() {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        request.insert_header("X-Test", "old").unwrap();

        apply_configured_headers(
            &mut request,
            &[CompiledRequestHeader {
                name: "X-Test".parse().unwrap(),
                value: "new".parse().unwrap(),
            }],
            &ProxyHeaderConflictMode::Append,
        )
        .unwrap();

        let values: Vec<_> = request.headers.get_all("x-test").iter().collect();
        assert_eq!(values, vec!["old", "new"]);
    }

    #[test]
    fn classify_proxy_error_maps_route_not_matched_to_404() {
        let error = route_not_matched_error();

        assert_eq!(
            classify_proxy_error(&error),
            GatewayErrorResponse {
                status_code: 404,
                reason_code: "route_not_matched",
                user_message: "No gateway route matches this host and path.",
            }
        );
    }

    #[test]
    fn classify_proxy_error_maps_no_upstream_targets_to_503() {
        let error = no_upstream_targets_error();

        assert_eq!(
            classify_proxy_error(&error),
            GatewayErrorResponse {
                status_code: 503,
                reason_code: "no_upstream_targets",
                user_message: "The matched route has no upstream targets configured.",
            }
        );
    }

    #[test]
    fn classify_proxy_error_maps_upstream_timeout_to_504() {
        let error = pingora::Error::new_up(pingora::ErrorType::ConnectTimedout);

        assert_eq!(
            classify_proxy_error(&error),
            GatewayErrorResponse {
                status_code: 504,
                reason_code: "upstream_timeout",
                user_message: "The upstream service timed out.",
            }
        );
    }

    #[test]
    fn classify_proxy_error_maps_tls_failure_to_502() {
        let error = pingora::Error::new_up(pingora::ErrorType::TLSHandshakeFailure);

        assert_eq!(
            classify_proxy_error(&error),
            GatewayErrorResponse {
                status_code: 502,
                reason_code: "upstream_tls_failed",
                user_message: "The upstream TLS handshake failed.",
            }
        );
    }

    #[test]
    fn classify_proxy_error_maps_downstream_closed_to_no_response() {
        let error = pingora::Error::new_down(pingora::ErrorType::ConnectionClosed);

        assert_eq!(
            classify_proxy_error(&error),
            GatewayErrorResponse {
                status_code: 0,
                reason_code: "downstream_closed",
                user_message: "The client connection closed before the response was sent.",
            }
        );
    }

    #[test]
    fn build_gateway_error_body_includes_reason_code() {
        let body = build_gateway_error_body(&GatewayErrorResponse {
            status_code: 503,
            reason_code: "upstream_connect_failed",
            user_message: "The gateway could not connect to the upstream service.",
        });

        assert!(body.contains("503 Service Unavailable"));
        assert!(body.contains("Reason: upstream_connect_failed"));
        assert!(body.contains("The gateway could not connect to the upstream service."));
    }

    #[test]
    fn build_gateway_error_response_header_sets_text_plain_and_no_store() {
        let response = build_gateway_error_response_header(502, 12).unwrap();

        assert_eq!(response.status, StatusCode::BAD_GATEWAY);
        assert_eq!(response.headers.get("content-type").unwrap(), "text/plain; charset=utf-8");
        assert_eq!(response.headers.get("cache-control").unwrap(), "private, no-store");
        assert_eq!(response.headers.get("content-length").unwrap(), "12");
    }

    #[test]
    fn build_redirect_response_header_sets_location_and_empty_body() {
        let response = build_redirect_response_header("/ai/?mode=demo").unwrap();

        assert_eq!(response.status, StatusCode::PERMANENT_REDIRECT);
        assert_eq!(response.headers.get("location").unwrap(), "/ai/?mode=demo");
        assert_eq!(response.headers.get("cache-control").unwrap(), "private, no-store");
        assert_eq!(response.headers.get("content-length").unwrap(), "0");
    }
}
