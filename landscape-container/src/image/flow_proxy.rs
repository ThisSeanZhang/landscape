//! Ephemeral loopback HTTP/CONNECT proxy that applies Linux `SO_MARK` to every
//! outbound TCP connection so `oci-client` image pulls route through a chosen
//! Landscape Flow.

use std::fmt::Write as _;
use std::io::Read as _;
use std::net::SocketAddr;
use std::os::fd::AsRawFd as _;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::error::{ContainerError, ContainerResult};

const MAX_CONNECTIONS: usize = 32;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const CLIENT_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

fn generate_proxy_token() -> ContainerResult<String> {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)).map_err(
        |e| ContainerError::Runtime(format!("failed to generate flow proxy token: {e}")),
    )?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Running local loopback proxy bound to `127.0.0.1:<ephemeral>`.
/// Automatically stops accepting connections when dropped.
pub(super) struct FlowProxyHandle {
    proxy_url: String,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl FlowProxyHandle {
    pub(super) async fn start(flow_id: u32) -> ContainerResult<Self> {
        let token = generate_proxy_token()?;
        let expected_auth: Arc<str> = Arc::from(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("lp:{token}"))
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            ContainerError::Runtime(format!("failed to bind local flow proxy: {e}"))
        })?;
        let addr = listener.local_addr().map_err(|e| {
            ContainerError::Runtime(format!("failed to read local flow proxy addr: {e}"))
        })?;
        let proxy_url = format!("http://lp:{token}@{addr}");
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        // Low 8 bits carry `flow_id` in Landscape's `SocketMark` Normal layout
        // (`tc_route{4,6}_wan_egress_cold` reads `get_flow_id(skb->mark)`).
        let mark = flow_id & 0xFF;

        let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((client, _)) = accepted else {
                    break;
                };
                let Ok(permit) = connections.clone().try_acquire_owned() else {
                    continue;
                };
                let conn_stop = stop.clone();
                let auth = expected_auth.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tokio::select! {
                        biased;
                        _ = conn_stop.cancelled() => Ok(()),
                        res = handle_proxy_conn(client, mark, &auth) => res,
                    };
                });
            }
        });

        Ok(Self { proxy_url, shutdown, task })
    }

    pub(super) fn url(&self) -> &str {
        &self.proxy_url
    }
}

impl Drop for FlowProxyHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.task.abort();
    }
}

fn set_socket_mark(fd: i32, mark: u32) -> std::io::Result<()> {
    // SAFETY: `fd` is an open socket file descriptor and `mark` is a valid u32 pointer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast::<libc::c_void>(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

async fn connect_with_mark(host: &str, port: u16, mark: u32) -> std::io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no addresses resolved for {host}:{port}"),
        ));
    }

    let mut last_err = None;
    for addr in addrs {
        let sock = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        if mark != 0 {
            set_socket_mark(sock.as_raw_fd(), mark)?;
        }
        match tokio::time::timeout(OUTBOUND_CONNECT_TIMEOUT, sock.connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("connect timeout to {addr}"),
                ));
            }
        }
    }

    Err(last_err
        .unwrap_or_else(|| std::io::Error::other(format!("failed to connect {host}:{port}"))))
}

async fn read_request_headers(client: &mut TcpStream) -> std::io::Result<Option<(Vec<u8>, usize)>> {
    let mut buf = Vec::with_capacity(2048);
    let read_fut = async {
        loop {
            if buf.len() >= MAX_HEADER_BYTES {
                let _ = client
                    .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(None);
            }
            let mut chunk = [0u8; 1024];
            let n = client.read(&mut chunk).await?;
            if n == 0 {
                return Ok(None);
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some((buf, pos + 4)));
            }
        }
    };

    match tokio::time::timeout(CLIENT_HEADER_TIMEOUT, read_fut).await {
        Ok(res) => res,
        Err(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n")
                .await;
            Ok(None)
        }
    }
}

fn check_proxy_auth<'a>(lines: impl Iterator<Item = &'a str>, expected: &str) -> bool {
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("proxy-authorization")
        {
            return value.trim() == expected;
        }
    }
    false
}

async fn handle_proxy_conn(
    mut client: TcpStream,
    mark: u32,
    expected_auth: &str,
) -> std::io::Result<()> {
    let Some((buf, header_end)) = read_request_headers(&mut client).await? else {
        return Ok(());
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let header_lines: Vec<&str> = lines.take_while(|line| !line.is_empty()).collect();

    if !check_proxy_auth(header_lines.iter().copied(), expected_auth) {
        let _ = client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"flow-proxy\"\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_host_port(target, 443) else {
            let _ =
                client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n").await;
            return Ok(());
        };
        let mut upstream = match connect_with_mark(&host, port, mark).await {
            Ok(stream) => stream,
            Err(err) => {
                tracing::debug!("flow proxy CONNECT {host}:{port} failed: {err}");
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            }
        };
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        if header_end < buf.len() {
            upstream.write_all(&buf[header_end..]).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Plain HTTP proxy request: `GET http://host[:port]/path HTTP/1.1`.
    // Force `Connection: close` so the HTTP client opens a fresh connection for
    // every subsequent request instead of pipelining/reusing the raw socket to
    // the wrong host.
    let Some(rest) = target.strip_prefix("http://") else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n").await;
        return Ok(());
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let Some((host, port)) = split_host_port(authority, 80) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n").await;
        return Ok(());
    };

    let mut upstream = match connect_with_mark(&host, port, mark).await {
        Ok(stream) => stream,
        Err(err) => {
            tracing::debug!("flow proxy HTTP {host}:{port} failed: {err}");
            let _ =
                client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n").await;
            return Ok(());
        }
    };

    let mut rewritten = format!("{method} {path} {version}\r\n");
    for line in header_lines {
        if let Some((name, _)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "proxy-connection" | "proxy-authorization" | "connection" | "keep-alive"
            ) {
                continue;
            }
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("Connection: close\r\n\r\n");

    upstream.write_all(rewritten.as_bytes()).await?;
    if header_end < buf.len() {
        upstream.write_all(&buf[header_end..]).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if after.is_empty() {
            return Some((host.to_string(), default_port));
        }
        let port = after.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    Some((authority.to_string(), default_port))
}

#[cfg(test)]
mod tests {
    use super::split_host_port;

    #[tokio::test]
    async fn drops_excess_connections_before_reading_headers() {
        use tokio::{io::AsyncReadExt, net::TcpStream};
        let proxy = super::FlowProxyHandle::start(1).await.unwrap();
        let addr = proxy.url().split_once('@').unwrap().1;
        let mut held = Vec::new();
        for _ in 0..super::MAX_CONNECTIONS {
            held.push(TcpStream::connect(addr).await.unwrap());
        }
        let mut excess = TcpStream::connect(addr).await.unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), excess.read(&mut [0]))
            .await
            .unwrap();
        assert!(matches!(result, Ok(0) | Err(_)));
    }

    #[test]
    fn parses_ipv4_hostname_and_ipv6_authorities() {
        assert_eq!(split_host_port("example.com:443", 443), Some(("example.com".into(), 443)));
        assert_eq!(split_host_port("example.com", 80), Some(("example.com".into(), 80)));
        assert_eq!(split_host_port("127.0.0.1:5000", 80), Some(("127.0.0.1".into(), 5000)));
        assert_eq!(split_host_port("[::1]:5000", 80), Some(("::1".into(), 5000)));
        assert_eq!(split_host_port("[::1]", 443), Some(("::1".into(), 443)));
        assert_eq!(split_host_port("example.com:99999", 80), None);
        assert_eq!(split_host_port("example.com:abc", 80), None);
        assert_eq!(split_host_port("example.com:", 80), None);
        assert_eq!(split_host_port(":80", 80), None);
    }
}
