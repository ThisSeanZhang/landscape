//! Ephemeral loopback HTTP/CONNECT proxy that applies Linux `SO_MARK` to every
//! outbound TCP connection so `oci-client` image pulls route through a chosen
//! Landscape Flow.

use std::net::SocketAddr;
use std::os::fd::AsRawFd as _;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::error::{ContainerError, ContainerResult};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Running local loopback proxy bound to `127.0.0.1:<ephemeral>`.
/// Automatically stops accepting connections when dropped.
pub(super) struct FlowProxyHandle {
    proxy_url: String,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl FlowProxyHandle {
    pub(super) async fn start(flow_id: u32) -> ContainerResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            ContainerError::Runtime(format!("failed to bind local flow proxy: {e}"))
        })?;
        let addr = listener.local_addr().map_err(|e| {
            ContainerError::Runtime(format!("failed to read local flow proxy addr: {e}"))
        })?;
        let proxy_url = format!("http://{addr}");
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        // Low 8 bits carry `flow_id` in Landscape's `SocketMark` Normal layout
        // (`tc_route{4,6}_wan_egress_cold` reads `get_flow_id(skb->mark)`).
        let mark = flow_id & 0xFF;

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
                let conn_stop = stop.clone();
                tokio::spawn(async move {
                    let _ = tokio::select! {
                        biased;
                        _ = conn_stop.cancelled() => Ok(()),
                        res = handle_proxy_conn(client, mark) => res,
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

    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::Other, format!("failed to connect {host}:{port}"))
    }))
}

async fn handle_proxy_conn(mut client: TcpStream, mark: u32) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let header_end = loop {
        if buf.len() >= MAX_HEADER_BYTES {
            let _ = client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n").await;
            return Ok(());
        }
        let mut chunk = [0u8; 1024];
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_host_port(target, 443) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        };
        let mut upstream = match connect_with_mark(&host, port, mark).await {
            Ok(stream) => stream,
            Err(err) => {
                tracing::debug!("flow proxy CONNECT {host}:{port} failed: {err}");
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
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
    let Some(rest) = target.strip_prefix("http://") else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return Ok(());
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let Some((host, port)) = split_host_port(authority, 80) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return Ok(());
    };

    let mut upstream = match connect_with_mark(&host, port, mark).await {
        Ok(stream) => stream,
        Err(err) => {
            tracing::debug!("flow proxy HTTP {host}:{port} failed: {err}");
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            return Ok(());
        }
    };

    let mut rewritten = format!("{method} {path} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.to_ascii_lowercase().starts_with("proxy-connection:") {
            continue;
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("\r\n");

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
    if let Some((host, port_str)) = authority.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
        && !host.is_empty()
    {
        return Some((host.to_string(), port));
    }
    Some((authority.to_string(), default_port))
}

#[cfg(test)]
mod tests {
    use super::split_host_port;

    #[test]
    fn parses_ipv4_hostname_and_ipv6_authorities() {
        assert_eq!(split_host_port("example.com:443", 443), Some(("example.com".into(), 443)));
        assert_eq!(split_host_port("example.com", 80), Some(("example.com".into(), 80)));
        assert_eq!(split_host_port("127.0.0.1:5000", 80), Some(("127.0.0.1".into(), 5000)));
        assert_eq!(split_host_port("[::1]:5000", 80), Some(("::1".into(), 5000)));
        assert_eq!(split_host_port("[::1]", 443), Some(("::1".into(), 443)));
    }
}
