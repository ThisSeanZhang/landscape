use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::BoxFuture;
use http::Uri;
use hyper_util::rt::TokioIo;
use socket2::SockRef;
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{Instant, timeout};
use tower::Service;

use super::WanSocketBinding;

/// Resolve names without changing the original HTTP Host or TLS server name.
/// IP literals bypass the resolver. A resolver error never triggers a second
/// lookup via a different resolver.
#[async_trait::async_trait]
pub trait WanHttpResolver: Send + Sync {
    async fn resolve(&self, binding: &WanSocketBinding, host: &str) -> io::Result<Vec<IpAddr>>;

    /// Multi-server resolvers may divide the remaining connection time among
    /// attempts. The connector still enforces the deadline for all resolvers.
    async fn resolve_until(
        &self,
        binding: &WanSocketBinding,
        host: &str,
        _deadline: Instant,
    ) -> io::Result<Vec<IpAddr>> {
        self.resolve(binding, host).await
    }
}

/// Uses the host OS resolver. Its DNS traffic is independent of the bound TCP socket.
pub struct SystemResolver;

#[async_trait::async_trait]
impl WanHttpResolver for SystemResolver {
    async fn resolve(&self, _: &WanSocketBinding, host: &str) -> io::Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host((host, 0)).await?.map(|addr| addr.ip()).collect())
    }
}

#[derive(Clone)]
pub(super) struct WanConnector {
    pub binding: Arc<WanSocketBinding>,
    pub connect_timeout: Duration,
    pub resolver: Arc<dyn WanHttpResolver>,
}

impl WanConnector {
    async fn connect(&self, uri: Uri) -> io::Result<TokioIo<TcpStream>> {
        let deadline = Instant::now() + self.connect_timeout;
        let host = uri.host().ok_or(io::ErrorKind::InvalidInput)?;
        let port =
            uri.port_u16().unwrap_or(if uri.scheme_str() == Some("https") { 443 } else { 80 });
        let host = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
        let mut addresses = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => self.resolver.resolve_until(&self.binding, host, deadline).await?,
        };

        addresses.retain(|ip| ip.is_ipv4() == self.binding.src.is_ipv4());
        let mut addresses = addresses.into_iter();
        let mut last_error = None;
        while let Some(ip) = addresses.next() {
            let socket = if ip.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
            // Only a failed remote connect can try another address. A failed
            // bind or mark must abort the entire dial, even for multi-address hosts.
            self.binding.bind(&SockRef::from(&socket))?;
            let connect = socket.connect(self.binding.socket_addr(ip, port));
            match try_address(connect, deadline, addresses.len()).await {
                Ok(stream) => {
                    stream.set_nodelay(true)?;
                    return Ok(TokioIo::new(stream));
                }
                Err(err) => last_error = Some(err),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no address matches the WAN IP family")
        }))
    }
}

// DNS has already consumed part of the outer TCP/TLS deadline. Divide
// what remains among eligible addresses, redistributing unused time.
async fn try_address<T>(
    connect: impl Future<Output = io::Result<T>>,
    deadline: Instant,
    remaining: usize,
) -> io::Result<T> {
    if remaining == 0 {
        // The outer timeout also covers TLS and reports ConnectTimeout.
        return connect.await;
    }
    let available = deadline.saturating_duration_since(Instant::now());
    // Give a slow host up to a second even with a long answer list, but
    // always reserve at least half the remaining time for fallback.
    let budget =
        (available / (remaining + 1) as u32).max(Duration::from_secs(1)).min(available / 2);
    timeout(budget, connect).await.map_err(|_| io::ErrorKind::TimedOut)?
}

impl Service<Uri> for WanConnector {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = BoxFuture<'static, io::Result<Self::Response>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move { connector.connect(uri).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn stalled_address_leaves_time_for_fallback_after_dns() {
        let deadline = Instant::now() + Duration::from_secs(5);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let error = try_address::<()>(std::future::pending(), deadline, 1).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(deadline - Instant::now(), Duration::from_secs(2));
        let error = try_address::<()>(std::future::pending(), deadline, 10).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(deadline - Instant::now(), Duration::from_secs(1));
        assert!(try_address(async { Ok(()) }, deadline, 0).await.is_ok());
    }
}
