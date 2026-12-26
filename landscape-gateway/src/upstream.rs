use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::future::select_ok;
use landscape_common::domain::gateway::LoadBalanceMethod;
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{Instant, timeout};

use crate::routes::CompiledUpstream;

/// Per-router state outlives route snapshots. Random traffic must never advance
/// the round-robin sequence, even when the two methods share a listener.
pub(crate) struct LoadBalancer {
    round_robin: AtomicUsize,
    random: AtomicU64,
}

impl Default for LoadBalancer {
    fn default() -> Self {
        Self {
            round_robin: AtomicUsize::new(0),
            random: AtomicU64::new(RandomState::new().hash_one(())),
        }
    }
}

impl LoadBalancer {
    pub(crate) fn seed(&self, upstream: &CompiledUpstream, host: &str) -> u64 {
        if upstream.targets.len() <= 1 {
            return 0;
        }
        match upstream.load_balance {
            LoadBalanceMethod::RoundRobin => {
                self.round_robin.fetch_add(1, Ordering::Relaxed) as u64
            }
            LoadBalanceMethod::Random => {
                // SplitMix64: one atomic increment, then mix the bits locally.
                let mut x = self.random.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
                x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                x ^ (x >> 31)
            }
            // Preserve the existing FNV-1a assignment for both HTTP and SNI.
            LoadBalanceMethod::Consistent => host.bytes().fold(0xcbf29ce484222325, |hash, b| {
                (hash ^ u64::from(b)).wrapping_mul(0x100000001b3)
            }),
        }
    }
}

/// Callers supply a connection host without URI brackets. Scoped IPv6 needs
/// the system resolver to retain the interface index.
pub(crate) fn literal_address(host: &str, port: u16) -> Option<SocketAddr> {
    host.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, port))
}

/// DNS and all connection attempts share the caller's timeout.
pub(crate) async fn connect_tcp(host: &str, port: u16, budget: Duration) -> io::Result<TcpStream> {
    let start = Instant::now();
    timeout(budget, async {
        if let Some(address) = literal_address(host, port) {
            return TcpStream::connect(address).await;
        }
        let addresses = lookup_host((host, port)).await?;
        let remaining = budget.saturating_sub(start.elapsed());
        let head_start = Duration::from_millis(250).min(remaining / 2);
        first_connected(addresses.map(TcpStream::connect), head_start).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream connection timed out"))?
}

async fn first_connected<T>(
    mut candidates: impl Iterator<Item = impl Future<Output = io::Result<T>>>,
    head_start: Duration,
) -> io::Result<T> {
    let first = candidates.next().ok_or_else(|| {
        io::Error::new(io::ErrorKind::AddrNotAvailable, "upstream has no addresses")
    })?;
    let mut fallbacks = candidates.peekable();
    if fallbacks.peek().is_none() {
        return first.await;
    }

    let mut first = Box::pin(first);
    let mut attempts = Vec::new();
    match timeout(head_start, &mut first).await {
        Ok(Ok(stream)) => return Ok(stream),
        Ok(Err(_)) => {}
        // Keep the preferred connection in the race after its head start.
        Err(_) => attempts.push(first),
    }
    attempts.extend(fallbacks.map(Box::pin));
    select_ok(attempts).await.map(|(stream, _remaining)| stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;

    #[test]
    fn only_unscoped_addresses_bypass_resolution() {
        assert_eq!(literal_address("10.0.0.2", 80), Some("10.0.0.2:80".parse().unwrap()));
        assert_eq!(literal_address("::1", 443), Some("[::1]:443".parse().unwrap()));
        for host in ["localhost", "example.com", "fe80::1%1", "fe80::1%eth0"] {
            assert_eq!(literal_address(host, 8080), None);
        }
    }

    #[tokio::test]
    async fn a_stalled_address_does_not_hide_a_reachable_fallback() {
        let attempts = [0, 1, 2].into_iter().map(|index| async move {
            match index {
                0 => pending().await,
                1 => Err(io::ErrorKind::ConnectionRefused.into()),
                _ => Ok(index),
            }
        });
        let result = timeout(Duration::from_secs(1), first_connected(attempts, Duration::ZERO))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result, 2);
    }

    #[tokio::test]
    async fn reachable_preferred_address_needs_no_fallback_connections() {
        let attempts = [false, true].into_iter().map(|fallback| async move {
            assert!(!fallback, "started a fallback for a healthy preferred address");
            Ok(())
        });
        first_connected(attempts, Duration::from_millis(250)).await.unwrap();
    }

    #[tokio::test]
    async fn preferred_connection_can_finish_after_the_fallback_starts() {
        let fallback_started = tokio::sync::Notify::new();
        let attempts = [true, false].into_iter().map(async |preferred| {
            if preferred {
                fallback_started.notified().await;
                Ok(())
            } else {
                fallback_started.notify_one();
                pending().await
            }
        });
        timeout(Duration::from_secs(1), first_connected(attempts, Duration::ZERO))
            .await
            .unwrap()
            .unwrap();
    }
}
