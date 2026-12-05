use std::net::IpAddr;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub(crate) const CHANNEL_CAPACITY: usize = 1024;
pub(crate) const MS_PER_MINUTE: u64 = 60_000;
pub(crate) const MS_PER_HOUR: u64 = 3_600_000;
pub(crate) const MS_PER_DAY: u64 = 86_400_000;

/// 归一化 IP 字符串:把 IPv4-mapped IPv6 (`::ffff:a.b.c.d`) 转成纯 IPv4 字符串。
pub(crate) fn clean_ip_string(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        IpAddr::V4(v4) => v4.to_string(),
    }
}

#[derive(Clone, Default)]
pub(crate) struct WriteQueueStats {
    dropped_batches: Arc<AtomicU64>,
    failed_batches: Arc<AtomicU64>,
}

impl WriteQueueStats {
    pub(crate) fn dropped(&self) {
        let count = self.dropped_batches.fetch_add(1, Ordering::Relaxed) + 1;
        if count == 1 || count.is_power_of_two() {
            tracing::warn!("metric writer queue full; dropped_batches={}", count);
        }
    }

    pub(crate) fn failed(&self) {
        self.failed_batches.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> (u64, u64) {
        (self.dropped_batches.load(Ordering::Relaxed), self.failed_batches.load(Ordering::Relaxed))
    }
}

/// 统一的引擎后台任务托管:负责取消令牌、任务回收与 Drop 兜底取消。
#[derive(Default)]
pub(crate) struct Workers {
    pub(crate) stats: WriteQueueStats,
    pub(crate) stop: CancellationToken,
    tasks: tokio::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl Workers {
    pub(crate) fn push(&mut self, handle: JoinHandle<()>) {
        self.tasks.get_mut().push(handle);
    }

    pub(crate) fn push_front(&mut self, handle: JoinHandle<()>) {
        self.tasks.get_mut().insert(0, handle);
    }

    pub(crate) async fn shutdown(&self) {
        self.stop.cancel();
        let mut tasks = self.tasks.lock().await;
        for task in tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn clean_ip_string_keeps_ipv4_as_is() {
        assert_eq!(clean_ip_string(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), "10.0.0.1");
        assert_eq!(clean_ip_string(&IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))), "0.0.0.0");
    }

    #[test]
    fn clean_ip_string_normalizes_ipv4_mapped_ipv6() {
        let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0280);
        assert_eq!(clean_ip_string(&IpAddr::V6(mapped)), "192.0.2.128");
    }

    #[test]
    fn clean_ip_string_keeps_plain_ipv6_untouched() {
        let loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(clean_ip_string(&loopback), "::1");
        let v6 = IpAddr::V6("2001:db8::1".parse().unwrap());
        assert_eq!(clean_ip_string(&v6), "2001:db8::1");
    }
}
