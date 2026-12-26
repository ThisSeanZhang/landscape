//! Repair only the inputs with gaps. The projection keeps consuming events
//! while the services read their state. A newer event invalidates that
//! input's in-flight read, so an old reply cannot overwrite a fresh update.

use std::future::poll_fn;
use std::task::Poll;
use std::time::Duration;

use ahash::AHashMap;
use futures_util::future::BoxFuture;
use landscape_common::database::error::DbError;
use landscape_common::domain::device::EnrolledDevice;
use landscape_common::event::hub::{IPv4AssignInfo, IPv6AssignInfo, LanDiscoveryEvent};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;

use super::LanDeviceDirectory;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LaggedSources {
    pub devices: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    pub discovery: bool,
}

/// Complete state of each requested input. An empty requested set withdraws
/// all its previous bindings. Leases and ARP answers carry their original
/// observation time in epoch milliseconds, not the time of the reload.
#[derive(Default)]
pub struct DirectoryResync {
    pub devices: Vec<EnrolledDevice>,
    pub ipv4: Vec<(f64, IPv4AssignInfo)>,
    pub ipv6: Vec<IPv6AssignInfo>,
    pub discovery: Vec<LanDiscoveryEvent>,
}

type Load = BoxFuture<'static, Result<DirectoryResync, DbError>>;
pub(super) type Provider = Box<dyn Fn(LaggedSources) -> Load + Send + Sync>;

impl LanDeviceDirectory {
    /// Installed once the LAN services exist. The projection remembers gaps
    /// observed during startup, before the provider is ready. Each invocation
    /// requests one source. Only DHCPv4 recovery depends on enrollment.
    pub fn set_resync_provider<F, Fut>(&self, provider: F)
    where
        F: Fn(LaggedSources) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<DirectoryResync, DbError>> + Send + 'static,
    {
        assert!(
            self.resync.set(Box::new(move |sources| Box::pin(provider(sources)))).is_ok(),
            "LAN directory resync provider already installed"
        );
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(super) enum Source {
    Devices,
    Ipv4,
    Ipv6,
    Discovery,
}

impl Source {
    fn flags(self) -> LaggedSources {
        LaggedSources {
            devices: self == Self::Devices,
            ipv4: self == Self::Ipv4,
            ipv6: self == Self::Ipv6,
            discovery: self == Self::Discovery,
        }
    }
}

#[derive(Default)]
struct Pending {
    load: Option<Load>,
    retry_at: Option<Instant>,
    failures: u32,
}

#[derive(Default)]
pub(super) struct Recovery {
    pending: AHashMap<Source, Pending>,
}

impl Recovery {
    pub fn receive<T>(
        &mut self,
        result: Result<T, RecvError>,
        source: Source,
        alive: &mut bool,
        apply: impl FnOnce(T),
    ) -> bool {
        match result {
            Ok(event) => {
                self.invalidate(source);
                apply(event);
                true
            }
            Err(RecvError::Lagged(missed)) => {
                self.pending.entry(source).or_default();
                self.invalidate(source);
                // A stale static binding can suppress a live ACK and hostname.
                // Replay leases after enrollment even if DHCPv4 never lagged.
                if source == Source::Devices {
                    self.pending.entry(Source::Ipv4).or_default().load = None;
                }
                tracing::warn!(
                    ?source,
                    missed,
                    "lan_device: scheduling resync after broadcast lag"
                );
                false
            }
            Err(RecvError::Closed) => {
                *alive = false;
                false
            }
        }
    }

    // Drop stale reads but keep their gaps pending for a fresh snapshot.
    // An IPv4 event also supersedes any scan captured before the lease change.
    fn invalidate(&mut self, source: Source) {
        if let Some(input) = self.pending.get_mut(&source) {
            input.load = None;
        }
        if source == Source::Ipv4
            && let Some(discovery) = self.pending.get_mut(&Source::Discovery)
        {
            discovery.load = None;
        }
    }

    pub fn pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub async fn wait(&mut self) -> (Source, Result<DirectoryResync, DbError>) {
        // At most four loads. Keep each future in its own slot across select!
        // calls so any one can complete or be cancelled independently.
        poll_fn(|cx| {
            for (&source, input) in &mut self.pending {
                if let Some(load) = &mut input.load
                    && let Poll::Ready(result) = load.as_mut().poll(cx)
                {
                    return Poll::Ready((source, result));
                }
            }
            Poll::Pending
        })
        .await
    }

    pub fn start(&mut self, directory: &LanDeviceDirectory) {
        let Some(provider) = directory.resync.get() else { return };
        let devices_pending = self.pending.contains_key(&Source::Devices);
        for (&source, input) in &mut self.pending {
            // Replay leases and hostnames against the repaired bindings.
            if source == Source::Ipv4 && devices_pending {
                continue;
            }
            if input.load.is_some() || input.retry_at.is_some_and(|t| Instant::now() < t) {
                continue;
            }
            let load = provider(source.flags());
            input.load = Some(Box::pin(async move {
                tokio::time::timeout(Duration::from_secs(10), load)
                    .await
                    .map_err(|_| DbError::Internal("LAN directory resync timed out".into()))?
            }));
        }
    }

    pub fn complete(
        &mut self,
        source: Source,
        result: Result<DirectoryResync, DbError>,
        directory: &LanDeviceDirectory,
    ) -> bool {
        match result {
            Ok(state) => {
                self.pending.remove(&source);
                directory.restore(source.flags(), state);
                true
            }
            Err(error) => {
                let input = self.pending.get_mut(&source).expect("completed pending source");
                input.load = None;
                let backoff = Duration::from_secs(1 << input.failures.min(5));
                input.failures = input.failures.saturating_add(1);
                input.retry_at = Some(Instant::now() + backoff);
                tracing::warn!(?source, %error, ?backoff, "lan_device: resync failed, retrying");
                false
            }
        }
    }
}
