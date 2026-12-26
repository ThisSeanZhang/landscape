//! Upstream connection pool.
//!
//! One [`UpstreamPool`] per `(dns_mark, upstream_id)` replaces the old
//! hickory `Resolver` instance. It owns:
//!
//! - a set of connectors (one per upstream IP × protocol, built by
//!   [`transports::build_connectors`]),
//! - the established connections (with warm-up, caps, idle reaping),
//! - the query execution (attempts, UDP→stream fallback, error taxonomy),
//! - upstream health (consecutive failures → offline, fast-fail + revival).
//!
//! All protocol details live behind the [`traits::DnsConnector`] boundary
//! (implemented by the [`native`] transports), so the transport stack can
//! be swapped without touching this module.
//!
//! # Design rules (single source of truth)
//!
//! - **Revival criterion**: an upstream is alive when it answers — success
//!   or an explicit protocol code (`NXDomain`, `ServFail`, ...) — and is
//!   considered dead only after consecutive *transport-level* failures
//!   (`Timeout`, I/O). `NoConnections` — the transports' capacity signal,
//!   surfaced by every stream transport's in-flight cap — is a capacity
//!   condition and never counts. Permanent TLS failures (`Tls`,
//!   e.g. a bad certificate) are config-level, never count, and fail fast
//!   instead of retrying. In-band lookups and the maintenance probe apply
//!   the same criterion.
//! - **Error selection**: when every fan-out leg (or every attempt) fails,
//!   the most informative error wins, independent of leg completion order:
//!   explicit protocol codes first (the server answered, and the code is
//!   final), then an unusable application response (e.g. HTTP 503),
//!   then connectivity-class errors (`Timeout`/`Internal`/`Tls`),
//!   then the capacity-class `NoConnections`.
//! - **Truncated answers** are a fallback for transport-level retry
//!   failures only: an explicit negative (or error code) from the stream
//!   retry outranks the partial UDP answer. A truncated answer with no data
//!   is never surfaced as an empty success — the caller would cache it as a
//!   negative for a domain that demonstrably exists. A partial (non-empty)
//!   truncated answer surfaces with the `DnsAnswer::truncated` flag: the
//!   caller serves it with the TC bit and never caches it as complete.
//! - **Explicit codes are final**: `NXDomain`/`NoError` are negative
//!   answers (with the authority-section SOA preserved for RFC 2308
//!   negative caching), `ServFail`/`Refused`/... are returned after one
//!   attempt (matching the old hickory RetryDnsHandle, which never retried
//!   response-code errors). Unusable DoH responses can retry untried endpoints. Permanent
//!   TLS failures are final too.
//! - **`max_conns` is a per-upstream budget** across all endpoints (UDP
//!   sockets are exempt); `min_conns` is a per-pool warm floor, effectively
//!   capped at the stream endpoint count.
//! - **Offline probing**: while offline every client query fast-fails;
//!   revival is driven by a spawned probe loop (one probe at a time, one
//!   every `probe_interval`), so a dropped client query can never strand
//!   the health state.
//!
//! The old hickory-resolver answered from `/etc/hosts` (`use_hosts_file` was
//! commented out, so the `Auto` default applied); the pool deliberately does
//! not — `stage_local` already intercepts local names before the upstream
//! stage, matching the intent of the commented-out setting.

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use event_listener::{Event, IntoNotification};
use futures_util::future::{BoxFuture, FutureExt, WeakShared};
use hickory_proto::op::{DnsRequestOptions, Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use uuid::Uuid;

use landscape_common::domain::dns::config::DnsUpstreamConfig;

use crate::resolve::answer::DnsAnswer;
use crate::upstream::native::pool_config::{PoolConfig, PoolSettings};
use crate::upstream::native::traits::{DnsConn, DnsConnector, DnsTransport};

mod scheduler;
use scheduler::{AttemptHistory, EndpointScheduler};

pub(crate) mod mark;
pub(crate) mod pool_config;
pub(crate) mod traits;
pub(crate) mod transports;

/// Scripted mock connectors shared by the `upstream` and `rule` test suites.
#[cfg(test)]
pub(crate) mod mocks;

/// Errors a whole upstream lookup can fail with; mapped to
/// `DnsServiceError` by the caller (`rule.rs`).
#[derive(Debug, Clone)]
pub(crate) enum UpstreamError {
    /// Every attempt exhausted the query budget.
    Timeout,
    /// Upstream answered an explicit code (NXDomain/NoError-empty included,
    /// so the caller can map them to negative answers). When the answer was
    /// a negative one, the authority-section SOA rides along so the caller
    /// can honour RFC 2308 negative caching.
    Protocol(ResponseCode, Option<Box<Record>>),
    /// No connector or connection was usable (pool cap reached, no usable
    /// connectors). A capacity condition, not a connectivity failure: it
    /// says nothing about upstream reachability.
    NoConnections,
    /// The upstream is marked offline and this query was refused before the
    /// probe interval expired (fast-fail). The caller should treat it like
    /// a timeout: the upstream is unreachable right now.
    Offline,
    /// A permanent TLS failure (certificate verification, handshake policy):
    /// retrying cannot succeed, so it fails fast and never counts towards
    /// the offline flip or connection retirement.
    Tls(String),
    /// A request failed at the application layer (e.g. HTTP 503) on a live connection.
    Response(String),
    /// Unexpected internal failure.
    Internal(String),
}

impl UpstreamError {
    fn is_final(&self) -> bool {
        matches!(self, Self::Protocol(..) | Self::Tls(_))
    }
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpstreamError::Timeout => write!(f, "upstream lookup timed out"),
            UpstreamError::Protocol(code, _) => write!(f, "upstream answered {code}"),
            UpstreamError::NoConnections => write!(f, "no usable upstream connections"),
            UpstreamError::Offline => write!(f, "upstream is offline (fast-fail)"),
            UpstreamError::Tls(e) => write!(f, "upstream TLS failure: {e}"),
            UpstreamError::Response(e) => write!(f, "invalid upstream response: {e}"),
            UpstreamError::Internal(e) => write!(f, "upstream internal error: {e}"),
        }
    }
}

/// Relative informativeness of a failed leg's error: lower rank wins when
/// every leg fails. An explicit protocol code proves the server answered
/// (and is final), connectivity-class errors (`Timeout`/`Internal`) describe
/// real reachability problems, a permanent TLS failure is also
/// connectivity-class (but final), and the capacity-class `NoConnections`
/// says nothing about upstream reachability.
fn error_rank(e: &UpstreamError) -> u8 {
    match e {
        UpstreamError::Protocol(_, _) => 0,
        UpstreamError::Response(_) => 1,
        UpstreamError::Timeout | UpstreamError::Internal(_) | UpstreamError::Tls(_) => 2,
        UpstreamError::NoConnections => 3,
        // Legs never produce `Offline`; kept so the rank is total.
        UpstreamError::Offline => 4,
    }
}

/// Keeps the more informative error (`error_rank`) between `best` and
/// `incoming`, so the reported failure does not depend on leg completion
/// order (a capacity error arriving last must not mask a connectivity one).
fn select_better_error(best: &mut Option<UpstreamError>, incoming: UpstreamError) {
    if best.as_ref().map(error_rank).unwrap_or(u8::MAX) > error_rank(&incoming) {
        *best = Some(incoming);
    }
}

/// Per-connection runtime state kept by the pool.
#[derive(Debug)]
struct PooledConn {
    conn: Arc<dyn DnsConn>,
    /// Millis since the process start (monotonic-ish clock) of last
    /// *completed* use: LRU order, staleness racing, and idle reaping all
    /// read this.
    last_used_ms: AtomicU64,
    /// Millis of the last *borrow* (a query started on this connection,
    /// completion pending). The idle reaper considers both stamps: a query
    /// in flight on an almost-idle connection must not let the maintenance
    /// pass reap — and for DoQ, actively close — the connection under the
    /// query. Kept separate from `last_used_ms` so a borrow never makes a
    /// just-failed connection look freshly *successful* to the LRU/stale
    /// logic.
    last_borrow_ms: AtomicU64,
    in_flight: AtomicUsize,
    consecutive_failures: AtomicU32,
    /// Set when the connection must be replaced (closed on reap).
    dead: AtomicBool,
    response_failed: AtomicBool,
}

impl PooledConn {
    fn new(conn: Arc<dyn DnsConn>, now_ms: u64) -> Self {
        Self {
            conn,
            last_used_ms: AtomicU64::new(now_ms),
            last_borrow_ms: AtomicU64::new(now_ms),
            in_flight: AtomicUsize::new(0),
            consecutive_failures: AtomicU32::new(0),
            dead: AtomicBool::new(false),
            response_failed: AtomicBool::new(false),
        }
    }

    /// Millis since the process start when the connection was last free of
    /// an in-flight query — the later of the completion and borrow stamps.
    /// The idle reaper's activity measure.
    fn last_active_ms(&self) -> u64 {
        self.last_used_ms.load(Ordering::Relaxed).max(self.last_borrow_ms.load(Ordering::Relaxed))
    }

    fn borrow<'a>(self: &Arc<Self>, pool: &'a UpstreamPool) -> ConnectionLease<'a> {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        self.last_borrow_ms.store(pool.clock.now_ms(), Ordering::Relaxed);
        ConnectionLease {
            pooled: self.clone(),
            availability: (self.conn.transport() == DnsTransport::Stream)
                .then_some(&pool.stream_available),
            reserved: false,
        }
    }

    fn load(&self) -> (usize, u64) {
        (self.in_flight.load(Ordering::Relaxed), self.last_used_ms.load(Ordering::Relaxed))
    }
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        // Retirement removes the pool's reference. Active leases keep the
        // transport alive until their queries complete or are cancelled.
        self.conn.shutdown();
    }
}

/// Snapshot before dispatch, then queue only attempts that actually hit
/// capacity. A long-running query must not take a wake from a blocked one.
#[derive(Debug, Default)]
struct StreamAvailability {
    generation: AtomicU64,
    event: Event,
}

impl StreamAvailability {
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    async fn wait(&self, observed: u64) {
        // listen() registers synchronously. Check again after registration
        // to cover a release during dispatch or while joining the queue.
        let listener = self.event.listen();
        if self.generation() == observed {
            listener.await;
        }
    }

    fn release(&self, slots: usize) {
        if slots > 0 {
            self.generation.fetch_add(1, Ordering::Release);
            // Each slot wakes another queued listener. Surplus notifications
            // expire immediately, and a cancelled listener passes its wake on.
            self.event.notify(slots.additional());
        }
    }
}

#[derive(Debug)]
struct ConnectionLease<'a> {
    pooled: Arc<PooledConn>,
    availability: Option<&'a StreamAvailability>,
    // Only a new stream reservation or an actual query frees a slot.
    // Merely inspecting a connection during maintenance must stay silent.
    reserved: bool,
}

impl std::ops::Deref for ConnectionLease<'_> {
    type Target = Arc<PooledConn>;

    fn deref(&self) -> &Self::Target {
        &self.pooled
    }
}

impl Drop for ConnectionLease<'_> {
    fn drop(&mut self) {
        self.pooled.in_flight.fetch_sub(1, Ordering::Relaxed);
        if self.reserved
            && let Some(availability) = self.availability
        {
            availability.release(1);
        }
    }
}

/// Upstream health state: flips offline after repeated lookup failures and
/// fast-fails new queries until the pool's revival probe loop succeeds.
///
/// Revival probes run exclusively on a spawned task loop (see
/// [`UpstreamPool::spawn_revival_probes`]) that is never cancelled
/// mid-probe, so no claim/stale-recovery bookkeeping is needed: a client
/// query can be dropped at any moment without stranding the health state.
#[derive(Debug)]
struct Health {
    offline: AtomicBool,
    consecutive_failures: AtomicU32,
}

impl Health {
    fn new() -> Self {
        Self {
            offline: AtomicBool::new(false),
            consecutive_failures: AtomicU32::new(0),
        }
    }

    /// Records one connectivity failure; returns whether this failure
    /// flipped the upstream offline (the caller spawns the revival probe
    /// loop at that point).
    fn record_failure(&self) -> bool {
        let failures = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if failures >= pool_config::UPSTREAM_FAILURE_THRESHOLD
            && self
                .offline
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!("upstream marked offline after {failures} consecutive failures");
            return true;
        }
        false
    }

    fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        if self.offline.compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            tracing::info!("upstream revived");
        }
    }

    /// Whether a new query may attempt the upstream right now. While
    /// offline every query fast-fails; probing is the revival loop's job.
    fn admit(&self) -> bool {
        !self.offline.load(Ordering::Relaxed)
    }
}

/// Process-relative millisecond clock for idle/failure/probe bookkeeping.
/// Injected into the pool so tests can control time deterministically; the
/// production [`MonotonicClock`] is monotonic so wall-clock jumps (NTP
/// steps) cannot corrupt idle reaping or probe timing.
pub(crate) trait Clock: Send + Sync + std::fmt::Debug {
    /// Current time in process-relative milliseconds.
    fn now_ms(&self) -> u64;
}

/// The production clock. Never returns 0: the probe gate treats 0 as the
/// "never probed" sentinel, so a real claim must be distinguishable from it.
#[derive(Debug)]
pub(crate) struct MonotonicClock;

impl Clock for MonotonicClock {
    fn now_ms(&self) -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis().max(1) as u64
    }
}

/// Decrements the slot's background-dial count when dropped, so a panicked
/// or early-returning dial task can never leave the counter stuck above
/// zero (which would silently disable elastic growth forever).
struct DialGuard<'a>(&'a AtomicUsize);

impl Drop for DialGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Per-endpoint dial state. Keeping the background (scale-up) dial count per
/// endpoint — not per pool — means a scale-up dial in flight for one IP can
/// never suppress elastic growth for another IP of the same upstream.
#[derive(Debug, Default)]
struct DialSlot {
    /// Cold-dial single-flight: a burst of concurrent lookups on a cold
    /// pool takes turns dialing and reuses the pooled result, instead of
    /// hammering the peer with parallel handshakes — a peer that
    /// rate-limits handshakes would surface the duplicates as
    /// health-counted `Io` failures (3 flip the upstream offline from
    /// cold-start pressure alone).
    gate: tokio::sync::Mutex<()>,
    /// Background (scale-up) dial in flight (0 or 1).
    background_dial: AtomicUsize,
}

/// Point-in-time pool state for diagnostics (see
/// [`UpstreamPool::snapshot`]). Fields are consumed via `Debug` (the
/// maintenance pass logs the snapshot) and by future observers; dead-code
/// analysis cannot see Debug-only reads.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct UpstreamSnapshot {
    pub(crate) upstream_id: Uuid,
    pub(crate) flow_id: u32,
    pub(crate) dns_mark: u32,
    /// Whether the upstream is currently blacklisted (queries fast-fail
    /// until the revival probe loop succeeds).
    pub(crate) offline: bool,
    /// Current consecutive connectivity-failure streak.
    pub(crate) consecutive_failures: u32,
    /// Pooled connections across all transports.
    pub(crate) conns_total: usize,
    /// Pooled stream (TCP/TLS/DoH/DoQ) connections.
    pub(crate) conns_stream: usize,
    /// Pooled UDP bookkeeping entries (stateless sockets; per-query dials).
    pub(crate) conns_udp: usize,
    /// Background (scale-up) dials in flight across all endpoints.
    pub(crate) background_dials: usize,
}

/// Only proactive connections depend on Landscape's route availability.
/// A real lookup can still use an externally managed route.
#[derive(Debug, Clone, Copy)]
pub(super) struct Warmup {
    pub ipv4: bool,
    pub ipv6: bool,
}

#[cfg(any(test, feature = "bench"))]
const ALL_FAMILIES: Warmup = Warmup { ipv4: true, ipv6: true };

/// The connection pool for one (mark, upstream) pair.
#[derive(Debug)]
pub(crate) struct UpstreamPool {
    warmup: Warmup,
    flow_id: u32,
    dns_mark: u32,
    upstream_id: Uuid,
    stream_dials: tokio::sync::Semaphore,
    stream_available: StreamAvailability,
    config: PoolConfig,
    connectors: Vec<Arc<dyn DnsConnector>>,
    scheduler: EndpointScheduler,
    conns: Mutex<Vec<Arc<PooledConn>>>,
    health: Health,
    /// Per-endpoint dial state (cold-dial single-flight gate + background
    /// scale-up dial slot), keyed by `(ip, transport)`. The map is bounded
    /// by the connector set's size and lives with the pool.
    dial_slots: Mutex<std::collections::HashMap<(IpAddr, DnsTransport), Arc<DialSlot>>>,
    /// Time source for idle/stale bookkeeping.
    clock: Arc<dyn Clock>,
    /// Lookups in progress, joined by identical concurrent queries. Weak, so
    /// a lookup is cancelled once every caller waiting for it is gone.
    in_flight: Mutex<InFlightLookups>,
}

type InFlightKey = (Name, RecordType);
type LookupFuture = BoxFuture<'static, Result<DnsAnswer, UpstreamError>>;

#[derive(Debug, Default)]
struct InFlightLookups {
    next_id: u64,
    entries: std::collections::HashMap<InFlightKey, (u64, WeakShared<LookupFuture>)>,
}

/// Owned by a shared lookup: removes its entry on completion, cancellation
/// or panic, without clobbering a newer entry that replaced a cancelled one.
struct InFlightGuard {
    pool: Arc<UpstreamPool>,
    key: InFlightKey,
    id: u64,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut in_flight = self.pool.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if in_flight.entries.get(&self.key).is_some_and(|(id, _)| *id == self.id) {
            in_flight.entries.remove(&self.key);
        }
    }
}

impl UpstreamPool {
    /// Builds the pool and its connectors. Returns `None` when no connector
    /// could be constructed (e.g. TLS config failure), in which case the
    /// caller skips the rule — matching the old `create_resolver` behaviour.
    ///
    /// `settings` currently comes from `PoolSettings::default()`; when
    /// per-upstream tuning is exposed later, only the call site needs to
    /// change.
    ///
    /// `tls_config` is an injection point: production passes `None` (platform
    /// verifier); tests pass a prepared config that trusts a test CA.
    #[cfg(any(test, feature = "bench"))]
    pub(crate) fn new(
        flow_id: u32,
        dns_mark: u32,
        upstream: &DnsUpstreamConfig,
        provider: crate::upstream::native::mark::MarkRuntimeProvider,
        settings: &PoolSettings,
        tls_config: Option<Arc<rustls::ClientConfig>>,
    ) -> Option<Arc<Self>> {
        Self::new_with_warmup(
            flow_id,
            dns_mark,
            upstream,
            provider,
            settings,
            tls_config,
            ALL_FAMILIES,
        )
    }

    pub(super) fn new_with_warmup(
        flow_id: u32,
        dns_mark: u32,
        upstream: &DnsUpstreamConfig,
        provider: crate::upstream::native::mark::MarkRuntimeProvider,
        settings: &PoolSettings,
        tls_config: Option<Arc<rustls::ClientConfig>>,
        warmup: Warmup,
    ) -> Option<Arc<Self>> {
        let config = PoolConfig::from_settings(&upstream.mode, settings);
        let connectors = transports::build_connectors(
            &upstream.mode,
            &upstream.ips,
            upstream.port,
            provider,
            &config,
            tls_config,
        );
        if connectors.is_empty() {
            tracing::error!(
                "[flow: {flow_id}]: failed to build upstream connectors for {}",
                upstream.id
            );
            return None;
        }

        let clock: Arc<dyn Clock> = Arc::new(MonotonicClock);
        let pool = Arc::new(Self {
            warmup,
            flow_id,
            dns_mark,
            upstream_id: upstream.id,
            stream_available: StreamAvailability::default(),
            stream_dials: tokio::sync::Semaphore::new(usize::from(config.max_conns)),
            config,
            scheduler: EndpointScheduler::new(&connectors),
            connectors,
            conns: Mutex::new(vec![]),
            health: Health::new(),
            dial_slots: Mutex::new(std::collections::HashMap::new()),
            clock,
            in_flight: Mutex::default(),
        });
        pool.spawn_maintenance();
        pool.spawn_warmup();
        Some(pool)
    }

    /// Test-only constructor: builds a pool around pre-made connectors (no
    /// real network I/O), so pool behaviour can be verified with mocks.
    /// Deliberately does not spawn the build-time warm-up so tests control
    /// dialing exactly (warm-up is exercised via `warm_up_to_min`).
    #[cfg(test)]
    pub(crate) fn with_connectors(
        connectors: Vec<Arc<dyn DnsConnector>>,
        config: PoolConfig,
    ) -> Arc<Self> {
        Self::with_connectors_and_clock(connectors, config, Arc::new(MonotonicClock))
    }

    /// Test-only constructor with an injectable clock, for deterministic
    /// time-sensitive tests (probe intervals, stale age, idle reaping).
    #[cfg(test)]
    pub(crate) fn with_connectors_and_clock(
        connectors: Vec<Arc<dyn DnsConnector>>,
        config: PoolConfig,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        let pool = Arc::new(Self {
            warmup: ALL_FAMILIES,
            flow_id: 7,
            dns_mark: 0x8000,
            upstream_id: Uuid::new_v4(),
            stream_available: StreamAvailability::default(),
            stream_dials: tokio::sync::Semaphore::new(usize::from(config.max_conns)),
            config,
            scheduler: EndpointScheduler::new(&connectors),
            connectors,
            conns: Mutex::new(vec![]),
            health: Health::new(),
            dial_slots: Mutex::new(std::collections::HashMap::new()),
            clock,
            in_flight: Mutex::default(),
        });
        pool.spawn_maintenance();
        pool
    }

    /// Current number of pooled connections (any transport). Test-facing
    /// introspection; not part of the public API contract.
    #[cfg(test)]
    pub(crate) fn conn_count(&self) -> usize {
        self.conns.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Point-in-time diagnostics snapshot: health, connection and dial
    /// state in one consistent read. Intended for logging (the maintenance
    /// pass emits it at debug level) and for operators answering "why is
    /// this upstream blacklisted / slow" without adding atomics to hot
    /// paths.
    pub(crate) fn snapshot(&self) -> UpstreamSnapshot {
        let (conns_total, conns_stream) = {
            let conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            let total = conns.len();
            let stream =
                conns.iter().filter(|p| p.conn.transport() == DnsTransport::Stream).count();
            (total, stream)
        };
        let background_dials: usize = {
            let slots = self.dial_slots.lock().unwrap_or_else(|e| e.into_inner());
            slots.values().map(|slot| slot.background_dial.load(Ordering::Relaxed)).sum()
        };
        UpstreamSnapshot {
            upstream_id: self.upstream_id,
            flow_id: self.flow_id,
            dns_mark: self.dns_mark,
            offline: self.health.offline.load(Ordering::Relaxed),
            consecutive_failures: self.health.consecutive_failures.load(Ordering::Relaxed),
            conns_total,
            conns_stream,
            conns_udp: conns_total - conns_stream,
            background_dials,
        }
    }

    /// String convenience entry point for tests. Production resolves through
    /// [`Self::lookup_name`] with the wire-parsed [`Name`] so labels that
    /// legitimately contain underscores are not re-validated by IDNA.
    #[cfg(test)]
    pub(crate) async fn lookup(
        self: &Arc<Self>,
        domain: &str,
        query_type: RecordType,
    ) -> Result<DnsAnswer, UpstreamError> {
        let name = match Name::from_str(domain) {
            Ok(name) => name,
            Err(e) => return Err(UpstreamError::Internal(format!("invalid domain: {e}"))),
        };
        self.lookup_name(name, query_type).await
    }

    /// [`Self::lookup_name`] for production callers: identical queries that
    /// overlap share one upstream lookup, as the legacy resolver does.
    pub(crate) async fn lookup_shared(
        self: &Arc<Self>,
        name: Name,
        query_type: RecordType,
    ) -> Result<DnsAnswer, UpstreamError> {
        let key = (name, query_type);
        let lookup = {
            let mut in_flight = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            match in_flight.entries.get(&key).and_then(|(_, weak)| weak.upgrade()) {
                Some(lookup) => lookup,
                None => {
                    let id = in_flight.next_id;
                    in_flight.next_id = in_flight.next_id.wrapping_add(1);
                    let guard = InFlightGuard { pool: self.clone(), key: key.clone(), id };
                    let lookup = async move {
                        let (name, query_type) = guard.key.clone();
                        guard.pool.lookup_name(name, query_type).await
                    }
                    .boxed()
                    .shared();
                    if let Some(weak) = lookup.downgrade() {
                        in_flight.entries.insert(key, (id, weak));
                    }
                    lookup
                }
            }
        };
        lookup.await
    }

    /// Resolves an already-parsed `name` for `query_type`, mirroring the old
    /// resolver semantics: `attempts` tries, each bounded by `query_timeout`,
    /// with UDP→stream fallback on truncation, a lookup-level deadline
    /// (`attempts × query_timeout + connect_timeout`), and fast-fail while
    /// offline.
    pub(crate) async fn lookup_name(
        self: &Arc<Self>,
        name: Name,
        query_type: RecordType,
    ) -> Result<DnsAnswer, UpstreamError> {
        let query = Query::query(name, query_type);
        let options = request_options();

        // While offline every query fast-fails instead of burning the full
        // attempts budget on a dead upstream; probing for revival is the
        // spawned probe loop's job (see [`UpstreamPool::spawn_revival_probes`]),
        // so a client query being dropped can never strand the health
        // state. The fast-fail is surfaced as `Offline` (a distinct error
        // from the capacity-bound `NoConnections`) so the caller can map it
        // to a client timeout.
        if !self.health.admit() {
            return Err(UpstreamError::Offline);
        }

        let result = self.lookup_with_attempts(&query, &options, self.config.attempts).await;
        match &result {
            Ok(_) => self.health.record_success(),
            // Explicit upstream answers (NXDomain, ServFail, ...) are not
            // connectivity failures: the upstream is alive and answering.
            Err(UpstreamError::Protocol(_, _)) => self.health.record_success(),
            // Capacity-induced NoConnections (pool cap reached, no usable
            // connectors) says nothing about upstream reachability: it
            // neither counts towards the offline flip nor resets the failure
            // streak. The same holds for the offline fast-fail.
            Err(UpstreamError::NoConnections | UpstreamError::Offline) => {}
            // Permanent TLS failures (bad certificate, ...) never count
            // towards the offline flip either: retrying or probing cannot
            // fix them.
            Err(UpstreamError::Tls(_) | UpstreamError::Response(_)) => {}
            // Transient connectivity failures count towards the offline
            // flip; the flip spawns the revival probe loop.
            Err(UpstreamError::Timeout | UpstreamError::Internal(_)) => {
                if self.health.record_failure() {
                    self.spawn_revival_probes();
                }
            }
        }
        result
    }

    /// Runs the retry loop for one query and returns the winning message. On
    /// UDP truncation it switches to stream-only connectors for the remaining
    /// attempts (old `try_tcp_on_error` path).
    ///
    /// The whole lookup is bounded by `deadline` (computed once by
    /// `lookup_with_attempts` as `attempts × query_timeout + connect_timeout`
    /// and shared across every CNAME hop, so a chase cannot re-arm the budget
    /// per hop), so slow dials in later attempts — or a truncation that
    /// forces a second cold connect — cannot stretch the lookup without
    /// limit; each attempt still gets its own connect budget and existing
    /// connections are always preferred. The caller's outer timeout remains
    /// the final bound for the client.
    async fn lookup_message(
        self: &Arc<Self>,
        query: &Query,
        options: &DnsRequestOptions,
        attempts: u8,
        deadline: tokio::time::Instant,
    ) -> Result<Message, UpstreamError> {
        let mut force_stream = false;
        let mut history = AttemptHistory::default();
        let mut fanout = self.config.fanout;
        let mut last_err: Option<UpstreamError> = None;
        // A truncated UDP answer whose stream retry never got to run is
        // returned at the end if it carries data (it just did not fit over
        // UDP, so surfacing it beats a fabricated internal error). An *empty*
        // truncated answer is never returned: it would surface as an empty
        // NOERROR and be cached as a negative for a domain that demonstrably
        // exists — the transport error it degenerated to is more honest.
        let mut truncated: Option<Message> = None;

        // A pool notification is not a reservation. A concurrent query can
        // win that slot before we run. Bound such rechecks by the stream
        // pool size and the existing lookup deadline.
        let mut capacity_rechecks = self.config.max_conns;
        let mut attempts_left = attempts;
        while attempts_left > 0 {
            attempts_left -= 1;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            // Every attempt may dial missing connections: a cold handshake
            // gets its own (larger) connect budget, and the lookup-level
            // deadline above keeps the total bounded. A mid-attempt expiry
            // falls through to the truncated guard below instead of
            // returning directly: a stored non-empty partial answer beats
            // the timeout error.
            let observed = self.stream_available.generation();
            let outcome = match tokio::time::timeout(
                remaining,
                self.attempt(query, options, force_stream, fanout, &mut history),
            )
            .await
            {
                Ok(outcome) => outcome,
                Err(_) => {
                    select_better_error(&mut last_err, UpstreamError::Timeout);
                    break;
                }
            };
            match outcome {
                Ok(message) => {
                    // Truncated answer: switch to stream-only connectors for
                    // the remaining attempts (old `try_tcp_on_error` path).
                    // A truncation that recurs while already in stream mode
                    // (`force_stream`) is returned as-is when it carries
                    // answers — there is no other transport to recover it,
                    // so the partial answer surfaces — but an empty one is
                    // turned into the most informative transport error.
                    if message.metadata.truncation && !force_stream {
                        force_stream = true;
                        truncated = Some(message);
                        continue;
                    }
                    if message.metadata.truncation && message.answers.is_empty() {
                        // An empty truncated answer in stream mode is never
                        // a success — but it must not discard the non-empty
                        // UDP partial stored in `truncated` either (that
                        // would break the module invariant "a stored partial
                        // beats the error it degenerated to"). Fall through
                        // to the post-loop handling, which runs the same
                        // decision and returns the partial.
                        break;
                    }
                    return Ok(message);
                }
                Err(e) => {
                    if e.is_final() {
                        return Err(e);
                    }
                    // A saturated transport fails immediately. Give the background
                    // dial or a completing query a chance to free capacity before
                    // spending another attempt on the same busy connections.
                    if matches!(e, UpstreamError::NoConnections)
                        && attempts_left > 0
                        && self.scheduler.streams_exhausted(force_stream, &history)
                    {
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        // Before the final attempt, a live stream may need a
                        // whole query interval to finish. Reserve at least
                        // half the remaining lookup budget for the retry.
                        let wait = if attempts_left == 1 && self.has_active_streams() {
                            self.config.query_timeout
                        } else {
                            pool_config::STREAM_CAPACITY_WAIT
                        };
                        if tokio::time::timeout(
                            wait.min(remaining / 2),
                            self.stream_available.wait(observed),
                        )
                        .await
                        .is_ok()
                            && capacity_rechecks > 0
                        {
                            // All legs reported capacity, so no upstream query
                            // was sent. A timed-out wait still costs an attempt.
                            capacity_rechecks -= 1;
                            attempts_left += 1;
                        }
                    }
                    select_better_error(&mut last_err, e);
                    if matches!(last_err, Some(UpstreamError::Response(_))) {
                        // Further attempts can try other endpoints on this live upstream.
                        fanout = self.scheduler.remaining_fanout(
                            force_stream,
                            self.config.fanout,
                            &history,
                        );
                        if fanout == 0 {
                            break;
                        }
                    }
                }
            }
        }

        // A truncation that consumed the final attempt still gets one
        // stream-only attempt under whatever remains of the deadline: the
        // pool retries TCP itself rather than handing the client a partial
        // answer. When that attempt fails at the transport level (or the
        // deadline is already spent) the truncated answer is returned
        // instead of an error — unless it is empty, in which case the
        // transport error it degenerated to is returned (see above); an
        // explicit protocol answer from the stream retry (NXDomain,
        // ServFail, ...) is more authoritative than the partial UDP answer
        // and wins.
        if let Some(message) = truncated {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if !remaining.is_zero() {
                match tokio::time::timeout(
                    remaining,
                    self.attempt(query, options, true, self.config.fanout, &mut history),
                )
                .await
                {
                    Ok(Ok(answer)) => {
                        // Same invariant as the in-loop handling: an empty
                        // truncated answer is never returned as success —
                        // it would surface (and cache) as an empty NOERROR.
                        // The non-empty partial from the UDP leg (if any)
                        // still wins over the error.
                        if answer.metadata.truncation && answer.answers.is_empty() {
                            if !message.answers.is_empty() {
                                return Ok(message);
                            }
                            return Err(last_err.take().unwrap_or(UpstreamError::Timeout));
                        }
                        return Ok(answer);
                    }
                    Ok(Err(UpstreamError::Protocol(code, soa))) => {
                        return Err(UpstreamError::Protocol(code, soa));
                    }
                    Ok(Err(e)) => {
                        if message.answers.is_empty() {
                            let mut best = last_err.take();
                            select_better_error(&mut best, e);
                            return Err(best.unwrap_or(UpstreamError::Timeout));
                        }
                        return Ok(message);
                    }
                    Err(_) => {
                        if message.answers.is_empty() {
                            return Err(last_err.take().unwrap_or(UpstreamError::Timeout));
                        }
                        return Ok(message);
                    }
                }
            }
            if message.answers.is_empty() {
                return Err(last_err.take().unwrap_or(UpstreamError::Timeout));
            }
            return Ok(message);
        }

        // Every attempt ran or the deadline was already spent when the loop
        // started (a later CNAME hop reuses the shared deadline): with no
        // recorded outcome the failure is a deadline exhaustion, which is a
        // timeout condition — not the capacity-bound `NoConnections` (that
        // one always arrives via a leg error and is recorded above).
        Err(last_err.unwrap_or(UpstreamError::Timeout))
    }

    /// Resolves one query, following CNAME chains the way the old
    /// hickory-resolver did: when a response chains the queried name to
    /// another name but does not carry the requested records for the end of
    /// the chain, the target is queried again (up to `MAX_CNAME_DEPTH` hops).
    /// All hops' answers are accumulated (old `preserve_intermediates =
    /// true` semantics), so the result contains the CNAME chain plus the
    /// final records.
    ///
    /// The whole chase shares one lookup-level deadline (computed here), so
    /// a deep or cyclic chain cannot stretch the lookup by re-arming the
    /// budget per hop; the caller's outer timeout remains the final bound.
    async fn lookup_with_attempts(
        self: &Arc<Self>,
        query: &Query,
        options: &DnsRequestOptions,
        attempts: u8,
    ) -> Result<DnsAnswer, UpstreamError> {
        // Values are clamped (`MAX_CONNECT_TIMEOUT`, `ATTEMPTS_UPPER`), so
        // this cannot overflow in practice; `checked_add` guards against a
        // future caller relaxing the clamps.
        let budget = self.config.query_timeout * attempts as u32 + self.config.connect_timeout;
        let deadline = tokio::time::Instant::now()
            .checked_add(budget)
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(60));

        let mut records = Vec::new();
        let mut search_name = query.name().clone();
        let mut message = self.lookup_message(query, options, attempts, deadline).await?;
        let mut hops = 0u8;
        loop {
            if message.metadata.truncation || DnsAnswer::is_negative_message(&message) {
                if !message.metadata.truncation && message.answers.is_empty() && records.is_empty()
                {
                    let soa = message
                        .authorities
                        .into_iter()
                        .find(|r| r.record_type() == RecordType::SOA);
                    return Err(UpstreamError::Protocol(
                        message.metadata.response_code,
                        soa.map(Box::new),
                    ));
                }
                let mut answer = DnsAnswer::from_message(message);
                records.append(&mut answer.records);
                answer.records = records;
                return Ok(answer);
            }

            records.extend(message.answers.iter().cloned());
            if query.query_type().is_any() || query.query_type().is_cname() {
                return Ok(DnsAnswer::new(records, ResponseCode::NoError));
            }

            // Fold the CNAME chain inside this response to a fixpoint:
            // answers may chain out of order (e.g. `[CNAME(mid→final),
            // CNAME(orig→mid)]`), where a single pass would miss an earlier
            // hop and chase a redundant query. The scan is bounded by the
            // number of CNAME records so a cyclic chain inside one response
            // cannot loop; the name we would need to query next is the last
            // fold target, or the original name when no CNAME matched.
            let cname_count =
                message.answers.iter().filter(|r| matches!(r.data, RData::CNAME(_))).count();
            let mut chain_end = search_name.clone();
            for _ in 0..=cname_count {
                let mut progressed = false;
                for record in &message.answers {
                    if let RData::CNAME(cname) = &record.data
                        && record.name == chain_end
                    {
                        chain_end = cname.0.clone();
                        progressed = true;
                    }
                }
                if !progressed {
                    break;
                }
            }

            if chain_end == search_name {
                // No CNAME for the current name: the answer is final.
                return Ok(DnsAnswer::new(records, ResponseCode::NoError));
            }
            // The response already carries the requested records for the end
            // of the chain (recursive resolvers usually return CNAME + final
            // records in one response): nothing left to chase. The
            // additional section is scanned too — a completing record there
            // still completes the chain. The authority section deliberately
            // is not: it carries zone/delegation metadata (NS, SOA), and
            // treating its records as answers would let a misconfigured or
            // forged server inject answer data through it.
            let completes_chain = |record: &Record| {
                record.name == chain_end && record.record_type() == query.query_type()
            };
            let complete = message.answers.iter().any(&completes_chain)
                || message.additionals.iter().any(&completes_chain);
            if complete {
                // The chain is complete, but the completing records may live
                // in the additional section. Collect them — a "complete"
                // answer that hands the client a CNAME chain without the
                // final records would surface as "domain resolves to
                // nothing". Answer-section records were already folded into
                // `records` above; only additionals need adding, without
                // duplicating a record the answer section already carried.
                let extras: Vec<Record> = message
                    .additionals
                    .iter()
                    .filter(|record| completes_chain(record) && !records.contains(record))
                    .cloned()
                    .collect();
                records.extend(extras);
                return Ok(DnsAnswer::new(records, ResponseCode::NoError));
            }
            if hops >= pool_config::MAX_CNAME_DEPTH {
                // Depth limit reached (e.g. a CNAME loop): return the chain
                // we accumulated instead of hanging.
                return Ok(DnsAnswer::new(records, ResponseCode::NoError));
            }

            let next_query = Query::query(chain_end.clone(), query.query_type());
            message = self.lookup_message(&next_query, options, attempts, deadline).await?;
            search_name = chain_end;
            hops += 1;
        }
    }

    /// One leg of a fan-out: reuse or dial a connection for the connector,
    /// run the query (racing a stale stream connection against a fresh dial),
    /// and record connection-level failures. Mirrors the old sequential
    /// attempt loop body.
    async fn leg_query(
        self: &Arc<Self>,
        connector: Arc<dyn DnsConnector>,
        query: &Query,
        options: &DnsRequestOptions,
    ) -> Result<Message, UpstreamError> {
        // A dial failure is transient (refused, unreachable): record it and
        // let the selection layer move on to the other legs.
        let mut pooled = match self.acquire(connector.as_ref()).await {
            Ok(Some(pooled)) => pooled,
            Ok(None) => return Err(UpstreamError::NoConnections),
            Err(e) => return Err(e),
        };

        let stale = connector.transport() == DnsTransport::Stream
            && self.clock.now_ms().saturating_sub(pooled.last_used_ms.load(Ordering::Relaxed))
                >= self.config.stale_conn_age.as_millis() as u64;

        let slot = stale.then(|| self.dial_slot_for(connector.ip(), connector.transport()));
        let replacement = slot.as_ref().and_then(|slot| slot.gate.try_lock().ok());
        let (winner, result) = if replacement.is_some() {
            self.race(&mut pooled, connector.as_ref(), query, options).await
        } else {
            (pooled.clone(), self.query_leased(&mut pooled, query, options).await)
        };
        if !Arc::ptr_eq(&winner, &pooled) {
            // The replacement was published with all its slots.
            pooled.reserved = false;
        }

        match &result {
            Ok(_) | Err(UpstreamError::Protocol(..) | UpstreamError::Response(_)) => {
                winner.last_used_ms.store(self.clock.now_ms(), Ordering::Relaxed);
                winner.consecutive_failures.store(0, Ordering::Relaxed);
                winner
                    .response_failed
                    .store(matches!(result, Err(UpstreamError::Response(_))), Ordering::Relaxed);
            }
            Err(e) => {
                self.record_conn_failure(&winner, e);
                // Capacity (the multiplexer's `Busy`): this connection hit
                // its per-connection in-flight cap. Mark it used so the LRU
                // picker favours other connections, and dial one more for
                // this endpoint so load spreads across streams.
                if matches!(e, UpstreamError::NoConnections)
                    && winner.conn.transport() == DnsTransport::Stream
                {
                    winner.last_used_ms.store(self.clock.now_ms(), Ordering::Relaxed);
                    self.scale_up(connector);
                    // Let the freshly spawned scale-up dial get its first poll.
                    // Besides preserving the old fan-out scheduling behavior,
                    // this avoids a capacity burst repeatedly observing the
                    // pre-dial slot state before the background task runs.
                    tokio::task::yield_now().await;
                }
            }
        }
        result
    }

    /// Best-effort elastic growth: dials one more stream connection for
    /// `connector` when the pool is under `max_conns` and no scale-up dial
    /// for *that endpoint* is already in flight. Called when a multiplexed
    /// connection reports its in-flight cap (`Busy`). Failures are harmless
    /// — the next `Busy` retries.
    fn scale_up(self: &Arc<Self>, connector: Arc<dyn DnsConnector>) {
        if connector.transport() != DnsTransport::Stream || !self.can_dial(DnsTransport::Stream) {
            return;
        }
        let slot = self.dial_slot_for(connector.ip(), connector.transport());
        if slot.background_dial.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed).is_err()
        {
            return;
        }
        let pool = self.clone();
        tokio::spawn(async move {
            // The guard owns the slot's counter from here on: every exit
            // path (error, cap pressure, panic inside the dial) restores it.
            // The future is unwind-isolated like the maintenance pass so a
            // broken connector cannot kill the task with a stray panic.
            let _guard = DialGuard(&slot.background_dial);
            let conn = match catch_unwind_future(pool.dial(connector.as_ref())).await {
                Ok(Ok(conn)) => conn,
                _ => return,
            };
            let pooled = Arc::new(PooledConn::new(conn, pool.clock.now_ms()));
            pool.pool_fresh(pooled);
        });
    }

    async fn dial(&self, connector: &dyn DnsConnector) -> Result<Arc<dyn DnsConn>, UpstreamError> {
        let deadline = tokio::time::Instant::now() + self.config.connect_timeout;
        let _permit = if connector.transport() == DnsTransport::Stream {
            Some(
                tokio::time::timeout_at(deadline, self.stream_dials.acquire())
                    .await
                    .map_err(|_| UpstreamError::NoConnections)?
                    .expect("pool semaphore remains open"),
            )
        } else {
            None
        };
        tokio::time::timeout_at(deadline, connector.connect())
            .await
            .map_err(|_| UpstreamError::Timeout)?
            .map_err(from_conn_error)
    }

    async fn query_leased(
        &self,
        lease: &mut ConnectionLease<'_>,
        query: &Query,
        options: &DnsRequestOptions,
    ) -> Result<Message, UpstreamError> {
        // Arm before the await so aborting a fan-out leg also releases it.
        lease.reserved = true;
        let result = self.query_once(lease.conn.as_ref(), query, options).await;
        if matches!(result, Err(UpstreamError::NoConnections)) {
            lease.reserved = false;
        }
        result
    }

    /// One query on `conn` bounded by the per-attempt budget.
    async fn query_once(
        &self,
        conn: &dyn DnsConn,
        query: &Query,
        options: &DnsRequestOptions,
    ) -> Result<Message, UpstreamError> {
        tokio::time::timeout(self.config.query_timeout, conn.query(query, options))
            .await
            .map_err(|_| UpstreamError::Timeout)?
            .map_err(from_conn_error)
    }

    /// Races a query on the stale connection against the same query on a
    /// freshly dialed connection; the first answer wins.
    ///
    /// A DNS reply on the replacement retires the old connection. When one
    /// leg fails first, let the other finish within the lookup deadline. An
    /// application response (e.g. HTTP 503) takes precedence over a timeout.
    async fn race(
        &self,
        lease: &mut ConnectionLease<'_>,
        connector: &dyn DnsConnector,
        query: &Query,
        options: &DnsRequestOptions,
    ) -> (Arc<PooledConn>, Result<Message, UpstreamError>) {
        let pooled = lease.clone();
        let old_future = self.query_leased(lease, query, options);
        tokio::pin!(old_future);

        let fresh_future = async {
            let conn = self.dial(connector).await.ok()?;
            let fresh = Arc::new(PooledConn::new(conn, self.clock.now_ms()));
            let result = self.query_once(fresh.conn.as_ref(), query, options).await;
            Some((fresh, result))
        };
        tokio::pin!(fresh_future);

        let (old_result, fresh_result) = tokio::select! {
            biased;
            fresh = &mut fresh_future => {
                match fresh {
                    Some((conn, result @ (Ok(_) | Err(UpstreamError::Protocol(..))))) => {
                        return (self.retire_and_pool(&pooled, conn), result);
                    }
                    other => (old_future.await, other),
                }
            }
            old = &mut old_future => {
                if matches!(old, Ok(_) | Err(UpstreamError::Protocol(..))) {
                    return (pooled, old);
                }
                (old, fresh_future.await)
            }
        };

        if let Some((fresh, result)) = fresh_result {
            let use_fresh = match (&old_result, &result) {
                (_, Ok(_) | Err(UpstreamError::Protocol(..))) => true,
                (Err(old), Err(new @ UpstreamError::Response(_))) => {
                    error_rank(new) < error_rank(old)
                }
                _ => false,
            };
            if use_fresh {
                return (self.retire_and_pool(&pooled, fresh), result);
            }
        }
        (pooled, old_result)
    }

    /// Pools a freshly dialed connection, cap-checked; when the cap is full
    /// it is closed instead. Returns whether it was pooled.
    fn pool_fresh(&self, pooled: Arc<PooledConn>) -> bool {
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if self.stream_conn_count(&conns) >= self.config.max_conns as usize {
            drop(conns);
            return false;
        }
        conns.push(pooled);
        drop(conns);
        self.stream_available.release(self.config.max_active_requests);
        true
    }

    /// Marks `old` dead, purges dead connections, and adds `fresh` to the
    /// pool (respecting the stream cap). Returns the pooled `fresh`.
    ///
    /// Only ever called from `race`, which is stream-only (UDP never races),
    /// so no UDP exemption is needed here.
    fn retire_and_pool(
        &self,
        old: &Arc<PooledConn>,
        fresh_pooled: Arc<PooledConn>,
    ) -> Arc<PooledConn> {
        old.dead.store(true, Ordering::Relaxed);
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        let retired = Self::purge_dead(&mut conns);
        let inserted = self.stream_conn_count(&conns) < self.config.max_conns as usize;
        if inserted {
            conns.push(fresh_pooled.clone());
        }
        // When the cap is full the fresh connection is not pooled: it still
        // serves this query and `PooledConn`'s Drop closes it afterwards.
        drop(conns);
        drop(retired);
        if inserted {
            self.stream_available.release(self.config.max_active_requests);
        }
        fresh_pooled
    }

    /// Removes dead connections from `conns`, returning the retired ones so
    /// the caller can release pool ownership outside the lock. Every purge path
    /// (`acquire`, `retire_and_pool`, `maintain`) goes through here so the
    /// shutdown contract stays uniform.
    fn purge_dead(conns: &mut Vec<Arc<PooledConn>>) -> Vec<Arc<PooledConn>> {
        let mut retired = Vec::new();
        conns.retain(|pooled| {
            if pooled.dead.load(Ordering::Relaxed) {
                retired.push(pooled.clone());
                false
            } else {
                true
            }
        });
        retired
    }

    /// The live, non-dead connection for `connector`'s endpoint with the
    /// fewest in-flight queries, breaking ties by oldest use. Dead connections
    /// are purged inline so cap accounting stays exact even between
    /// maintenance ticks. A connection is only reusable by connectors of
    /// the same transport: after a UDP truncation the TCP connector must
    /// dial a real TCP connection instead of reusing the (same-IP) UDP one.
    fn find_reusable(&self, connector: &dyn DnsConnector) -> Option<ConnectionLease<'_>> {
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        let retired = Self::purge_dead(&mut conns);
        let existing = conns
            .iter()
            .filter(|pooled| {
                pooled.conn.ip() == connector.ip()
                    && pooled.conn.transport() == connector.transport()
                    && !pooled.dead.load(Ordering::Relaxed)
            })
            .min_by_key(|pooled| pooled.load())
            .map(|pooled| pooled.borrow(self));
        drop(conns);
        drop(retired);
        existing
    }

    /// The dial state for an endpoint (see [`DialSlot`]): the cold-dial
    /// single-flight gate plus the background scale-up dial slot.
    fn dial_slot_for(&self, ip: IpAddr, transport: DnsTransport) -> Arc<DialSlot> {
        let mut slots = self.dial_slots.lock().unwrap_or_else(|e| e.into_inner());
        slots.entry((ip, transport)).or_insert_with(|| Arc::new(DialSlot::default())).clone()
    }

    /// Picks a usable pooled connection for `connector`, or dials a new one
    /// when the pool is under its cap. Returns `None` when the connector is
    /// temporarily undialable and the pool must move on.
    async fn acquire(
        &self,
        connector: &dyn DnsConnector,
    ) -> Result<Option<ConnectionLease<'_>>, UpstreamError> {
        // Fast path: reuse a live, non-dead connection for this endpoint.
        if let Some(pooled) = self.find_reusable(connector) {
            return Ok(Some(pooled));
        }

        // Cold-dial single-flight: when another task is already dialing
        // this endpoint, wait for its turn (bounded by the same budget a
        // cold dial gets) and prefer its pooled result — a burst of C
        // concurrent lookups on a cold pool costs one handshake instead of
        // C. When the in-flight dial failed, take the next turn and dial
        // ourselves (serialized retries, never worse than the un-gated
        // behavior).
        let slot = self.dial_slot_for(connector.ip(), connector.transport());
        let _turn = match slot.gate.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                let turn = match tokio::time::timeout(self.config.connect_timeout, slot.gate.lock())
                    .await
                {
                    Ok(turn) => turn,
                    Err(_) => {
                        // The turn holder's dial may have landed in the
                        // microseconds before our deadline expired — one
                        // last look before giving up.
                        if let Some(pooled) = self.find_reusable(connector) {
                            return Ok(Some(pooled));
                        }
                        // Queuing behind a cold dial that outlived its
                        // own budget is congestion, not a connectivity
                        // verdict: surface the capacity class (`None` →
                        // `NoConnections`), which the pool never counts
                        // against the upstream's health. Reporting a
                        // `Timeout` here would let a healthy-but-slow
                        // endpoint be voted offline by its own queue.
                        return Ok(None);
                    }
                };
                if let Some(pooled) = self.find_reusable(connector) {
                    return Ok(Some(pooled));
                }
                turn
            }
        };
        // The turn's previous holder (or a concurrent waiter between our
        // first check and the turn) may have pooled a connection already.
        if let Some(pooled) = self.find_reusable(connector) {
            return Ok(Some(pooled));
        }

        if connector.transport() == DnsTransport::Stream && !self.make_room_for_stream() {
            return Ok(None);
        }
        let conn = self.dial(connector).await?;

        let pooled = Arc::new(PooledConn::new(conn, self.clock.now_ms()));
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        // Another task may have dialed while we were connecting, pushing us
        // over `max_conns` (UDP sockets are cheap and exempt). In that race,
        // the connection we just built is not pooled; it still serves this
        // query (use-then-drop) so cap pressure never fails a query that has
        // a live connection in hand. Only a connection to the same endpoint
        // is a valid pooled fallback — reusing a different server's
        // connection would send this query to the wrong upstream.
        if connector.transport() == DnsTransport::Stream
            && self.stream_conn_count(&conns) >= self.config.max_conns as usize
        {
            tracing::debug!(upstream_id = %self.upstream_id, "dropping extra stream connection (pool cap reached)");
            if let Some(existing) = conns
                .iter()
                .filter(|p| {
                    p.conn.ip() == connector.ip()
                        && p.conn.transport() == connector.transport()
                        && !p.dead.load(Ordering::Relaxed)
                })
                .min_by_key(|p| p.load())
                .map(|p| p.borrow(self))
            {
                drop(conns);
                // The connection we just built will not serve this query:
                // closing it is handled by `PooledConn`'s Drop (it was
                // never pooled) so the shutdown contract holds.
                return Ok(Some(existing));
            }
            let mut lease = pooled.borrow(self);
            lease.availability = None; // Transient connection, never reusable by waiters.
            return Ok(Some(lease));
        }
        let mut lease = pooled.borrow(self);
        conns.push(pooled);
        drop(conns);
        if let Some(availability) = lease.availability {
            // The caller owns one slot. A warm-up immediately drops the lease.
            lease.reserved = true;
            availability.release(self.config.max_active_requests.saturating_sub(1));
        }
        Ok(Some(lease))
    }

    /// An idle connection which returned an unusable application response
    /// may yield its slot to an unconnected endpoint. Active leases stay pooled.
    fn make_room_for_stream(&self) -> bool {
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if self.stream_conn_count(&conns) < usize::from(self.config.max_conns) {
            return true;
        }
        let candidate = conns
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.conn.transport() == DnsTransport::Stream
                    && p.response_failed.load(Ordering::Relaxed)
                    && p.in_flight.load(Ordering::Relaxed) == 0
            })
            .min_by_key(|(_, p)| p.last_active_ms())
            .map(|(index, _)| index);
        let Some(index) = candidate else { return false };
        let retired = conns.swap_remove(index);
        drop(conns);
        drop(retired);
        true
    }

    fn has_active_streams(&self) -> bool {
        self.conns.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|p| {
            p.conn.transport() == DnsTransport::Stream && p.in_flight.load(Ordering::Relaxed) > 0
        })
    }

    /// True while the pool may dial another connection for `transport`.
    fn can_dial(&self, transport: DnsTransport) -> bool {
        let conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        transport == DnsTransport::Udp
            || self.stream_conn_count(&conns) < self.config.max_conns as usize
    }

    fn stream_conn_count(&self, conns: &[Arc<PooledConn>]) -> usize {
        conns.iter().filter(|p| p.conn.transport() == DnsTransport::Stream).count()
    }

    /// Records a failed query on `pooled`; retires it after the
    /// transport-appropriate `CONN_FAILURE_THRESHOLD_*` consecutive
    /// connectivity failures so the next attempt dials a fresh connection.
    /// Explicit protocol answers (NXDomain, ServFail, ...) prove the
    /// connection is alive and never count; capacity conditions
    /// (`NoConnections`, e.g. the multiplexer's `Busy` signal) say nothing
    /// about the connection either and never count; permanent TLS failures
    /// (bad certificate) would fail on any connection, so retiring this one
    /// would only trigger a pointless re-dial and never count.
    fn record_conn_failure(&self, pooled: &Arc<PooledConn>, err: &UpstreamError) {
        if !matches!(err, UpstreamError::Timeout | UpstreamError::Internal(_)) {
            return;
        }
        let failures = pooled.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        let threshold = match pooled.conn.transport() {
            DnsTransport::Udp => pool_config::CONN_FAILURE_THRESHOLD_UDP,
            DnsTransport::Stream => pool_config::CONN_FAILURE_THRESHOLD_STREAM,
        };
        if failures >= threshold {
            pooled.dead.store(true, Ordering::Relaxed);
            tracing::warn!(
                flow_id = self.flow_id,
                dns_mark = self.dns_mark,
                upstream_id = %self.upstream_id,
                ip = %pooled.conn.ip(),
                %err,
                "retiring connection after {failures} consecutive failures"
            );
        }
    }

    /// One-shot warm-up at pool build time: immediately dials up to
    /// `min_conns` stream connections (round-robin across endpoints) so the
    /// first real query does not pay a cold TLS/QUIC handshake. Runs until
    /// the pool is dropped (Weak upgrade fails).
    fn spawn_warmup(self: &Arc<Self>) {
        if self.config.min_conns == 0 || !(self.warmup.ipv4 || self.warmup.ipv6) {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let Some(pool) = weak.upgrade() else {
                return;
            };
            // Panic-isolated like the maintenance loop: a broken connector
            // must not turn the build-time warm-up into a silent crash.
            // The maintenance task retries warm-up on its next tick.
            if let Err(panic) = catch_unwind_future(pool.warm_up_to_min()).await {
                tracing::warn!("warm-up pass panicked: {panic:?}");
            }
        });
    }

    /// Dials one warm stream connection per stream endpoint (round-robin),
    /// stopping once the pool holds `min_conns` of them. The pool is
    /// multiplexed — one connection per endpoint serves all queries — so
    /// `min_conns` is effectively capped at the number of stream endpoints,
    /// and reusing an existing connection never counts as progress. The loop
    /// is therefore bounded even when `min_conns` exceeds the endpoint count.
    async fn warm_up_to_min(&self) {
        let stream_idx: Vec<usize> = self
            .connectors
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                c.transport() == DnsTransport::Stream
                    && if c.ip().is_ipv4() { self.warmup.ipv4 } else { self.warmup.ipv6 }
            })
            .map(|(i, _)| i)
            .collect();
        for &i in &stream_idx {
            let stream_conns = self
                .conns
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|p| p.conn.transport() == DnsTransport::Stream)
                .count();
            if stream_conns >= self.config.min_conns as usize {
                return;
            }
            match self.acquire(self.connectors[i].as_ref()).await {
                Ok(Some(_)) => {}
                // Stream cap reached: nothing more to dial this pass; the
                // maintenance task retries on its next tick.
                Ok(None) => return,
                // Dial failure on this endpoint: keep warming the others
                // instead of letting one dead endpoint starve them.
                Err(_) => continue,
            }
        }
    }

    /// Background task: periodically prunes dead/idle connections and keeps
    /// the pool at `min_conns` (warm-up). Offline revival runs on its own
    /// probe loop (see [`UpstreamPool::spawn_revival_probes`]). Runs until
    /// the pool is dropped (Weak upgrade fails).
    fn spawn_maintenance(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                // Sleep first, then check liveness: holding the upgraded
                // Arc across the sleep would keep a dropped pool alive for
                // one extra pass that dials warm-up connections nobody
                // references. If the pool is gone when the sleep ends, the
                // upgrade fails and the task exits without a final pass.
                tokio::time::sleep(pool_config::MAINTENANCE_INTERVAL).await;
                let Some(pool) = weak.upgrade() else {
                    return;
                };
                pool.maintain_guarded().await;
            }
        });
    }

    /// One maintenance pass, panic-isolated. The task is the pool's only
    /// reaper, warmer and prober: a panicking pass (a broken connector, a
    /// violated invariant) must be logged and swallowed — tokio catches
    /// task panics, so an unguarded pass would silently kill the loop and
    /// idle connections would leak forever while an offline upstream is
    /// never probed again.
    async fn maintain_guarded(self: &Arc<Self>) {
        if let Err(panic) = catch_unwind_future(self.maintain()).await {
            tracing::error!("maintenance pass panicked: {panic:?}");
        }
    }

    async fn maintain(self: &Arc<Self>) {
        tracing::debug!(upstream_id = %self.upstream_id, snapshot = ?self.snapshot(), "upstream maintenance pass");
        // 1. Prune dead connections; drop idle connections beyond the
        //    `min_conns` most recently used stream ones. UDP entries are
        //    bookkeeping over stateless per-query sockets, so every idle UDP
        //    entry is reappable — without this, cold-start bursts that raced
        //    `find_reusable` would leave entries behind forever and every
        //    hot-path scan under the `conns` lock would keep degrading.
        let mut retired = Vec::new();
        {
            let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            let now = self.clock.now_ms();
            let min_conns = self.config.min_conns as usize;
            retired.extend(Self::purge_dead(&mut conns));

            let idle: Vec<Arc<PooledConn>> = conns
                .iter()
                .filter(|pooled| {
                    // Both activity stamps count: a connection whose query
                    // completed long ago but was just borrowed (query in
                    // flight) is not idle.
                    pooled.in_flight.load(Ordering::Relaxed) == 0
                        && now.saturating_sub(pooled.last_active_ms())
                            > self.config.idle_timeout.as_millis() as u64
                })
                .cloned()
                .collect();
            let (idle_streams, idle_udp): (Vec<Arc<PooledConn>>, Vec<Arc<PooledConn>>) = idle
                .into_iter()
                .partition(|pooled| pooled.conn.transport() == DnsTransport::Stream);
            let stream_count =
                conns.iter().filter(|p| p.conn.transport() == DnsTransport::Stream).count();
            let non_idle_streams = stream_count - idle_streams.len();
            // We may reap any idle stream connection as long as `min_conns`
            // stream connections remain; prefer reaping the longest-idle
            // ones. Idle UDP entries have no warm-up notion and are all
            // removable.
            let removable =
                idle_streams.len().saturating_sub(min_conns.saturating_sub(non_idle_streams));
            let mut idle_streams = idle_streams;
            if removable > 0 {
                idle_streams.sort_by_key(|p| p.last_used_ms.load(Ordering::Relaxed));
                for pooled in idle_streams.into_iter().take(removable) {
                    conns.retain(|p| !Arc::ptr_eq(p, &pooled));
                    retired.push(pooled);
                }
            }
            for pooled in idle_udp {
                conns.retain(|p| !Arc::ptr_eq(p, &pooled));
                retired.push(pooled);
            }
        }
        drop(retired);

        // 2. Warm-up: top the pool back up to `min_conns` stream connections.
        self.warm_up_to_min().await;
    }

    /// Spawns the revival probe loop after the upstream flipped offline:
    /// probes immediately, then re-probes every `probe_interval` until the
    /// upstream answers (success or an explicit protocol code — anything
    /// else proves nothing) or the pool is dropped. The loop is detached
    /// from any client query, so a dropped lookup can never strand the
    /// offline state; it exits on its own once `offline` clears.
    fn spawn_revival_probes(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(pool) = weak.upgrade() else {
                    return;
                };
                if !pool.health.offline.load(Ordering::Relaxed) {
                    return;
                }
                // Panic-isolated like the maintenance pass: a broken
                // connector must not kill the revival loop.
                if let Err(panic) = catch_unwind_future(pool.revival_probe()).await {
                    tracing::warn!("revival probe panicked: {panic:?}");
                }
                // Don't hold the pool across the interval sleep: a dropped
                // pool must be reaped without waiting out the interval.
                let interval = pool.config.probe_interval;
                drop(pool);
                tokio::time::sleep(interval).await;
            }
        });
    }

    /// One revival probe: an NS query for the root zone through the same
    /// attempt path as real lookups (shared deadline, fan-out, UDP→stream
    /// fallback). The revival criterion matches client lookups: any
    /// explicit answer (success or a protocol code) proves the upstream is
    /// alive; transport-level failures keep it offline.
    async fn revival_probe(self: &Arc<Self>) {
        let Ok(name) = Name::from_str(".") else { return };
        let query = Query::query(name, RecordType::NS);
        let options = request_options();
        match self
            .attempt(&query, &options, false, self.config.fanout, &mut AttemptHistory::default())
            .await
        {
            Ok(_) | Err(UpstreamError::Protocol(_, _)) => self.health.record_success(),
            Err(_) => {}
        }
    }
}

/// Per-attempt query options, matching the old resolver's defaults
/// (recursion desired, EDNS0 with the modern 1232-byte payload).
fn request_options() -> DnsRequestOptions {
    let mut options = DnsRequestOptions::default();
    options.recursion_desired = true;
    options.use_edns = true;
    options.edns_payload_len = hickory_proto::op::DEFAULT_MAX_PAYLOAD_LEN;
    options
}

/// Maps a connection error to the pool's taxonomy.
fn from_conn_error(e: traits::DnsConnError) -> UpstreamError {
    match e {
        traits::DnsConnError::Timeout => UpstreamError::Timeout,
        traits::DnsConnError::Io(msg) => UpstreamError::Internal(msg),
        traits::DnsConnError::NoConnections => UpstreamError::NoConnections,
        traits::DnsConnError::Protocol(code, soa) => UpstreamError::Protocol(code, soa),
        traits::DnsConnError::Tls(msg) => UpstreamError::Tls(msg),
        traits::DnsConnError::Response(msg) => UpstreamError::Response(msg),
        traits::DnsConnError::Internal(msg) => UpstreamError::Internal(msg),
    }
}

/// Runs a future to completion, catching any panic raised inside it
/// (e.g. a broken connector) so background loops can log and keep running
/// instead of dying silently.
async fn catch_unwind_future<F: std::future::Future>(
    future: F,
) -> Result<F::Output, Box<dyn std::any::Any + Send>> {
    futures_util::future::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(future)).await
}

#[cfg(test)]
mod tests;
