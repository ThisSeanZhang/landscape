use super::*;

use std::collections::VecDeque;
use std::sync::Mutex;

#[test]
fn backoff_grows_and_caps() {
    assert_eq!(advance_backoff(0), BACKOFF_INITIAL_SECS);
    assert_eq!(advance_backoff(BACKOFF_INITIAL_SECS), BACKOFF_INITIAL_SECS * 2);
    assert_eq!(advance_backoff(BACKOFF_MAX_SECS), BACKOFF_MAX_SECS);
}

struct FakeNtpClient {
    scripted: Mutex<VecDeque<io::Result<NtpQueryResult>>>,
    queries: Mutex<Vec<usize>>,
}

impl FakeNtpClient {
    fn new(scripted: Vec<io::Result<NtpQueryResult>>) -> Arc<Self> {
        Arc::new(Self {
            scripted: Mutex::new(scripted.into_iter().collect()),
            queries: Mutex::new(Vec::new()),
        })
    }

    fn query_count(&self) -> usize {
        self.queries.lock().map(|queries| queries.len()).unwrap_or(0)
    }
}

#[async_trait]
impl NtpClient for FakeNtpClient {
    async fn query(
        &self,
        servers: &[String],
        timeout: StdDuration,
        samples_per_server: u8,
    ) -> io::Result<NtpQueryResult> {
        self.queries.lock().map(|mut queries| queries.push(servers.len())).ok();
        assert!(timeout.as_secs() >= 1);
        assert!(samples_per_server >= 1);
        self.scripted
            .lock()
            .ok()
            .and_then(|mut scripted| scripted.pop_front())
            .unwrap_or_else(|| Err(io::Error::other("no scripted result")))
    }
}

struct FakeClock {
    fail: std::sync::atomic::AtomicBool,
    set_calls: Mutex<Vec<SystemTime>>,
}

impl FakeClock {
    fn new(fail: bool) -> Arc<Self> {
        Arc::new(Self {
            fail: std::sync::atomic::AtomicBool::new(fail),
            set_calls: Mutex::new(Vec::new()),
        })
    }

    fn set_fail(&self, fail: bool) {
        self.fail.store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    fn set_calls(&self) -> usize {
        self.set_calls.lock().map(|calls| calls.len()).unwrap_or(0)
    }
}

#[async_trait]
impl SystemClock for FakeClock {
    async fn set_time(&self, time: SystemTime) -> io::Result<()> {
        self.set_calls.lock().map(|mut calls| calls.push(time)).ok();
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            Err(io::Error::other("operation not permitted"))
        } else {
            Ok(())
        }
    }
}

fn ntp_ok(offset_ms: f64) -> io::Result<NtpQueryResult> {
    Ok(NtpQueryResult {
        synced_time: UNIX_EPOCH + StdDuration::from_secs(1_700_000_000),
        server: "fake.pool.ntp.org:123".to_string(),
        offset_ms,
        delay_ms: 30.0,
        sample_count: 1,
        stratum: 2,
        leap: 0,
        peer: [192, 0, 2, 1].into(),
        root_delay_secs: 0.01,
        root_dispersion_secs: 0.02,
    })
}

fn ntp_err() -> io::Result<NtpQueryResult> {
    Err(io::Error::other("network unreachable"))
}

fn test_config() -> TimeRuntimeConfig {
    TimeRuntimeConfig {
        enabled: true,
        server_enabled: false,
        servers: vec!["fake.pool.ntp.org".to_string()],
        sync_interval_secs: 60,
        timeout_secs: 2,
        step_threshold_ms: 100,
        samples_per_server: 1,
    }
}

fn disabled_config() -> TimeRuntimeConfig {
    TimeRuntimeConfig { enabled: false, ..test_config() }
}

fn start_service(ntp: Arc<FakeNtpClient>, clock: Arc<FakeClock>) -> SyncTimeService {
    SyncTimeService::start_with(ntp, clock, test_config())
}

/// Drives the runtime until `predicate` holds: yields to let due tasks poll,
/// then advances simulated time in small steps to wake timers.
async fn run_until(predicate: impl Fn() -> bool) {
    for _ in 0..10_000 {
        if predicate() {
            return;
        }
        tokio::task::yield_now().await;
        tokio::time::advance(StdDuration::from_millis(100)).await;
    }
    panic!("condition not met within simulated time budget");
}

/// Lets already-runnable tasks poll without advancing time.
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn initial_sync_steps_clock_and_records_success() {
    let ntp = FakeNtpClient::new(vec![ntp_ok(12.5)]);
    let clock = FakeClock::new(false);
    let service = start_service(ntp.clone(), clock.clone());

    run_until(|| {
        let status = service.status();
        status.last_action == TimeSyncAction::InitialStep
            && status.next_attempt_in_secs == Some(test_config().sync_interval_secs)
    })
    .await;
    assert_eq!(clock.set_calls(), 1);

    let status = service.status();
    assert_eq!(status.current_source, TimeSyncSource::Ntp);
    assert_eq!(status.sync_stage, TimeSyncStage::Initial);
    assert_eq!(status.last_action, TimeSyncAction::InitialStep);
    assert!(status.last_success_at.is_some());
    assert!(status.system_clock_synced);
    assert_eq!(status.next_attempt_in_secs, Some(test_config().sync_interval_secs));

    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn query_failure_falls_back_then_succeeds_as_initial() {
    let ntp = FakeNtpClient::new(vec![ntp_err(), ntp_ok(8.0)]);
    let clock = FakeClock::new(false);
    let service = start_service(ntp.clone(), clock.clone());

    run_until(|| service.status().last_action == TimeSyncAction::FallbackSystem).await;
    let failed = service.status();
    assert_eq!(failed.sync_stage, TimeSyncStage::Fallback);
    assert!(!failed.system_clock_synced);
    assert_eq!(failed.next_attempt_in_secs, Some(BACKOFF_INITIAL_SECS));

    run_until(|| {
        let status = service.status();
        status.last_action == TimeSyncAction::InitialStep && status.last_success_at.is_some()
    })
    .await;
    assert_eq!(clock.set_calls(), 1);
    let recovered = service.status();
    assert_eq!(recovered.current_source, TimeSyncSource::Ntp);
    // Still no recorded success before this attempt, so it stays "initial".
    assert_eq!(recovered.last_action, TimeSyncAction::InitialStep);
    assert!(recovered.system_clock_synced);

    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn clock_set_failure_keeps_success_unset() {
    let ntp = FakeNtpClient::new(vec![ntp_ok(15.0), ntp_ok(1.0)]);
    let clock = FakeClock::new(true);
    let service = start_service(ntp.clone(), clock.clone());

    run_until(|| service.status().last_action == TimeSyncAction::NtpSetFailed).await;
    let failed = service.status();
    assert_eq!(failed.sync_stage, TimeSyncStage::Error);
    assert!(failed.last_success_at.is_none());
    assert!(!failed.system_clock_synced);
    assert_eq!(failed.next_attempt_in_secs, Some(BACKOFF_INITIAL_SECS));

    // The clock recovers before the backoff retry fires.
    clock.set_fail(false);
    run_until(|| {
        let status = service.status();
        status.last_action == TimeSyncAction::InitialStep && status.last_success_at.is_some()
    })
    .await;
    assert_eq!(clock.set_calls(), 2);
    let status = service.status();
    // `is_initial` is still true, so the retry is labeled initial-step.
    assert_eq!(status.last_action, TimeSyncAction::InitialStep);
    assert!(status.last_success_at.is_some());

    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn repeated_failures_back_off_up_to_cap() {
    let failures: Vec<io::Result<NtpQueryResult>> = (0..7).map(|_| ntp_err()).collect();
    let ntp = FakeNtpClient::new(failures);
    let clock = FakeClock::new(false);
    let service = start_service(ntp.clone(), clock);

    run_until(|| {
        let status = service.status();
        status.last_action == TimeSyncAction::FallbackSystem
            && status.next_attempt_in_secs == Some(BACKOFF_MAX_SECS)
    })
    .await;
    let status = service.status();
    // Backoff sequence 5,10,20,40,80,160,320 -> capped at 300.
    assert_eq!(status.next_attempt_in_secs, Some(BACKOFF_MAX_SECS));
    assert_eq!(status.sync_stage, TimeSyncStage::Fallback);
    assert_eq!(ntp.query_count(), 7);

    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn disable_parks_loop_and_reenable_queries_immediately() {
    let ntp = FakeNtpClient::new(vec![ntp_ok(5.0), ntp_ok(3.0)]);
    let clock = FakeClock::new(false);
    let service = start_service(ntp.clone(), clock.clone());

    run_until(|| ntp.query_count() == 1).await;

    service.update_config(disabled_config());
    run_until(|| service.status().sync_stage == TimeSyncStage::Disabled).await;
    // Parked: advance far beyond the sync interval; no queries must fire.
    tokio::time::advance(StdDuration::from_secs(600)).await;
    settle().await;
    assert_eq!(ntp.query_count(), 1);
    assert_eq!(service.status().sync_stage, TimeSyncStage::Disabled);
    assert_eq!(service.status().next_attempt_in_secs, None);

    service.update_config(test_config());
    // Re-enable wakes the loop; first_run makes it query without waiting
    // for the interval. Only yield, do not advance time.
    for _ in 0..100 {
        if ntp.query_count() == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(ntp.query_count(), 2);

    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn config_change_wakes_pending_interval() {
    let ntp = FakeNtpClient::new(vec![ntp_ok(5.0), ntp_ok(3.0)]);
    let clock = FakeClock::new(false);
    let service = start_service(ntp.clone(), clock.clone());

    run_until(|| ntp.query_count() == 1).await;

    let mut new_config = test_config();
    new_config.servers = vec!["other.pool.ntp.org".to_string()];
    service.update_config(new_config);

    // The pending 60s interval must be cut short: only yields, no advance.
    for _ in 0..100 {
        if ntp.query_count() == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(ntp.query_count(), 2);

    service.stop().await;
}

type NtpReply = tokio::sync::oneshot::Sender<io::Result<NtpQueryResult>>;
struct PendingNtp(tokio::sync::mpsc::UnboundedSender<(String, NtpReply)>);

#[async_trait]
impl NtpClient for PendingNtp {
    async fn query(&self, servers: &[String], _: StdDuration, _: u8) -> io::Result<NtpQueryResult> {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.0.send((servers[0].clone(), reply)).unwrap();
        result.await.unwrap()
    }
}

#[tokio::test(start_paused = true)]
async fn changing_servers_cancels_the_old_query_and_disabling_discards_a_ready_reply() {
    let (calls, mut queries) = tokio::sync::mpsc::unbounded_channel();
    let clock = FakeClock::new(false);
    let service =
        SyncTimeService::start_with(Arc::new(PendingNtp(calls)), clock.clone(), test_config());
    let (first, old_reply) =
        tokio::time::timeout(StdDuration::from_secs(1), queries.recv()).await.unwrap().unwrap();
    assert_eq!(first, test_config().servers[0]);
    service.update_config(test_config());
    settle().await;
    assert!(!old_reply.is_closed());
    assert!(queries.try_recv().is_err());

    let mut config = test_config();
    config.servers = vec!["new.pool".into()];
    service.update_config(config);
    let (second, new_reply) =
        tokio::time::timeout(StdDuration::from_secs(1), queries.recv()).await.unwrap().unwrap();
    assert!(old_reply.is_closed());
    assert_eq!(second, "new.pool");

    // Both the reply and config change are ready at the worker's next poll.
    service.update_config(disabled_config());
    new_reply.send(ntp_ok(1.0)).unwrap();
    settle().await;
    assert_eq!(service.status().sync_stage, TimeSyncStage::Disabled);
    assert_eq!(clock.set_calls(), 0);
    assert!(queries.try_recv().is_err());
    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn identical_config_preserves_failure_backoff() {
    let ntp = FakeNtpClient::new(vec![ntp_err(), ntp_ok(1.0)]);
    let service = start_service(ntp.clone(), FakeClock::new(false));
    run_until(|| service.status().last_action == TimeSyncAction::FallbackSystem).await;
    service.update_config(test_config());
    tokio::time::advance(StdDuration::from_secs(1)).await;
    settle().await;
    assert_eq!(ntp.query_count(), 1);
    run_until(|| service.status().last_success_at.is_some()).await;
    assert_eq!(ntp.query_count(), 2);
    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stop_cancels_and_no_further_queries_happen() {
    let ntp = FakeNtpClient::new(vec![ntp_ok(5.0)]);
    let clock = FakeClock::new(false);
    let service = start_service(ntp.clone(), clock.clone());

    run_until(|| service.status().last_action == TimeSyncAction::InitialStep).await;
    service.stop().await;

    service.update_config(test_config());
    tokio::time::advance(StdDuration::from_secs(600)).await;
    settle().await;
    assert_eq!(ntp.query_count(), 1);
    assert_eq!(service.status().last_action, TimeSyncAction::InitialStep);

    // Stopping again is a no-op.
    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn sync_now_disabled_returns_error() {
    let ntp = FakeNtpClient::new(vec![]);
    let clock = FakeClock::new(false);
    let service = SyncTimeService::start_with(ntp.clone(), clock.clone(), disabled_config());

    assert!(matches!(service.sync_now(), Err(TimeSyncError::SyncDisabled)));

    service.update_config(test_config());
    assert!(service.sync_now().is_ok());

    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn sync_now_triggers_immediate_query() {
    let ntp = FakeNtpClient::new(vec![ntp_ok(5.0), ntp_ok(3.0)]);
    let clock = FakeClock::new(false);
    let service = start_service(ntp.clone(), clock.clone());

    run_until(|| ntp.query_count() == 1).await;

    // Manual trigger skips the 60s interval; only yields, no advance.
    service.sync_now().unwrap();
    for _ in 0..100 {
        if ntp.query_count() == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(ntp.query_count(), 2);

    // Second success: offset below threshold -> refresh.
    run_until(|| service.status().last_success_at.is_some()).await;
    let status = service.status();
    assert_eq!(status.last_action, TimeSyncAction::PeriodicRefresh);
    assert_eq!(status.sync_stage, TimeSyncStage::Steady);

    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn sync_now_clears_failure_backoff() {
    let ntp = FakeNtpClient::new(vec![ntp_err(), ntp_ok(4.0)]);
    let clock = FakeClock::new(false);
    let service = start_service(ntp.clone(), clock.clone());

    run_until(|| service.status().last_action == TimeSyncAction::FallbackSystem).await;

    service.sync_now().unwrap();
    run_until(|| service.status().last_success_at.is_some()).await;
    assert_eq!(ntp.query_count(), 2);
    assert_eq!(service.status().last_action, TimeSyncAction::InitialStep);

    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn direct_start_normalizes_zero_runtime_before_querying() {
    let ntp = FakeNtpClient::new(vec![ntp_ok(12.5)]);
    let config = TimeRuntimeConfig {
        sync_interval_secs: 0,
        timeout_secs: 0,
        samples_per_server: 0,
        ..test_config()
    };
    let service = SyncTimeService::start_with(ntp.clone(), FakeClock::new(false), config);
    // FakeNtpClient also asserts that timeout and samples are positive.
    run_until(|| service.status().last_action == TimeSyncAction::InitialStep).await;
    assert_eq!(service.inner.config_tx.borrow().sync_interval_secs, 1);
    run_until(|| service.status().next_attempt_in_secs == Some(1)).await;
    service.stop().await;
}

#[tokio::test(start_paused = true)]
async fn direct_update_normalizes_zero_runtime_before_reenabling() {
    let ntp = FakeNtpClient::new(vec![ntp_ok(12.5)]);
    let service =
        SyncTimeService::start_with(ntp.clone(), FakeClock::new(false), disabled_config());
    service.update_config(TimeRuntimeConfig {
        sync_interval_secs: 0,
        timeout_secs: 0,
        samples_per_server: 0,
        ..test_config()
    });
    run_until(|| service.status().last_action == TimeSyncAction::InitialStep).await;
    assert_eq!(service.inner.config_tx.borrow().sync_interval_secs, 1);
    run_until(|| service.status().next_attempt_in_secs == Some(1)).await;
    service.stop().await;
}

async fn wait_for_status(service: &SyncTimeService, ready: impl Fn(&TimeSyncStatus) -> bool) {
    tokio::time::timeout(StdDuration::from_secs(3), async {
        while !ready(&service.status()) {
            tokio::time::sleep(StdDuration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("unexpected status: {:?}", service.status()));
}

async fn query_server(port: u16, host: &str, version: u8) -> [u8; 48] {
    use tokio::net::UdpSocket;
    let addr = std::net::SocketAddr::new(host.parse().unwrap(), port);
    let local = if addr.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" };
    let socket = UdpSocket::bind(local).await.unwrap();
    let mut request = [0u8; 48];
    request[2] = 6;
    request[40..48].copy_from_slice(b"origtime");
    // Neither a server reply nor malformed datagrams should produce a response.
    request[0] = 0x24;
    socket.send_to(&request, addr).await.unwrap();
    request[0] = (version << 3) | 3;
    socket.send_to(&request[..47], addr).await.unwrap();
    let mut extended = [0u8; 49];
    extended[..48].copy_from_slice(&request);
    socket.send_to(&extended, addr).await.unwrap();
    request[40..48].copy_from_slice(b"accepted");
    socket.send_to(&request, addr).await.unwrap();

    let mut reply = [0u8; 48];
    let (len, from) = tokio::time::timeout(StdDuration::from_secs(2), socket.recv_from(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, addr);
    assert_eq!(len, 48);
    assert_eq!(reply[0] & 0x3f, (version << 3) | 4);
    assert_eq!(reply[2], 6);
    assert_eq!(&reply[24..32], b"accepted");
    assert_ne!(reply[32..40], [0; 8]);
    assert_ne!(reply[40..48], [0; 8]);
    reply
}

fn ipv6_loopback() -> Option<std::net::UdpSocket> {
    match std::net::UdpSocket::bind("[::1]:0") {
        Ok(socket) => Some(socket),
        Err(err)
            if matches!(err.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)) =>
        {
            None
        }
        Err(err) => panic!("cannot bind IPv6 loopback: {err}"),
    }
}

#[tokio::test]
async fn ipv6_port_conflict_does_not_start_a_partial_listener() {
    let Some(occupied) = ipv6_loopback() else { return };
    let port = occupied.local_addr().unwrap().port();
    let config = TimeRuntimeConfig { server_enabled: true, ..test_config() };
    let service = SyncTimeService::start_on_port(
        FakeNtpClient::new(vec![ntp_ok(1.0)]),
        FakeClock::new(false),
        config,
        port,
    );
    wait_for_status(&service, |s| s.server_error.is_some() && s.last_success_at.is_some()).await;
    assert!(!service.status().server_running);
    // The successful IPv4 bind must have been rolled back.
    drop(std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap());
    service.stop().await;
}

#[tokio::test]
async fn listener_conflict_is_isolated_and_toggles_do_not_resync() {
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port();
    let ntp = FakeNtpClient::new(vec![ntp_ok(1.0), ntp_ok(2.0)]);
    let mut config = TimeRuntimeConfig { server_enabled: true, ..disabled_config() };
    let service =
        SyncTimeService::start_on_port(ntp.clone(), FakeClock::new(false), config.clone(), port);
    wait_for_status(&service, |s| s.sync_stage == TimeSyncStage::Disabled).await;
    assert!(!service.status().server_running);
    assert!(service.status().server_error.is_none());
    assert_eq!(ntp.query_count(), 0);

    config.enabled = true;
    service.update_config(config.clone());
    wait_for_status(&service, |s| s.server_error.is_some() && s.last_success_at.is_some()).await;
    assert!(!service.status().server_running);
    assert!(service.status().last_error.is_none());
    drop(occupied);
    config.server_enabled = false;
    service.update_config(config.clone());
    wait_for_status(&service, |s| s.server_error.is_none()).await;
    config.server_enabled = true;
    service.update_config(config.clone());
    wait_for_status(&service, |s| s.server_running).await;
    let reply = query_server(port, "127.0.0.2", 3).await;
    assert_eq!(reply[0] >> 6, 0);
    assert_eq!(reply[1], 3);
    assert_eq!(&reply[12..16], &[192, 0, 2, 1]);
    assert_ne!(reply[16..24], [0; 8]);
    assert_eq!(ntp.query_count(), 1);

    config.enabled = false;
    service.update_config(config.clone());
    wait_for_status(&service, |s| !s.server_running && s.sync_stage == TimeSyncStage::Disabled)
        .await;
    drop(std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap());
    config.enabled = true;
    service.update_config(config);
    wait_for_status(&service, |s| s.server_running && s.current_source == TimeSyncSource::Ntp)
        .await;
    assert_eq!(query_server(port, "127.0.0.1", 4).await[1], 3);
    if ipv6_loopback().is_some() {
        assert_eq!(query_server(port, "::1", 4).await[1], 3);
    }
    service.stop().await;
    assert!(!service.status().server_running);
    drop(std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap());
}

async fn assert_server_silent(port: u16) {
    for host in ["127.0.0.1", "[::1]"] {
        if host == "[::1]" && ipv6_loopback().is_none() {
            continue;
        }
        let servers = [format!("{host}:{port}")];
        let err = UdpNtpClient.query(&servers, StdDuration::from_millis(100), 1).await.unwrap_err();
        // Even an unsynchronized reply would yield InvalidData instead of a timeout.
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}

#[tokio::test]
async fn listener_stays_silent_until_synced_and_resumes_after_failures() {
    let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (calls, mut queries) = tokio::sync::mpsc::unbounded_channel();
    let config = TimeRuntimeConfig { server_enabled: true, ..test_config() };
    let clock = FakeClock::new(false);
    let service =
        SyncTimeService::start_on_port(Arc::new(PendingNtp(calls)), clock.clone(), config, port);
    let next_query =
        async |queries: &mut tokio::sync::mpsc::UnboundedReceiver<(String, NtpReply)>| {
            tokio::time::timeout(StdDuration::from_secs(2), queries.recv())
                .await
                .unwrap()
                .unwrap()
                .1
        };

    let first = next_query(&mut queries).await;
    wait_for_status(&service, |s| s.server_running).await;
    assert_server_silent(port).await;
    first.send(ntp_ok(1.0)).unwrap();
    wait_for_status(&service, |s| s.current_source == TimeSyncSource::Ntp).await;
    let servers = [format!("127.0.0.1:{port}")];
    let sample = UdpNtpClient.query(&servers, StdDuration::from_secs(2), 1).await.unwrap();
    assert_eq!(sample.stratum, 3);
    assert!(sample.offset_ms.abs() < 1000.0);

    for (fail_set, action) in
        [(false, TimeSyncAction::FallbackSystem), (true, TimeSyncAction::NtpSetFailed)]
    {
        clock.set_fail(fail_set);
        service.sync_now().unwrap();
        next_query(&mut queries)
            .await
            .send(if fail_set { ntp_ok(2.0) } else { ntp_err() })
            .unwrap();
        wait_for_status(&service, |s| s.server_running && s.last_action == action).await;
        assert_server_silent(port).await;

        clock.set_fail(false);
        service.sync_now().unwrap();
        next_query(&mut queries).await.send(ntp_ok(3.0)).unwrap();
        wait_for_status(&service, |s| s.current_source == TimeSyncSource::Ntp).await;
        assert_eq!(query_server(port, "127.0.0.1", 3).await[1], 3);
        if ipv6_loopback().is_some() {
            assert_eq!(query_server(port, "::1", 4).await[1], 3);
        }
    }
    service.stop().await;
}
