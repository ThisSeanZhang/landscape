//! Plain DNS over TCP (RFC 7766 framing) for one flow.
//!
//! Each flow owns one TCP listening socket bound to the same port as its UDP
//! socket. The per-flow reuseport dispatcher selects the listener before the
//! handshake completes, so every accepted connection already belongs to this
//! flow and is served by the same [`DnsRequestHandler`], cache and upstream
//! policy as UDP queries.

use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, FuturesUnordered, StreamExt};
use hickory_proto::op::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use landscape_common::concurrency::task_label;

use crate::listener::wire::{self, DnsRequest, MAX_EDNS_PAYLOAD};
use crate::listener::{is_unrecoverable_socket_error, spawn_tracked};
use crate::server::handler::DnsRequestHandler;

/// With no outstanding jobs, a complete query frame must arrive within this
/// window. RFC 7766 §6.2.3 suggests "a few seconds".
pub(crate) const DNS_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Total time to write and flush one frame, starting when it owns the writer.
const DNS_TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// The DNS/TCP length prefix is 16 bits, so a message cannot exceed 64 KiB.
pub(crate) const DNS_TCP_MAX_MESSAGE_SIZE: usize = u16::MAX as usize;

/// Per-flow cap on concurrently served DNS/TCP connections.
const MAX_IN_FLIGHT_CONNECTIONS: usize = 256;

/// Each connection can serve one query even when other connections have
/// borrowed every extra slot. At most 512 jobs per flow can run at once,
/// plus one decoded but unstarted request per congested connection.
const MAX_SHARED_PIPELINED_QUERIES: usize = 256;

/// Per-connection window, including replies waiting to be written.
const MAX_PIPELINED_QUERIES: usize = 16;

pub(crate) fn spawn_tcp_listener(
    flow_id: u32,
    listener: TcpListener,
    handler: DnsRequestHandler,
    token: CancellationToken,
    tracker: TaskTracker,
) {
    let serve_tracker = tracker.clone();
    spawn_tracked(&tracker, task_label::task::DNS_LISTENER_SERVE, async move {
        serve(flow_id, listener, handler, token, serve_tracker).await;
    });
}

async fn serve(
    flow_id: u32,
    listener: TcpListener,
    handler: DnsRequestHandler,
    token: CancellationToken,
    tracker: TaskTracker,
) {
    let connections = Arc::new(Semaphore::new(MAX_IN_FLIGHT_CONNECTIONS));
    let shared = Arc::new(Semaphore::new(MAX_SHARED_PIPELINED_QUERIES));

    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = token.cancelled() => break,
        };

        let (stream, src) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                tracing::debug!("[flow: {flow_id}]: dns/tcp accept error: {e}");
                if is_unrecoverable_socket_error(&e) {
                    token.cancel();
                    break;
                }
                continue;
            }
        };

        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            tracing::trace!("[flow: {flow_id}]: dns/tcp connection overflow, drop {src}");
            continue;
        };

        let handler = handler.clone();
        let token = token.clone();
        let shared = shared.clone();
        spawn_tracked(&tracker, task_label::task::DNS_TCP_CONNECTION, async move {
            let _permit = permit;
            let result =
                handle_connection_with(flow_id, stream, src, token, shared, async move |request| {
                    handler.handle(request).await
                })
                .await;
            if let Err(e) = result {
                tracing::debug!("[flow: {flow_id}]: dns/tcp connection from {src} failed: {e}");
            }
        });
    }

    tracing::info!("[flow: {flow_id}]: dns/tcp listener down");
}

enum Work {
    Query(DnsRequest),
    Reply(Message),
}

/// Keep polling all lookups while one response is blocked on TCP. Clients
/// match out-of-order responses by ID (RFC 7766 §6.2.1.1, §7). Each job
/// occupies its slot through the last byte of its own frame.
/// Invalid framing or a fatal protocol error closes the connection and
/// discards outstanding queries.
async fn handle_connection_with<S>(
    flow_id: u32,
    stream: S,
    src: SocketAddr,
    token: CancellationToken,
    shared: Arc<Semaphore>,
    resolve: impl AsyncFn(&DnsRequest) -> Message,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, writer) = tokio::io::split(stream);
    let writer = Mutex::new(writer);
    // The stream owns a partially read frame, so other select branches can
    // win without losing bytes.
    let mut frames = pin!(stream::unfold(reader, |mut reader| async {
        let frame = read_frame(&mut reader).await.transpose()?;
        Some((frame, reader))
    }));
    // Slots belong to the connection so any completion can release one,
    // even if the job that finished first used the connection's base slot.
    let mut extra_slots = Vec::new();
    let mut jobs = FuturesUnordered::new();
    let mut staged: Option<Work> = None;
    let mut reading = true;
    let mut idle = pin!(tokio::time::sleep(DNS_TCP_IDLE_TIMEOUT));

    while reading || !jobs.is_empty() || staged.is_some() {
        debug_assert_eq!(extra_slots.len(), jobs.len().saturating_sub(1));
        debug_assert!(staged.is_none() || !jobs.is_empty());
        let in_flight = jobs.len() + usize::from(staged.is_some());
        let can_read = reading && staged.is_none() && in_flight < MAX_PIPELINED_QUERIES;
        let work = tokio::select! {
            biased;
            _ = token.cancelled() => return Ok(()),
            Some(result) = jobs.next(), if !jobs.is_empty() => {
                // A failed write may have left a partial frame on the wire.
                result?;
                if let Some(work) = staged.take() {
                    // Reuse the just-freed slot, including during a half-close.
                    work
                } else {
                    extra_slots.pop();
                    if jobs.is_empty() {
                        idle.as_mut().reset(tokio::time::Instant::now() + DNS_TCP_IDLE_TIMEOUT);
                    }
                    continue;
                }
            }
            // While staged, only cancellation or a local completion can
            // interrupt this wait. Both make the extra slot unnecessary.
            // A closed semaphore leaves the local completion path active.
            Ok(slot) = async { shared.clone().acquire_owned().await }, if staged.is_some() => {
                extra_slots.push(slot);
                staged.take().expect("waiting for a slot requires staged work")
            }
            frame = frames.next(), if can_read => {
                let frame = match frame {
                    Some(Ok(frame)) => frame,
                    Some(Err(e)) => return Err(e),
                    None => {
                        // Only a clean EOF permits draining earlier queries.
                        reading = false;
                        continue;
                    }
                };
                let work = match wire::decode(&frame, src, wire::Protocol::Tcp) {
                    wire::DecodeOutcome::Request(request) => Work::Query(request),
                    wire::DecodeOutcome::Reply { message, .. } => Work::Reply(message),
                    wire::DecodeOutcome::Ignore | wire::DecodeOutcome::Malformed => {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DNS/TCP message"));
                    }
                };
                if !jobs.is_empty() {
                    // Pause reads while waiting for either a local completion
                    // or a slot returned by another connection.
                    let Ok(slot) = shared.clone().try_acquire_owned() else {
                        staged = Some(work);
                        continue;
                    };
                    extra_slots.push(slot);
                }
                work
            }
            _ = &mut idle, if in_flight == 0 => {
                tracing::debug!("[flow: {flow_id}]: dns/tcp connection from {src} idle timeout");
                return Ok(());
            }
        };
        jobs.push(resolve_and_write(work, &resolve, &writer));
    }
    Ok(())
}

async fn resolve_and_write<W: AsyncWrite + Unpin>(
    work: Work,
    resolve: &impl AsyncFn(&DnsRequest) -> Message,
    writer: &Mutex<W>,
) -> io::Result<()> {
    // TCP responses are limited by the length prefix, not the EDNS UDP size.
    let payload = {
        let response = match work {
            Work::Query(request) => resolve(&request).await,
            Work::Reply(message) => message,
        };
        wire::encode_response(&response, MAX_EDNS_PAYLOAD)
    };
    let mut writer = writer.lock().await;
    tokio::time::timeout(DNS_TCP_WRITE_TIMEOUT, write_frame(&mut *writer, &payload))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS/TCP write timeout"))?
}

/// Read one length-prefixed DNS message. `Ok(None)` means the peer closed
/// cleanly between messages; a zero-length or truncated frame is an error.
async fn read_frame<S>(stream: &mut S) -> io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    let mut len_bytes = [0u8; 2];
    let n = stream.read(&mut len_bytes).await?;
    if n == 0 {
        return Ok(None);
    }
    if n < len_bytes.len() {
        stream.read_exact(&mut len_bytes[n..]).await?;
    }

    let len = usize::from(u16::from_be_bytes(len_bytes));
    if len == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "zero-length DNS/TCP frame"));
    }

    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

/// Write one length-prefixed DNS message (2-byte big-endian length).
async fn write_frame<S>(stream: &mut S, payload: &[u8]) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    if payload.len() > DNS_TCP_MAX_MESSAGE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS/TCP response exceeds the 16-bit length prefix",
        ));
    }

    // Offer both slices in one vectored write so a tiny prefix doesn't
    // leave the payload waiting for a delayed ACK.
    let prefix = (payload.len() as u16).to_be_bytes();
    let mut frame = bytes::Buf::chain(prefix.as_slice(), payload);
    stream.write_all_buf(&mut frame).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::net::{IpAddr, Ipv4Addr};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use futures_util::poll;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
    use tokio::io::{ReadBuf, duplex};
    use tokio::net::TcpStream;
    use tokio::sync::Notify;
    use tokio::time::{advance, timeout};

    use crate::server::handler::tests::{redirect_test_handler, redirect_test_handler_with_addrs};

    use super::*;

    const TEST_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const SRC: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53000);

    async fn spawn_test_listener() -> (SocketAddr, CancellationToken, TaskTracker) {
        let handler = redirect_test_handler("www.example.com.", TEST_ADDR, 60);
        spawn_test_listener_with_handler(handler).await
    }

    async fn spawn_test_listener_with_handler(
        handler: DnsRequestHandler,
    ) -> (SocketAddr, CancellationToken, TaskTracker) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = CancellationToken::new();
        let tracker = TaskTracker::new();
        spawn_tcp_listener(1, listener, handler, token.clone(), tracker.clone());
        (addr, token, tracker)
    }

    async fn stop(token: CancellationToken, tracker: TaskTracker) {
        token.cancel();
        tracker.close();
        tokio::time::timeout(Duration::from_secs(5), tracker.wait()).await.unwrap();
    }

    fn query_bytes(id: u16) -> Vec<u8> {
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(Name::from_ascii("www.example.com.").unwrap(), RecordType::A));
        query.to_vec().unwrap()
    }

    fn answer(request: &DnsRequest) -> Message {
        wire::build_response(request, ResponseCode::NoError, vec![])
    }

    fn large_answer(request: &DnsRequest) -> Message {
        let records = (1..=80)
            .map(|i| {
                Record::from_rdata(
                    request.name.clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, i))),
                )
            })
            .collect();
        wire::build_response(request, ResponseCode::NoError, records)
    }

    async fn send_message(stream: &mut TcpStream, payload: &[u8]) {
        stream.write_all(&(payload.len() as u16).to_be_bytes()).await.unwrap();
        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn recv_message(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
        let mut len_bytes = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_bytes))
            .await
            .expect("length prefix within timeout")
            .expect("read length prefix");
        let len = usize::from(u16::from_be_bytes(len_bytes));
        let mut payload = vec![0u8; len];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut payload))
            .await
            .expect("response body within timeout")
            .expect("read response body");
        payload
    }

    async fn recv_response(stream: &mut (impl AsyncRead + Unpin)) -> Message {
        Message::from_vec(&recv_message(stream).await).unwrap()
    }

    async fn expect_server_close(stream: &mut TcpStream) {
        let mut buf = [0u8; 1];
        let result = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .expect("server closes the connection");
        assert!(matches!(result, Ok(0) | Err(_)), "expected EOF or reset, got {result:?}");
    }

    #[tokio::test]
    async fn answers_query_end_to_end() {
        let (addr, token, tracker) = spawn_test_listener().await;
        let mut stream = TcpStream::connect(addr).await.unwrap();

        send_message(&mut stream, &query_bytes(0x1234)).await;
        let response = Message::from_vec(&recv_message(&mut stream).await).unwrap();

        assert_eq!(response.id, 0x1234);
        assert_eq!(response.message_type, MessageType::Response);
        assert_eq!(response.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert!(matches!(
            &response.answers[0].data,
            RData::A(A(ip)) if *ip == Ipv4Addr::new(192, 0, 2, 1)
        ));

        stop(token, tracker).await;
    }

    /// One connection serves several queries in turn.
    #[tokio::test]
    async fn serves_multiple_queries_on_one_connection() {
        let (addr, token, tracker) = spawn_test_listener().await;
        let mut stream = TcpStream::connect(addr).await.unwrap();

        for id in [0x0001u16, 0x0002, 0x0003] {
            send_message(&mut stream, &query_bytes(id)).await;
            let response = Message::from_vec(&recv_message(&mut stream).await).unwrap();
            assert_eq!(response.id, id);
            assert_eq!(response.answers.len(), 1);
        }

        stop(token, tracker).await;
    }

    /// Two queries written before reading any response are both answered.
    #[tokio::test]
    async fn answers_every_pipelined_query() {
        let (addr, token, tracker) = spawn_test_listener().await;
        let mut stream = TcpStream::connect(addr).await.unwrap();

        send_message(&mut stream, &query_bytes(0x0011)).await;
        send_message(&mut stream, &query_bytes(0x0022)).await;

        let first = Message::from_vec(&recv_message(&mut stream).await).unwrap();
        let second = Message::from_vec(&recv_message(&mut stream).await).unwrap();
        let mut ids = [first.id, second.id];
        ids.sort();
        assert_eq!(ids, [0x0011, 0x0022]);

        stop(token, tracker).await;
    }

    #[tokio::test(start_paused = true)]
    async fn pipelined_queries_survive_half_close() {
        let (mut client, server) = duplex(256);
        let release = Notify::new();
        let shared = Arc::new(Semaphore::new(1));
        let mut serve = pin!(handle_connection_with(
            1,
            server,
            SRC,
            CancellationToken::new(),
            shared.clone(),
            async |request| {
                if request.id == 1 {
                    release.notified().await;
                }
                answer(request)
            }
        ));
        for id in [1, 2] {
            write_frame(&mut client, &query_bytes(id)).await.unwrap();
        }
        assert!(poll!(&mut serve).is_pending());
        assert_eq!(recv_response(&mut client).await.id, 2);
        assert_eq!(shared.available_permits(), 1);
        client.shutdown().await.unwrap();
        assert!(poll!(&mut serve).is_pending());
        advance(DNS_TCP_IDLE_TIMEOUT * 2).await;
        assert!(poll!(&mut serve).is_pending());
        release.notify_one();
        timeout(Duration::from_secs(1), serve).await.unwrap().unwrap();
        assert_eq!(recv_response(&mut client).await.id, 1);
        assert!(read_frame(&mut client).await.unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_write_keeps_other_queries_running() {
        let (mut client, server) = duplex(128);
        for id in [1, 2] {
            write_frame(&mut client, &query_bytes(id)).await.unwrap();
        }
        // A zero-question query generates a direct FORMERR behind the large frame.
        let invalid = Message::new(3, MessageType::Query, OpCode::Query);
        write_frame(&mut client, &invalid.to_vec().unwrap()).await.unwrap();
        client.shutdown().await.unwrap();

        let shared = Arc::new(Semaphore::new(2));
        let finished = Cell::new(false);
        let mut serve = pin!(handle_connection_with(
            1,
            server,
            SRC,
            CancellationToken::new(),
            shared.clone(),
            async |request| {
                if request.id == 2 {
                    return large_answer(request);
                }
                assert_eq!(request.id, 1);
                tokio::time::sleep(Duration::from_secs(1)).await;
                finished.set(true);
                answer(request)
            }
        ));
        assert!(poll!(&mut serve).is_pending());
        let len = timeout(Duration::from_secs(1), client.read_u16()).await.unwrap().unwrap();
        assert!(len > 128);
        assert!(!finished.get());
        advance(Duration::from_secs(1)).await;
        assert!(poll!(&mut serve).is_pending());
        assert!(finished.get(), "lookup must finish before the client drains the large frame");
        assert_eq!(shared.available_permits(), 0);

        let (result, ()) = tokio::join!(serve, async {
            let mut body = vec![0; usize::from(len)];
            client.read_exact(&mut body).await.unwrap();
            assert_eq!(Message::from_vec(&body).unwrap().id, 2);
            let error = recv_response(&mut client).await;
            assert_eq!((error.id, error.response_code), (3, ResponseCode::FormErr));
            assert_eq!(recv_response(&mut client).await.id, 1);
        });
        result.unwrap();
        assert_eq!(shared.available_permits(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_write_is_bounded_and_cancellable() {
        enum Stop {
            Cancel,
            Disconnect,
            Timeout,
        }
        for stop in [Stop::Cancel, Stop::Disconnect, Stop::Timeout] {
            let (mut client, server) = duplex(128);
            for id in 1..=3 {
                write_frame(&mut client, &query_bytes(id)).await.unwrap();
            }
            // One blocked write, one waiting for the writer and one staged.
            let token = CancellationToken::new();
            let shared = Arc::new(Semaphore::new(1));
            let started = Cell::new(0);
            let mut serve = pin!(handle_connection_with(
                1,
                server,
                SRC,
                token.clone(),
                shared.clone(),
                async |request| {
                    started.set(started.get() + 1);
                    large_answer(request)
                }
            ));
            assert!(poll!(&mut serve).is_pending());
            assert!(
                timeout(Duration::from_secs(1), client.read_u16()).await.unwrap().unwrap() > 128
            );
            assert_eq!(started.get(), 2);
            assert_eq!(shared.available_permits(), 0);

            let expected = match stop {
                Stop::Cancel => {
                    token.cancel();
                    Ok(())
                }
                Stop::Disconnect => {
                    drop(client);
                    Err(io::ErrorKind::BrokenPipe)
                }
                Stop::Timeout => {
                    let tick = Duration::from_millis(1);
                    advance(DNS_TCP_WRITE_TIMEOUT - tick).await;
                    assert!(poll!(&mut serve).is_pending());
                    advance(tick).await;
                    Err(io::ErrorKind::TimedOut)
                }
            };
            assert_eq!(poll!(&mut serve).map_err(|e| e.kind()), Poll::Ready(expected));
            assert_eq!(started.get(), 2);
            assert_eq!(shared.available_permits(), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reset_discards_pending_queries() {
        struct Reset;
        impl AsyncRead for Reset {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }

        let response = Message::response(3, OpCode::Query).to_vec().unwrap();
        for (invalid, expected) in [
            (None, io::ErrorKind::ConnectionReset),
            (Some(response), io::ErrorKind::InvalidData),
            (Some(vec![0; 11]), io::ErrorKind::InvalidData),
        ] {
            let (mut client, server) = duplex(256);
            let (reader, writer) = tokio::io::split(server);
            let server = tokio::io::join(reader.chain(Reset), writer);
            for id in [1, 2] {
                write_frame(&mut client, &query_bytes(id)).await.unwrap();
            }
            let shared = Arc::new(Semaphore::new(1));
            let active = Semaphore::new(2);
            let mut serve = pin!(handle_connection_with(
                1,
                server,
                SRC,
                CancellationToken::new(),
                shared.clone(),
                async |_| {
                    let _guard = active.try_acquire().unwrap();
                    std::future::pending().await
                }
            ));
            assert!(poll!(&mut serve).is_pending());
            assert_eq!(active.available_permits(), 0);
            assert_eq!(shared.available_permits(), 0);
            if let Some(payload) = invalid {
                write_frame(&mut client, &payload).await.unwrap();
            } else {
                // End the first reader to inject a reset at a frame boundary.
                client.shutdown().await.unwrap();
            }
            let err = timeout(Duration::from_secs(1), serve).await.unwrap().unwrap_err();
            assert_eq!(err.kind(), expected);
            assert_eq!(active.available_permits(), 2);
            assert_eq!(shared.available_permits(), 1);
            assert!(read_frame(&mut client).await.unwrap().is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pipeline_window_bounds_all_unfinished_work() {
        let (mut client, server) = duplex(1024);
        let count = MAX_PIPELINED_QUERIES as u16 + 1;
        for id in 1..=count {
            write_frame(&mut client, &query_bytes(id)).await.unwrap();
        }
        client.shutdown().await.unwrap();
        let shared = Arc::new(Semaphore::new(MAX_SHARED_PIPELINED_QUERIES));
        let started = Cell::new(0);
        let mut serve = pin!(handle_connection_with(
            1,
            server,
            SRC,
            CancellationToken::new(),
            shared.clone(),
            async |request| {
                started.set(started.get() + 1);
                if request.id == 1 { large_answer(request) } else { answer(request) }
            }
        ));
        // The first response fills the socket. The next 15 are already encoded.
        assert!(poll!(&mut serve).is_pending());
        assert_eq!(started.get(), MAX_PIPELINED_QUERIES);
        assert_eq!(
            shared.available_permits(),
            MAX_SHARED_PIPELINED_QUERIES - (MAX_PIPELINED_QUERIES - 1)
        );
        let (result, mut ids) = tokio::join!(serve, async {
            let mut ids = Vec::new();
            for _ in 0..count {
                ids.push(recv_response(&mut client).await.id);
            }
            ids
        });
        result.unwrap();
        ids.sort_unstable();
        assert_eq!(ids, (1..=count).collect::<Vec<_>>());
        assert_eq!(shared.available_permits(), MAX_SHARED_PIPELINED_QUERIES);
    }

    #[tokio::test(start_paused = true)]
    async fn exhausted_shared_slots_stage_one_query_and_drain_on_fin() {
        // Exercise both serial fallback and reuse of an extra slot on completion.
        for (budget, closed) in [(0, false), (1, false), (0, true)] {
            let shared = Arc::new(Semaphore::new(budget));
            if closed {
                shared.close();
            }
            let (mut client, server) = duplex(256);
            for id in 1..=3 {
                write_frame(&mut client, &query_bytes(id)).await.unwrap();
            }
            client.shutdown().await.unwrap();
            let release = Notify::new();
            let started = Cell::new(0);
            let mut serve = pin!(handle_connection_with(
                1,
                server,
                SRC,
                CancellationToken::new(),
                shared.clone(),
                async |request| {
                    started.set(started.get() + 1);
                    release.notified().await;
                    answer(request)
                }
            ));
            for completed in 0..3 {
                assert!(poll!(&mut serve).is_pending());
                assert_eq!(started.get(), (completed + 1 + budget).min(3));
                assert_eq!(shared.available_permits(), budget.saturating_sub(2 - completed));
                release.notify_one();
            }
            timeout(Duration::from_secs(1), serve).await.unwrap().unwrap();
            for id in 1..=3 {
                assert_eq!(recv_response(&mut client).await.id, id);
            }
            assert!(read_frame(&mut client).await.unwrap().is_none());
            assert_eq!(shared.available_permits(), budget);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn staged_query_uses_a_slot_released_by_another_connection() {
        let shared = Arc::new(Semaphore::new(1));
        let (mut client_a, server_a) = duplex(256);
        let (mut client_b, server_b) = duplex(256);
        for client in [&mut client_a, &mut client_b] {
            for id in [1, 2] {
                write_frame(client, &query_bytes(id)).await.unwrap();
            }
            client.shutdown().await.unwrap();
        }

        let hold = Duration::from_millis(10);
        let mut a = pin!(handle_connection_with(
            1,
            server_a,
            SRC,
            CancellationToken::new(),
            shared.clone(),
            async |request| {
                tokio::time::sleep(hold).await;
                answer(request)
            }
        ));
        assert!(poll!(&mut a).is_pending());
        assert_eq!(shared.available_permits(), 0);

        // Run B independently so returning the permit must wake its task.
        let (started, mut ids) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(Notify::new());
        let slow = release.clone();
        let b = tokio::spawn(handle_connection_with(
            1,
            server_b,
            SRC,
            CancellationToken::new(),
            shared.clone(),
            async move |request| {
                started.send(request.id).unwrap();
                if request.id == 1 {
                    slow.notified().await;
                }
                answer(request)
            },
        ));
        let tick = Duration::from_millis(1);
        assert_eq!(timeout(tick, ids.recv()).await.unwrap(), Some(1));
        advance(hold).await;
        assert!(ids.is_empty());
        a.await.unwrap();
        assert_eq!(timeout(tick, recv_response(&mut client_b)).await.unwrap().id, 2);
        assert_eq!(ids.try_recv().unwrap(), 2);

        release.notify_one();
        timeout(tick, b).await.unwrap().unwrap().unwrap();
        assert_eq!(recv_response(&mut client_b).await.id, 1);
        assert_eq!(shared.available_permits(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn completing_a_response_preserves_a_partially_read_frame() {
        let (mut client, server) = duplex(256);
        let release = Notify::new();
        let mut serve = pin!(handle_connection_with(
            1,
            server,
            SRC,
            CancellationToken::new(),
            Arc::new(Semaphore::new(1)),
            async |request| {
                if request.id == 1 {
                    release.notified().await;
                }
                answer(request)
            }
        ));
        write_frame(&mut client, &query_bytes(1)).await.unwrap();
        let second = query_bytes(2);
        client.write_u16(second.len() as u16).await.unwrap();
        client.write_all(&second[..5]).await.unwrap();
        assert!(poll!(&mut serve).is_pending());
        release.notify_one();
        assert!(poll!(&mut serve).is_pending());
        assert_eq!(recv_response(&mut client).await.id, 1);
        client.write_all(&second[5..]).await.unwrap();
        client.shutdown().await.unwrap();
        timeout(Duration::from_secs(1), serve).await.unwrap().unwrap();
        assert_eq!(recv_response(&mut client).await.id, 2);
    }

    #[tokio::test]
    async fn answers_large_response_without_truncation() {
        let addrs: Vec<IpAddr> =
            (1..=40).map(|i| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i))).collect();
        let handler = redirect_test_handler_with_addrs("www.example.com.", addrs, 60);
        let (addr, token, tracker) = spawn_test_listener_with_handler(handler).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();

        send_message(&mut stream, &query_bytes(0x7777)).await;
        let payload = recv_message(&mut stream).await;
        assert!(payload.len() > 512, "expected a response larger than the UDP limit");
        let response = Message::from_vec(&payload).unwrap();
        assert_eq!(response.id, 0x7777);
        assert!(!response.metadata.truncation, "TCP responses must not be truncated");
        assert_eq!(response.answers.len(), 40);

        stop(token, tracker).await;
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timeout_is_a_normal_close() {
        let (mut client, server) = duplex(64);
        let mut serve = pin!(handle_connection_with(
            1,
            server,
            SRC,
            CancellationToken::new(),
            Arc::new(Semaphore::new(1)),
            async |request| answer(request)
        ));
        assert!(poll!(&mut serve).is_pending());
        advance(DNS_TCP_IDLE_TIMEOUT).await;
        assert!(matches!(poll!(&mut serve), Poll::Ready(Ok(()))));
        assert!(read_frame(&mut client).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn closes_idle_connection_after_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = CancellationToken::new();
        let tracker = TaskTracker::new();
        let handler = redirect_test_handler("www.example.com.", TEST_ADDR, 60);
        spawn_tcp_listener(1, listener, handler, token.clone(), tracker.clone());

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(
            DNS_TCP_IDLE_TIMEOUT + Duration::from_secs(3),
            stream.read(&mut buf),
        )
        .await
        .expect("idle connection must be closed by the server");
        assert!(matches!(read, Ok(0) | Err(_)));

        stop(token, tracker).await;
    }

    #[tokio::test]
    async fn closes_connection_on_zero_length_frame() {
        let (addr, token, tracker) = spawn_test_listener().await;
        let mut stream = TcpStream::connect(addr).await.unwrap();

        stream.write_all(&[0x00, 0x00]).await.unwrap();
        expect_server_close(&mut stream).await;

        stop(token, tracker).await;
    }

    #[tokio::test]
    async fn closes_connection_on_malformed_message() {
        let (addr, token, tracker) = spawn_test_listener().await;
        let mut stream = TcpStream::connect(addr).await.unwrap();

        // 11 bytes: not enough for a DNS header, so wire::decode is Malformed.
        send_message(&mut stream, &[0u8; 11]).await;
        expect_server_close(&mut stream).await;

        stop(token, tracker).await;
    }

    #[tokio::test]
    async fn read_frame_returns_none_on_clean_eof() {
        let (mut client, mut server) = duplex(64);
        client.shutdown().await.unwrap();
        assert!(read_frame(&mut server).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn read_frame_accepts_a_split_length_prefix() {
        let mut input = b"\x00".as_slice().chain(b"\x03abc".as_slice());
        assert_eq!(read_frame(&mut input).await.unwrap().unwrap(), b"abc");
    }

    #[tokio::test]
    async fn read_frame_rejects_a_truncated_length_prefix() {
        let mut input = &[0x01][..];
        let err = read_frame(&mut input).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn read_frame_rejects_zero_length_and_truncated_payloads() {
        let (mut client, mut server) = duplex(64);
        client.write_all(&[0x00, 0x00]).await.unwrap();
        assert!(read_frame(&mut server).await.is_err());

        let (mut client, mut server) = duplex(64);
        client.write_all(&[0x00, 0x10, 0x01]).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(read_frame(&mut server).await.is_err());
    }

    #[tokio::test]
    async fn write_frame_uses_big_endian_length_prefix() {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, b"abc").await.unwrap();
        assert_eq!(buffer, vec![0x00, 0x03, b'a', b'b', b'c']);
    }

    #[tokio::test]
    async fn write_frame_offers_prefix_and_payload_in_one_vectored_write() {
        struct RecordingWriter {
            calls: usize,
        }

        impl AsyncWrite for RecordingWriter {
            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                panic!("expected a vectored write")
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.calls += 1;
                assert_eq!(bufs.len(), 2);
                assert_eq!(&bufs[0][..], &[0, 3]);
                assert_eq!(&bufs[1][..], b"abc");
                Poll::Ready(Ok(bufs.iter().map(|buf| buf.len()).sum()))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut writer = RecordingWriter { calls: 0 };
        write_frame(&mut writer, b"abc").await.unwrap();
        assert_eq!(writer.calls, 1);
    }

    #[tokio::test]
    async fn write_frame_resumes_short_writes_in_the_prefix_and_payload() {
        for capacity in [1, 3] {
            let (mut reader, server) = duplex(capacity);
            let (_, mut writer) = tokio::io::split(server);
            assert!(writer.is_write_vectored());
            let mut bytes = Vec::new();
            let (write, read) = tokio::join!(
                async move { write_frame(&mut writer, b"abcdef").await },
                reader.read_to_end(&mut bytes)
            );
            write.unwrap();
            read.unwrap();
            assert_eq!(bytes, b"\x00\x06abcdef");
        }
    }

    #[tokio::test]
    async fn write_frame_rejects_oversized_payload() {
        let mut buffer = Vec::new();
        let oversized = vec![0u8; DNS_TCP_MAX_MESSAGE_SIZE + 1];
        assert!(write_frame(&mut buffer, &oversized).await.is_err());
    }
}
