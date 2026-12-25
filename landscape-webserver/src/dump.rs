use std::time::Duration;

use axum::{
    Router,
    extract::{
        Path,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code},
    },
    response::IntoResponse,
    routing::get,
};
use futures::{Sink, SinkExt, Stream, StreamExt};
use landscape::dump::{create_read_only_dump, eth::EthFram};
use landscape_common::concurrency::{spawn_task, task_label};
use tokio::{
    sync::mpsc,
    time::{Instant, timeout},
};

const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const SERIALIZE_WARN_INTERVAL: Duration = Duration::from_secs(30);

pub fn get_tump_router() -> Router {
    Router::new().route("/dump/{iface_name}", get(ws_handler))
}

async fn ws_handler(ws: WebSocketUpgrade, Path(iface_name): Path<String>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, iface_name))
}

async fn handle_socket(mut socket: WebSocket, iface_name: String) {
    if !send_frame(&mut socket, Message::Ping(vec![1, 2, 3].into()), WRITE_TIMEOUT).await {
        return;
    }

    let packets = create_read_only_dump(&iface_name);
    let (outgoing, incoming) = socket.split();
    spawn_task(
        task_label::task::WS_DUMP_SESSION,
        run_dump(incoming, outgoing, packets, WRITE_TIMEOUT),
    );
}

async fn send_frame(
    outgoing: &mut (impl Sink<Message> + Unpin),
    frame: Message,
    write_timeout: Duration,
) -> bool {
    matches!(timeout(write_timeout, outgoing.send(frame)).await, Ok(Ok(())))
}

async fn run_dump(
    mut incoming: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
    mut outgoing: impl Sink<Message> + Unpin,
    mut packets: mpsc::Receiver<Box<EthFram>>,
    write_timeout: Duration,
) {
    let read = async {
        while let Some(Ok(message)) = incoming.next().await {
            if matches!(message, Message::Close(_)) {
                return true;
            }
        }
        false
    };
    let write = async {
        let mut next_warning = Instant::now();
        while let Some(packet) = packets.recv().await {
            let data = match serde_json::to_string(&packet) {
                Ok(data) => data,
                Err(error) => {
                    let now = Instant::now();
                    if now >= next_warning {
                        tracing::warn!(%error, "skipping unserializable captured packet");
                        next_warning = now + SERIALIZE_WARN_INTERVAL;
                    }
                    continue;
                }
            };
            if !send_frame(&mut outgoing, Message::Text(data.into()), write_timeout).await {
                return;
            }
        }
        let goodbye =
            Message::Close(Some(CloseFrame { code: close_code::NORMAL, reason: "Goodbye".into() }));
        send_frame(&mut outgoing, goodbye, write_timeout).await;
    };

    tokio::select! {
        peer_closed = read => {
            // Release RX before flushing the reply already queued by tungstenite.
            drop(packets);
            if peer_closed {
                let _ = timeout(write_timeout, outgoing.close()).await;
            }
        }
        _ = write => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{FutureExt, channel, sink, stream};
    use landscape::dump::{DataLinkReceiver, capture_packets};
    use std::{io, task::Poll, thread};

    const DEADLINE: Duration = Duration::from_secs(1);
    const TEST_WRITE_TIMEOUT: Duration = Duration::from_millis(20);

    #[tokio::test]
    async fn eof_close_and_receive_error_stop_capture_without_polling_again() {
        for end in [None, Some(Ok(Message::Close(None))), Some(Err(axum::Error::new("read")))] {
            let expect_reply = matches!(end, Some(Ok(Message::Close(_))));
            let mut event = Some(end);
            let incoming =
                stream::poll_fn(|_| Poll::Ready(event.take().expect("polled after end")));
            let (packet_tx, packets) = mpsc::channel(1);
            let (mut outgoing, _peer) = channel::mpsc::unbounded();
            timeout(DEADLINE, run_dump(incoming, &mut outgoing, packets, TEST_WRITE_TIMEOUT))
                .await
                .unwrap();
            assert!(packet_tx.is_closed());
            // Borrow the sink so dropping the session alone cannot satisfy this assertion.
            assert_eq!(outgoing.is_closed(), expect_reply);
        }
    }

    #[tokio::test]
    async fn send_failure_stops_capture() {
        let (outgoing, receiver) = channel::mpsc::unbounded();
        drop(receiver);
        let (packet_tx, packets) = mpsc::channel(1);
        packet_tx.send(Box::new(EthFram::new(&[0; 64], None))).await.unwrap();
        timeout(DEADLINE, run_dump(stream::pending(), outgoing, packets, TEST_WRITE_TIMEOUT))
            .await
            .unwrap();
        assert!(packet_tx.is_closed());
    }

    #[tokio::test]
    async fn peer_neither_reading_nor_closing_times_out_and_stops_rx() {
        struct BusyLink;
        impl DataLinkReceiver for BusyLink {
            fn next(&mut self) -> io::Result<&[u8]> {
                thread::yield_now();
                Ok(&[42; 64])
            }
        }

        let (packet_tx, packets) = mpsc::channel(1);
        let (done, finished) = channel::oneshot::channel();
        let worker = thread::spawn(move || {
            done.send(capture_packets(&mut BusyLink, None, packet_tx, None)).unwrap();
        });
        // The first frame stays queued and its flush cannot finish until the peer reads.
        let (outgoing, mut peer) = channel::mpsc::channel(0);
        let session =
            tokio::spawn(run_dump(stream::pending(), outgoing, packets, TEST_WRITE_TIMEOUT));
        timeout(DEADLINE, async {
            session.await.unwrap();
            finished.await.unwrap().unwrap();
        })
        .await
        .unwrap();
        worker.join().unwrap();
        assert!(matches!(peer.try_recv(), Ok(Message::Text(_))));
    }

    #[tokio::test]
    async fn close_interrupts_a_pending_send_and_releases_rx_before_bounded_flush() {
        let (started, sending) = channel::oneshot::channel();
        let outgoing = sink::unfold(started, |started, _: Message| {
            started.send(()).unwrap();
            std::future::pending::<Result<_, ()>>()
        });
        let incoming = stream::once(sending.map(|_| Ok(Message::Close(None))));
        let (packet_tx, packets) = mpsc::channel(1);
        packet_tx.send(Box::new(EthFram::new(&[0; 64], None))).await.unwrap();
        let session = run_dump(incoming, outgoing, packets, TEST_WRITE_TIMEOUT);
        tokio::pin!(session);
        // The first poll starts the send. By the second poll Close has interrupted it,
        // and the same stalled sink is still pending in poll_close.
        assert!(futures::poll!(&mut session).is_pending());
        assert!(futures::poll!(&mut session).is_pending());
        assert!(packet_tx.is_closed());
        timeout(DEADLINE, session).await.unwrap();
    }

    #[tokio::test]
    async fn unknown_dhcp_option_skips_only_the_unserializable_frame() {
        // Ethernet / IPv4 / UDP followed by a DHCP header, cookie and private option 224.
        let mut bytes = [0; 14 + 20 + 8 + 240 + 4];
        bytes[12..15].copy_from_slice(&[0x08, 0x00, 0x45]);
        bytes[14 + 9] = 17;
        let dhcp = &mut bytes[14 + 20 + 8..];
        dhcp[..3].copy_from_slice(&[1, 1, 6]);
        dhcp[236..].copy_from_slice(&[0x63, 0x82, 0x53, 0x63, 224, 1, 42, 255]);
        let bad = EthFram::new(&bytes, None);
        assert!(serde_json::to_string(&bad).is_err());
        let good = EthFram::new(&[42; 64], None);
        let expected = serde_json::to_string(&good).unwrap();
        let (packet_tx, packets) = mpsc::channel(2);
        packet_tx.try_send(Box::new(bad)).unwrap();
        packet_tx.try_send(Box::new(good)).unwrap();
        let (outgoing, mut peer) = channel::mpsc::unbounded();
        let session =
            tokio::spawn(run_dump(stream::pending(), outgoing, packets, TEST_WRITE_TIMEOUT));
        let Some(Message::Text(text)) = timeout(DEADLINE, peer.next()).await.unwrap() else {
            panic!("expected the next valid frame");
        };
        assert_eq!(text.as_str(), expected);
        assert!(!packet_tx.is_closed());
        drop(packet_tx);
        timeout(DEADLINE, session).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn compact_json_preserves_frame_and_capture_end_closes_socket() {
        let (outgoing, mut receiver) = channel::mpsc::unbounded();
        let (packet_tx, packets) = mpsc::channel(1);
        let frame = EthFram::new(&[42; 64], None);
        let pretty = serde_json::to_string_pretty(&frame).unwrap();
        packet_tx.send(Box::new(frame)).await.unwrap();
        drop(packet_tx);

        timeout(DEADLINE, run_dump(stream::pending(), outgoing, packets, TEST_WRITE_TIMEOUT))
            .await
            .unwrap();
        let Some(Message::Text(text)) = receiver.next().await else { panic!("expected a frame") };
        assert!(text.len() < pretty.len());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            serde_json::from_str::<serde_json::Value>(&pretty).unwrap()
        );
        assert!(matches!(receiver.next().await, Some(Message::Close(_))));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "manual per-frame CPU and byte comparison"]
    fn frame_formatting_cost() {
        use std::hint::black_box;

        // Linux reports on-CPU time in nanoseconds. Exclude terminal and socket I/O.
        fn cpu_ns() -> u64 {
            std::fs::read_to_string("/proc/thread-self/schedstat")
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .parse()
                .unwrap()
        }

        const SAMPLES: u64 = 25_000;
        let bytes: Vec<u8> = (0..=255).cycle().take(1514).collect();
        let frame = EthFram::new(&bytes, None);
        for pretty in [true, false] {
            let mut log_bytes = 0;
            let mut json_bytes = 0;
            let start = cpu_ns();
            for _ in 0..SAMPLES {
                let text = if pretty {
                    let log = format!(
                        "loop 1\ncatch data stard ==>\ncatch data: {bytes:?}\ncatch data end <==\n"
                    );
                    log_bytes = black_box(log).len();
                    serde_json::to_string_pretty(black_box(&frame))
                } else {
                    serde_json::to_string(black_box(&frame))
                };
                json_bytes = black_box(text.unwrap()).len();
            }
            let ns = (cpu_ns() - start) / SAMPLES;
            eprintln!("pretty={pretty}: {ns} ns/frame, stdout={log_bytes} B, JSON={json_bytes} B");
        }
    }
}
