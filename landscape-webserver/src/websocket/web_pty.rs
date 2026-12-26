use std::time::Duration;

use axum::{
    Extension, Router,
    extract::{
        Query, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::IntoResponse,
    routing::get,
};
use futures::{Sink, SinkExt, Stream, StreamExt};
use landscape::sys_service::web_pty::LandscapePtySession;
use landscape_common::{
    concurrency::{spawn_task, task_label},
    system::pty::{
        LandscapePtyConfig, LandscapePtySize, PtyInMessage, PtyOutMessage, SessionChannel,
    },
};
use tokio::{sync::broadcast, time::timeout};

use crate::LandscapeApp;
use crate::auth::WsAuthSession;

const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn get_web_pty_socks_paths() -> Router<LandscapeApp> {
    Router::new().route("/sessions", get(create_pty))
}

async fn create_pty(
    Extension(auth): Extension<WsAuthSession>,
    Query(param): Query<serde_json::Value>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    fn parse_u16(v: &serde_json::Value) -> u16 {
        v.as_str().and_then(|s| s.parse::<u16>().ok()).unwrap_or(0)
    }

    let rows = parse_u16(&param["rows"]);
    let cols = parse_u16(&param["cols"]);
    let pixel_width = parse_u16(&param["pixel_width"]);
    let pixel_height = parse_u16(&param["pixel_height"]);
    let shell = param["shell"].as_str().unwrap_or("bash").to_string();

    let config = LandscapePtyConfig {
        shell,
        size: LandscapePtySize { rows, cols, pixel_width, pixel_height },
    };

    let (session, channel) = match LandscapePtySession::new_with_channel(config) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("Failed to create PTY session: {e:?}");
            return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
        }
    };
    ws.on_upgrade(move |socket| async move {
        spawn_pty_socket(socket, session, channel, auth);
    })
}

pub(crate) fn spawn_pty_socket(
    socket: WebSocket,
    session: LandscapePtySession,
    channel: SessionChannel,
    auth: WsAuthSession,
) {
    let (outgoing, incoming) = socket.split();
    spawn_task(
        task_label::task::WS_PTY_SESSION,
        handle_socket(outgoing, incoming, session, channel, WRITE_TIMEOUT, auth.revoked()),
    );
}

async fn handle_socket(
    mut outgoing: impl Sink<Message> + Unpin,
    mut incoming: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
    session: LandscapePtySession,
    channel: SessionChannel,
    write_timeout: Duration,
    revoked: impl Future<Output = ()>,
) {
    let SessionChannel { mut out_events, input_events } = channel;
    let input = async {
        let mut forwarding = true;
        while let Some(Ok(msg)) = incoming.next().await {
            match msg {
                Message::Close(_) => break,
                Message::Text(text) if forwarding => {
                    let Ok(input) = serde_json::from_str::<PtyInMessage>(&text) else { continue };
                    // Bypass a stalled writer but keep the output future alive to
                    // send the remaining data and Exit before closing the socket.
                    if matches!(input, PtyInMessage::Exit) {
                        session.cancel.cancel();
                        forwarding = false;
                        continue;
                    }
                    match timeout(write_timeout, input_events.send(input)).await {
                        Ok(Ok(())) => {}
                        // The writer can exit before the reader finishes draining.
                        // Keep watching for a peer close while output is still pending.
                        Ok(Err(_)) => forwarding = false,
                        Err(_) => break,
                    }
                }
                _ => {}
            }
        }
    };
    let output = async {
        let ping = Message::Ping(vec![1, 2, 3].into());
        if !matches!(timeout(write_timeout, outgoing.send(ping)).await, Ok(Ok(()))) {
            return false;
        }
        loop {
            let msg = match out_events.recv().await {
                Ok(msg) => msg,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return false,
            };
            let Ok(data) = serde_json::to_string(&msg) else { return false };
            let send = outgoing.send(Message::Text(data.into()));
            if !matches!(timeout(write_timeout, send).await, Ok(Ok(()))) {
                return false;
            }
            if matches!(msg, PtyOutMessage::Exit { .. }) {
                return true;
            }
        }
    };
    let sent_exit = tokio::select! {
        _ = revoked => {
            session.cancel.cancel();
            false
        }
        _ = input => false,
        sent_exit = output => {
            // Closing a blocked sink would retry the same flush for another timeout.
            if !sent_exit {
                return;
            }
            true
        }
    };
    // A slow peer must not keep the shell alive during the closing handshake.
    drop(session);
    let close = async {
        // On immediate exit a resize or pong may still be in flight. Dropping
        // the transport before the peer acknowledges Close can reset the stream.
        if outgoing.close().await.is_ok() && sent_exit {
            while let Some(Ok(frame)) = incoming.next().await {
                if matches!(frame, Message::Close(_)) {
                    break;
                }
            }
        }
    };
    let _ = timeout(write_timeout, close).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{channel::mpsc, sink, stream};

    const DEADLINE: Duration = Duration::from_secs(5);
    const STALL_TIMEOUT: Duration = Duration::from_millis(100);

    fn session(shell: &str) -> (LandscapePtySession, SessionChannel) {
        LandscapePtySession::new_with_channel(LandscapePtyConfig {
            shell: shell.into(),
            ..Default::default()
        })
        .unwrap()
    }

    fn resize() -> Message {
        let size = PtyInMessage::Size { size: LandscapePtySize::default() };
        Message::Text(serde_json::to_string(&size).unwrap().into())
    }

    async fn receive(client: &mut mpsc::Receiver<Message>) -> PtyOutMessage {
        let Some(Message::Text(text)) = client.next().await else {
            panic!("expected a PTY text frame");
        };
        serde_json::from_str(&text).unwrap()
    }

    async fn receive_through_exit(client: &mut mpsc::Receiver<Message>) -> Vec<u8> {
        assert!(matches!(client.next().await, Some(Message::Ping(_))));
        let mut output = Vec::new();
        loop {
            match receive(client).await {
                PtyOutMessage::Data { data } => output.extend_from_slice(&data),
                PtyOutMessage::Exit { msg } => {
                    assert_eq!(msg, "exit");
                    break;
                }
            }
        }
        assert!(client.next().await.is_none());
        output
    }

    #[tokio::test]
    async fn first_screen_is_buffered_before_websocket_upgrade() {
        let (session, channel) = session("/bin/sh");
        let mut observer = session.out_events.subscribe();
        let first = timeout(DEADLINE, observer.recv()).await.unwrap().unwrap();
        let PtyOutMessage::Data { data: expected } = first else { panic!("no initial prompt") };

        let (outgoing, mut client) = mpsc::channel(1);
        let (mut peer, incoming) = mpsc::channel(1);
        let handler = handle_socket(
            outgoing,
            incoming,
            session,
            channel,
            WRITE_TIMEOUT,
            std::future::pending(),
        );
        let read = async {
            assert!(matches!(client.next().await, Some(Message::Ping(_))));
            let PtyOutMessage::Data { data } = receive(&mut client).await else {
                panic!("prompt lost during upgrade");
            };
            assert_eq!(data, expected);
            peer.send(Ok(Message::Close(None))).await.unwrap();
        };
        timeout(DEADLINE, async { tokio::join!(handler, read) }).await.unwrap();
    }

    #[tokio::test]
    async fn immediate_exit_with_resize_delivers_final_output_then_exit() {
        let (session, channel) = session("/bin/echo");
        timeout(DEADLINE, channel.input_events.closed()).await.unwrap();
        // Hold the ping until the resize has reached the already closed input.
        let (outgoing, mut client) = mpsc::channel(0);
        let (mut peer, incoming) = mpsc::channel(1);
        peer.try_send(Ok(resize())).unwrap();
        let handler = handle_socket(
            outgoing,
            incoming,
            session,
            channel,
            WRITE_TIMEOUT,
            std::future::pending(),
        );
        tokio::pin!(handler);
        assert!(futures::poll!(&mut handler).is_pending());
        let read = async {
            assert_eq!(receive_through_exit(&mut client).await, b"\r\n");
            peer.send(Ok(Message::Close(None))).await.unwrap();
        };
        timeout(DEADLINE, async { tokio::join!(handler, read) }).await.unwrap();
    }

    #[tokio::test]
    async fn exit_bypasses_a_stalled_write_and_delivers_buffered_output_then_exit() {
        let (session, channel) = session("/bin/sh");
        let input = session.input_events.clone();
        let cancel = session.cancel.clone();
        // Observe readiness independently, leaving the client's buffered output intact.
        let mut observer = session.out_events.subscribe();
        let mut expected = Vec::new();
        let command = b"stty raw -echo && printf '\\nREADY\\n' && exec sleep 30\n";
        input.send(PtyInMessage::Data { data: Box::new(command.to_vec()) }).await.unwrap();
        let _full = timeout(DEADLINE, async {
            let ready = b"\nREADY\n";
            while !expected.windows(ready.len()).any(|line| line == ready) {
                let PtyOutMessage::Data { data } = observer.recv().await.unwrap() else {
                    panic!("shell exited before disabling terminal input processing");
                };
                expected.extend_from_slice(&data);
            }
            // The slave is open but nobody reads it. Reserve every slot as soon as
            // the writer takes the oversized payload so forwarding Exit would block.
            input
                .send(PtyInMessage::Data { data: Box::new(vec![b'x'; 1024 * 1024]) })
                .await
                .unwrap();
            input.reserve_many(input.max_capacity()).await.unwrap()
        })
        .await
        .expect("PTY writer did not take the payload");
        drop(observer);

        let exit = Message::Text(serde_json::to_string(&PtyInMessage::Exit).unwrap().into());
        let (outgoing, mut client) = mpsc::channel(0);
        let (mut peer, incoming) = mpsc::channel(1);
        peer.try_send(Ok(exit)).unwrap();
        let handler = handle_socket(
            outgoing,
            incoming,
            session,
            channel,
            WRITE_TIMEOUT,
            std::future::pending(),
        );
        let read = async {
            // Hold the ping until Exit has cancelled the blocked PTY writer.
            input.closed().await;
            assert!(cancel.is_cancelled());
            let output = receive_through_exit(&mut client).await;
            assert!(output.starts_with(&expected), "buffered PTY output lost");
            peer.send(Ok(Message::Close(None))).await.unwrap();
        };
        timeout(Duration::from_millis(500), async { tokio::join!(handler, read) })
            .await
            .expect("Exit stalled behind PTY input");
    }

    #[tokio::test]
    async fn full_input_queue_tears_down_the_session() {
        let (session, mut channel) = session("/bin/sh");
        let cancel = session.cancel.clone();
        let (input, _stalled_writer) = tokio::sync::mpsc::channel(1);
        input.try_send(PtyInMessage::Exit).unwrap();
        channel.input_events = input;
        let incoming = stream::iter([Ok(resize())]).chain(stream::pending());
        let handler = handle_socket(
            sink::drain(),
            incoming,
            session,
            channel,
            STALL_TIMEOUT,
            std::future::pending(),
        );
        timeout(DEADLINE, handler).await.unwrap();
        assert!(cancel.is_cancelled());
    }

    #[tokio::test]
    async fn stalled_peer_times_out_sending_output() {
        let (session, channel) = session("/bin/sh");
        let cancel = session.cancel.clone();
        // The peer has room for the ping but never acknowledges the next frame.
        let (outgoing, mut client) = mpsc::channel(1);
        let handler = handle_socket(
            outgoing,
            stream::pending(),
            session,
            channel,
            STALL_TIMEOUT,
            std::future::pending(),
        );
        timeout(DEADLINE, handler).await.unwrap();
        assert!(cancel.is_cancelled());
        assert!(matches!(client.try_recv(), Ok(Message::Ping(_))));
        assert!(matches!(client.try_recv(), Ok(Message::Text(_))));
    }

    #[tokio::test]
    async fn silent_peer_cannot_stall_the_closing_handshake() {
        let (session, channel) = session("/bin/echo");
        let handler = handle_socket(
            sink::drain(),
            stream::pending(),
            session,
            channel,
            STALL_TIMEOUT,
            std::future::pending(),
        );
        timeout(DEADLINE, handler).await.expect("timed out waiting for the peer's Close");
    }

    #[tokio::test]
    async fn password_change_terminates_an_established_pty() {
        use landscape::sys_service::auth_service::{AuthService, read_initial_admin_password};
        use landscape_common::cli::web::WebCommArgs;
        use landscape_common::system::config::{ChangePasswordRequest, RuntimeConfig};
        use landscape_database::provider::LandscapeDBServiceProvider;

        let dir = tempfile::tempdir().unwrap();
        let config = RuntimeConfig::new(WebCommArgs {
            config_dir: Some(dir.path().into()),
            ..Default::default()
        });
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth = AuthService::bootstrap(dir.path().into(), config.auth, store).await.unwrap();
        let initial = read_initial_admin_password(dir.path()).unwrap().unwrap();
        let login = auth.login("root", &initial).await.unwrap();
        let (ctx, _) = auth.verify_token(&login.token).await.unwrap();
        let user_id = ctx.user_id;
        let grant = WsAuthSession::new(auth.clone(), ctx);
        let (session, channel) = session("/bin/sh");
        let cancel = session.cancel.clone();
        let (outgoing, mut client) = mpsc::channel(16);
        let task = tokio::spawn(handle_socket(
            outgoing,
            stream::pending(),
            session,
            channel,
            WRITE_TIMEOUT,
            grant.revoked_with_interval(Duration::from_millis(20)),
        ));
        assert!(matches!(timeout(DEADLINE, client.next()).await.unwrap(), Some(Message::Ping(_))));
        assert!(!cancel.is_cancelled());
        auth.change_password(
            user_id,
            ChangePasswordRequest {
                current_password: initial,
                new_password: "ChangedPass1".into(),
                confirm_password: "ChangedPass1".into(),
            },
        )
        .await
        .unwrap();
        timeout(Duration::from_secs(1), task).await.expect("socket remained open").unwrap();
        assert!(cancel.is_cancelled());
        while client.next().await.is_some() {}
    }
}
