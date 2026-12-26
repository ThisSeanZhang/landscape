use axum::{
    Extension, Router,
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{CloseFrame, Message, Utf8Bytes, WebSocket},
    },
    http::StatusCode,
    response::IntoResponse,
    routing::get,
};
use landscape_common::system::container::ContainerImageEvent;
use landscape_common::system::pty::LandscapePtySize;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::LandscapeApp;
use crate::auth::WsAuthSession;
use crate::websocket::web_pty;

pub async fn get_container_images_socks_paths() -> Router<LandscapeApp> {
    Router::new()
        .route("/tasks", get(listen_task_event))
        .route("/containers/{id}/exec", get(exec_container_pty))
}

async fn exec_container_pty(
    Extension(auth): Extension<WsAuthSession>,
    State(state): State<LandscapeApp>,
    Path(id): Path<Uuid>,
    Query(param): Query<serde_json::Value>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    fn parse_u16(v: &serde_json::Value, default: u16) -> u16 {
        v.as_str().and_then(|s| s.parse::<u16>().ok()).filter(|&n| n > 0).unwrap_or(default)
    }

    let rows = parse_u16(&param["rows"], 24);
    let cols = parse_u16(&param["cols"], 80);
    let pixel_width = parse_u16(&param["pixel_width"], 0);
    let pixel_height = parse_u16(&param["pixel_height"], 0);
    let shell = param["shell"].as_str().unwrap_or("/bin/sh").to_string();

    let size = LandscapePtySize { rows, cols, pixel_width, pixel_height };
    let (session, channel) = match state.container_service.exec_container(id, shell, size).await {
        Ok(s) => s,
        Err(error) => {
            tracing::warn!("failed to start container exec PTY for {id}: {error}");
            return (StatusCode::BAD_REQUEST, error.to_string()).into_response();
        }
    };
    ws.on_upgrade(move |socket| async move {
        web_pty::spawn_pty_socket(socket, session, channel, auth);
    })
}

async fn listen_task_event(
    Extension(auth): Extension<WsAuthSession>,
    State(state): State<LandscapeApp>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    // Subscribe before acknowledging the upgrade so an immediate HTTP
    // snapshot cannot race registration of this receiver.
    let events = state.container_service.pull_manager.get_event_sock();
    ws.on_upgrade(move |socket| async move {
        auth.serve(socket, async move |socket| handle_socket(socket, events).await).await;
    })
}

async fn handle_socket(
    socket: &mut WebSocket,
    mut image_task_sock: broadcast::Receiver<ContainerImageEvent>,
) {
    if socket.send(Message::Ping(vec![1, 2, 3].into())).await.is_err() {
        tracing::info!("Could not send ping!");
        return;
    }

    loop {
        let msg = tokio::select! {
            msg = socket.recv() => {
                match msg {
                    Some(Ok(msg)) => {
                        if handle_websocket_msg(msg).await {
                            break;
                        }
                    }
                    Some(Err(e)) => {
                        tracing::debug!("container task websocket recv error: {e}");
                        break;
                    }
                    None => break,
                }
                continue;
            }
            data = image_task_sock.recv() => {
                data
            }
        };
        match msg {
            Ok(msg) => {
                let Ok(data) = serde_json::to_string(&msg) else {
                    continue;
                };
                if let Err(e) = socket.send(Message::Text(Utf8Bytes::from(&data))).await {
                    tracing::debug!("container task websocket send error: {e:?}");
                    break;
                }
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::debug!("container task websocket lagged by {skipped} event(s)");
            }
            Err(_) => {
                if let Err(e) = socket
                    .send(Message::Close(Some(CloseFrame {
                        code: axum::extract::ws::close_code::NORMAL,
                        reason: Utf8Bytes::from("Goodbye"),
                    })))
                    .await
                {
                    tracing::info!("Could not send Close due to {e}, probably it is ok?");
                }
                break;
            }
        }
    }
    tracing::info!("Websocket context destroyed");
}

async fn handle_websocket_msg(msg: Message) -> bool {
    match msg {
        Message::Text(_) => {}
        Message::Binary(_) => {}
        Message::Close(c) => {
            if let Some(cf) = c {
                tracing::debug!(">>>  sent close with code {} and reason `{}`", cf.code, cf.reason);
            } else {
                tracing::debug!(">>> somehow sent close message without CloseFrame");
            }
            return true;
        }
        Message::Pong(_) | Message::Ping(_) => {}
    }
    false
}
