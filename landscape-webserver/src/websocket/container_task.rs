use axum::{
    Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{CloseFrame, Message, Utf8Bytes, WebSocket},
    },
    response::IntoResponse,
    routing::get,
};
use landscape_common::system::container::ContainerImageEvent;
use tokio::sync::broadcast;

use crate::LandscapeApp;

pub async fn get_container_images_socks_paths() -> Router<LandscapeApp> {
    Router::new().route("/tasks", get(listen_task_event))
}

async fn listen_task_event(
    State(state): State<LandscapeApp>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| {
        handle_socket(socket, state.container_service.pull_manager.get_event_sock())
    })
}

async fn handle_socket(
    mut socket: WebSocket,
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
