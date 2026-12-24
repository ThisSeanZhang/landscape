use landscape::sys_service::web_pty::LandscapePtySession;
use landscape_common::system::pty::{LandscapePtyConfig, LandscapePtySize, PtyInMessage};
use tokio::sync::broadcast::error::RecvError;

#[tokio::main]
async fn main() {
    let config = LandscapePtyConfig::default();
    let session = LandscapePtySession::new(config).await.unwrap();

    let mut out = session.out_events.subscribe();
    tokio::spawn(async move {
        loop {
            match out.recv().await {
                Err(RecvError::Closed) => break,
                Err(RecvError::Lagged(missed)) => eprintln!("missed {missed} PTY messages"),
                Ok(landscape_common::system::pty::PtyOutMessage::Data { data }) => {
                    println!("{:?}", String::from_utf8_lossy(&data))
                }
                Ok(landscape_common::system::pty::PtyOutMessage::Exit { msg }) => {
                    println!("{:?}", msg)
                }
            };
        }
    });

    session
        .input_events
        .send(PtyInMessage::Data { data: Box::new("ls -la\n".as_bytes().to_vec()) })
        .await
        .unwrap();

    session
        .input_events
        .send(PtyInMessage::Size {
            size: LandscapePtySize { rows: 5, cols: 5, pixel_width: 0, pixel_height: 0 },
        })
        .await
        .unwrap();

    session
        .input_events
        .send(PtyInMessage::Data { data: Box::new("ls -la\n".as_bytes().to_vec()) })
        .await
        .unwrap();

    tokio::signal::ctrl_c().await.unwrap();
}
