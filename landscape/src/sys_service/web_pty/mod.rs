use landscape_common::{
    concurrency::{spawn_thread_with_key, thread_name},
    system::pty::{
        LandscapePtyConfig, LandscapePtySize, PtyError, PtyInMessage, PtyOutMessage, SessionChannel,
    },
};
use std::{collections::HashMap, io, sync::Arc, thread, time::Duration};
use tokio::{
    sync::{RwLock, broadcast, mpsc, oneshot},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

mod io_loop;
mod pty;

pub use pty::PtyCommand;

use io_loop::{read_pty, write_pty};
use pty::{PtyChild, open_pty, spawn_on_pty};

const DRAIN_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Clone)]
pub struct LandscapePtyService {
    session: Arc<RwLock<HashMap<String, LandscapePtySession>>>,
}

impl Default for LandscapePtyService {
    fn default() -> Self {
        Self::new()
    }
}

impl LandscapePtyService {
    pub fn new() -> Self {
        Self { session: Arc::new(RwLock::new(HashMap::new())) }
    }

    pub async fn new_session(
        &self,
        session_name: String,
        config: LandscapePtyConfig,
    ) -> Result<SessionChannel, PtyError> {
        let (session, result) = LandscapePtySession::new_with_channel(config)?;
        let mut write = self.session.write().await;
        write.insert(session_name, session);
        Ok(result)
    }
}

pub struct LandscapePtySession {
    session_key: String,
    pub out_events: broadcast::Sender<PtyOutMessage>,
    pub input_events: mpsc::Sender<PtyInMessage>,
    pub cancel: CancellationToken,
    monitor: thread::Thread,
}

impl Drop for LandscapePtySession {
    fn drop(&mut self) {
        tracing::debug!(session = %self.session_key, "dropping PTY session");
        self.cancel.cancel();
        self.monitor.unpark();
    }
}

impl LandscapePtySession {
    /// A standalone session may have no subscribers while the shell prints its prompt.
    pub async fn new(config: LandscapePtyConfig) -> Result<Self, PtyError> {
        Self::spawn(config, false).map(|(session, _)| session)
    }

    /// Subscribe before starting the reader so that even the initial shell prompt or
    /// an immediate exit is buffered while the WebSocket upgrade is in progress.
    /// Dropping the last output receiver stops the session.
    /// Call from a Tokio runtime with I/O and time enabled.
    pub fn new_with_channel(
        config: LandscapePtyConfig,
    ) -> Result<(Self, SessionChannel), PtyError> {
        Self::spawn(config, true)
    }

    /// Spawn a custom command inside a PTY and return the session alongside a
    /// pre-subscribed channel (so initial output is buffered before WS upgrade).
    pub fn new_with_command_channel(
        cmd: PtyCommand,
        size: LandscapePtySize,
    ) -> Result<(Self, SessionChannel), PtyError> {
        Self::spawn_commands(vec![cmd], size, true)
    }

    fn spawn(
        config: LandscapePtyConfig,
        stop_on_output_closed: bool,
    ) -> Result<(Self, SessionChannel), PtyError> {
        let shell = config.shell.clone();
        let candidates = if shell == "bash" {
            vec![
                "bash",
                "/usr/bin/bash",
                "/bin/bash",
                "/usr/local/bin/bash",
                "sh",
                "/usr/bin/sh",
                "/bin/sh",
            ]
        } else if shell == "sh" {
            vec!["sh", "/usr/bin/sh", "/bin/sh", "bash", "/usr/bin/bash", "/bin/bash"]
        } else {
            vec![shell.as_str()]
        };

        let path = std::env::var("PATH").ok();
        let commands = candidates
            .into_iter()
            .map(|candidate| {
                let mut cmd = PtyCommand::new(candidate);
                cmd.env("TERM", "xterm-256color");
                cmd.env("LANG", "en_US.UTF-8");
                cmd.env("LC_ALL", "en_US.UTF-8");
                if let Some(ref path) = path {
                    cmd.env("PATH", path);
                }
                cmd
            })
            .collect();

        Self::spawn_commands(commands, config.size, stop_on_output_closed)
    }

    fn spawn_commands(
        commands: Vec<PtyCommand>,
        size: LandscapePtySize,
        stop_on_output_closed: bool,
    ) -> Result<(Self, SessionChannel), PtyError> {
        let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let session_key = Uuid::new_v4().simple().to_string();
        let (out_tx, out_rx) = broadcast::channel(1024);
        let (input_tx, input_rx) = mpsc::channel(100);
        let cancel = CancellationToken::new();

        let (pty, slave) = open_pty(&size)?;

        // Start the monitor first. If thread creation fails, there is no child
        // for the Tokio worker to kill or wait for.
        let (child_tx, child_rx) = oneshot::channel::<PtyChild>();
        let monitor_cancel = cancel.clone();
        let monitor =
            spawn_thread_with_key(thread_name::prefix::PTY_WAIT, &session_key, move || {
                let Ok(mut child) = child_rx.blocking_recv() else { return };
                while !monitor_cancel.is_cancelled() {
                    match child.try_wait() {
                        Ok(None) => thread::park_timeout(Duration::from_millis(100)),
                        Ok(Some(_)) => break,
                        Err(error) => {
                            tracing::warn!(%error, "failed to check PTY child");
                            break;
                        }
                    }
                }
                monitor_cancel.cancel();
            })?;

        let mut spawn_err = None;
        let mut child = None;

        for cmd in &commands {
            match spawn_on_pty(cmd, &slave) {
                Ok(process) => {
                    child = Some(PtyChild::new(process));
                    break;
                }
                Err(e) => {
                    spawn_err = Some(PtyError::SpawnCommand(format!(
                        "Unable to spawn {} because: {}",
                        cmd.program().to_string_lossy(),
                        e
                    )));
                }
            }
        }

        let child = child.ok_or_else(|| {
            spawn_err.unwrap_or_else(|| PtyError::SpawnCommand("No viable shell found".to_string()))
        })?;
        drop(slave);
        if let Err(child) = child_tx.send(child) {
            runtime.spawn_blocking(move || drop(child));
            return Err(io::Error::other("PTY monitor stopped before receiving child").into());
        }

        let channel = SessionChannel { out_events: out_rx, input_events: input_tx.clone() };
        let session = Self {
            session_key,
            out_events: out_tx.clone(),
            input_events: input_tx,
            cancel: cancel.clone(),
            monitor: monitor.thread().clone(),
        };

        let monitor_thread = session.monitor.clone();
        runtime.spawn(async move {
            let read = read_pty(&pty, &out_tx);
            tokio::pin!(read);
            let skip_drain = tokio::select! {
                _ = out_tx.closed(), if stop_on_output_closed => true,
                _ = cancel.cancelled() => false,
                _ = &mut read => true,
                _ = write_pty(&pty, input_rx) => false,
            };
            cancel.cancel();
            monitor_thread.unpark();
            // The monitor can observe exit before we read the last bytes. Drain those
            // bytes, but never wait indefinitely for a descendant holding the slave.
            if !skip_drain {
                let _ = timeout(DRAIN_TIMEOUT, read).await;
            }
            let _ = out_tx.send(PtyOutMessage::Exit { msg: "exit".to_string() });
        });

        Ok((session, channel))
    }
}
