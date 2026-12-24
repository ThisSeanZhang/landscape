use landscape_common::{
    concurrency::{spawn_thread_with_key, thread_name},
    system::pty::{
        LandscapePtyConfig, LandscapePtySize, PtyError, PtyInMessage, PtyOutMessage, SessionChannel,
    },
};
use portable_pty::{Child, CommandBuilder, MasterPty, NativePtySystem, PtySize, PtySystem};
use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, BorrowedFd},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    sync::{RwLock, broadcast, mpsc, oneshot},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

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

// Keep signalling and reaping on the same thread. The Unix clone_killer only sends
// SIGHUP, whereas Child::kill also force-kills an unresponsive child after a grace period.
struct PtyChild(Box<dyn Child + Send + Sync>);

impl Drop for PtyChild {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            if let Err(error) = self.0.kill() {
                tracing::warn!(%error, "failed to terminate PTY child");
                // It may have exited between try_wait and kill. Never wait
                // indefinitely for a child we couldn't signal.
                let _ = self.0.try_wait();
                return;
            }
            if let Err(error) = self.0.wait() {
                tracing::warn!(%error, "failed to reap PTY child");
            }
        }
    }
}

fn async_master(master: &dyn MasterPty) -> io::Result<AsyncFd<File>> {
    let fd = master.as_raw_fd().ok_or_else(|| io::Error::other("missing PTY fd"))?;
    // SAFETY: master owns the descriptor and stays borrowed until the clone is made.
    let owned = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?;
    // SAFETY: owned is live and F_GETFL takes no third argument.
    let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // The original master shares these flags and is only used for resize ioctls.
    // SAFETY: owned is live and F_SETFL takes the updated flags as an integer.
    if unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    AsyncFd::new(File::from(owned))
}

async fn read_pty(pty: &AsyncFd<File>, output: &broadcast::Sender<PtyOutMessage>) {
    let mut buffer = [0u8; 1024];
    loop {
        // A hangup can arrive with readable bytes. Drain through EOF or EIO.
        match pty.async_io(Interest::READABLE, |mut file| file.read(&mut buffer)).await {
            Ok(0) => break,
            Ok(n) => {
                let data = Box::new(buffer[..n].to_vec());
                let _ = output.send(PtyOutMessage::Data { data });
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // Linux returns EIO when the last slave closes.
            Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
            Err(error) => {
                tracing::debug!(%error, "failed to read PTY");
                break;
            }
        }
    }
}

async fn write_ready(pty: &AsyncFd<File>, bytes: &[u8]) -> io::Result<usize> {
    loop {
        let mut guard = pty.writable().await?;
        // On hangup a saturated master can keep returning EAGAIN, but Tokio
        // cannot clear WRITE_CLOSED readiness when try_io sees WouldBlock.
        if guard.ready().is_write_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if let Ok(result) = guard.try_io(|inner| inner.get_ref().write(bytes)) {
            return result;
        }
    }
}

async fn write_all<'a, F: Future<Output = io::Result<usize>>>(
    mut remaining: &'a [u8],
    mut write: impl FnMut(&'a [u8]) -> F,
) -> io::Result<()> {
    while !remaining.is_empty() {
        match write(remaining).await {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => remaining = &remaining[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn write_pty(
    master: Box<dyn MasterPty + Send>,
    pty: &AsyncFd<File>,
    mut input: mpsc::Receiver<PtyInMessage>,
) {
    let mut pending = VecDeque::new();
    loop {
        let message = match pending.pop_front() {
            Some(message) => message,
            None => {
                let Some(message) = input.recv().await else { return };
                message
            }
        };
        match message {
            PtyInMessage::Size { size } => {
                let size = PtySize {
                    rows: size.rows,
                    cols: size.cols,
                    pixel_width: size.pixel_width,
                    pixel_height: size.pixel_height,
                };
                if master.resize(size).is_err() {
                    break;
                }
            }
            PtyInMessage::Data { data } => {
                let write = write_all(&data, |bytes| write_ready(pty, bytes));
                tokio::pin!(write);
                // Keep ordinary input in order, but let Exit interrupt even a
                // partial write. Prefer a ready writer to reading ahead.
                loop {
                    tokio::select! {
                        biased;
                        result = &mut write => {
                            if result.is_err() {
                                return;
                            }
                            break;
                        }
                        message = input.recv() => match message {
                            None | Some(PtyInMessage::Exit) => return,
                            Some(message) if pending.len() < input.max_capacity() => {
                                pending.push_back(message);
                            }
                            Some(_) => {
                                // Stop on overload instead of hiding Exit behind a full buffer.
                                tracing::warn!("stalled PTY input backlog exceeded capacity");
                                return;
                            }
                        },
                    }
                }
            }
            PtyInMessage::Exit => break,
        }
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
        cmd: CommandBuilder,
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
                let mut cmd = CommandBuilder::new(candidate);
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
        commands: Vec<CommandBuilder>,
        size: LandscapePtySize,
        stop_on_output_closed: bool,
    ) -> Result<(Self, SessionChannel), PtyError> {
        let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let session_key = Uuid::new_v4().simple().to_string();
        let (out_tx, out_rx) = broadcast::channel(1024);
        let (input_tx, input_rx) = mpsc::channel(100);
        let cancel = CancellationToken::new();

        // 创建 PTY 系统
        let pty_system = NativePtySystem::default();
        let pair = pty_system.openpty(PtySize {
            rows: size.rows,
            cols: size.cols,
            pixel_width: size.pixel_width,
            pixel_height: size.pixel_height,
        })?;

        let pty = async_master(&*pair.master)?;
        // Start the monitor first. If thread creation fails, there is no child
        // for the Tokio worker to kill or wait for.
        let (child_tx, child_rx) = oneshot::channel::<PtyChild>();
        let monitor_cancel = cancel.clone();
        let monitor =
            spawn_thread_with_key(thread_name::prefix::PTY_WAIT, &session_key, move || {
                let Ok(mut child) = child_rx.blocking_recv() else { return };
                while !monitor_cancel.is_cancelled() {
                    match child.0.try_wait() {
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

        for cmd in commands {
            let program = cmd
                .get_argv()
                .first()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            match pair.slave.spawn_command(cmd) {
                Ok(process) => {
                    child = Some(PtyChild(process));
                    break;
                }
                Err(e) => {
                    spawn_err = Some(PtyError::SpawnCommand(format!(
                        "Unable to spawn {} because: {}",
                        program, e
                    )));
                }
            }
        }

        let child = child.ok_or_else(|| {
            spawn_err.unwrap_or_else(|| PtyError::SpawnCommand("No viable shell found".to_string()))
        })?;
        drop(pair.slave);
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
                _ = write_pty(pair.master, &pty, input_rx) => false,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn interrupted_write_retries_only_the_remaining_bytes() {
        let mut results =
            [Ok(2), Err(io::Error::from(io::ErrorKind::Interrupted)), Ok(1), Ok(3)].into_iter();
        let mut written = Vec::new();
        write_all(b"abcdef", |remaining| {
            let result = results.next().unwrap();
            if let Ok(n) = result {
                written.extend_from_slice(&remaining[..n]);
            }
            std::future::ready(result)
        })
        .await
        .unwrap();
        assert_eq!(written, b"abcdef");
    }
}
