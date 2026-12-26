use landscape_common::system::pty::{PtyInMessage, PtyOutMessage};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Write},
    os::fd::AsRawFd,
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    sync::{broadcast, mpsc},
};

use super::pty::resize_pty;

pub(super) async fn read_pty(pty: &AsyncFd<File>, output: &broadcast::Sender<PtyOutMessage>) {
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

pub(super) async fn write_pty(pty: &AsyncFd<File>, mut input: mpsc::Receiver<PtyInMessage>) {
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
                if resize_pty(pty.as_raw_fd(), &size).is_err() {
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
