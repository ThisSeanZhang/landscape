use landscape_common::system::pty::LandscapePtySize;
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::process::CommandExt,
    },
    process::{Child, Command, ExitStatus, Stdio},
};
use tokio::io::unix::AsyncFd;

/// Command specification to execute inside a PTY.
pub struct PtyCommand {
    program: OsString,
    args: Vec<OsString>,
    envs: Vec<(OsString, OsString)>,
}

impl PtyCommand {
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            envs: Vec::new(),
        }
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(&mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> &mut Self {
        self.envs.push((key.into(), value.into()));
        self
    }

    pub(super) fn program(&self) -> &OsStr {
        &self.program
    }
}

/// Keep signalling and reaping on the same thread so unresponsive children are
/// force-killed with SIGKILL and immediately reaped without leaving zombies.
pub(super) struct PtyChild(Child);

impl PtyChild {
    pub(super) fn new(child: Child) -> Self {
        Self(child)
    }

    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.0.try_wait()
    }
}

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

pub(super) fn resize_pty(fd: RawFd, size: &LandscapePtySize) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: size.pixel_width,
        ws_ypixel: size.pixel_height,
    };
    // SAFETY: fd is a live PTY descriptor and ws points to a valid winsize struct.
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn open_pty(size: &LandscapePtySize) -> io::Result<(AsyncFd<File>, OwnedFd)> {
    // SAFETY: posix_openpt takes only flags and returns a new fd or -1.
    let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: master_raw is a freshly opened owned descriptor.
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

    // SAFETY: master is a live PTY master descriptor.
    if unsafe { libc::grantpt(master.as_raw_fd()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: master is a live PTY master descriptor.
    if unsafe { libc::unlockpt(master.as_raw_fd()) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut name_buf = [0 as libc::c_char; 128];
    // SAFETY: master is live and name_buf has capacity name_buf.len().
    let rc = unsafe { libc::ptsname_r(master.as_raw_fd(), name_buf.as_mut_ptr(), name_buf.len()) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }

    // SAFETY: name_buf is NUL-terminated by ptsname_r.
    let slave_raw =
        unsafe { libc::open(name_buf.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if slave_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: slave_raw is a freshly opened owned descriptor.
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    resize_pty(master.as_raw_fd(), size)?;

    // SAFETY: master is live and F_GETFL takes no third argument.
    let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: master is live and F_SETFL takes the updated flags as an integer.
    if unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let async_master = AsyncFd::new(File::from(master))?;
    Ok((async_master, slave))
}

pub(super) fn spawn_on_pty(cmd: &PtyCommand, slave: &OwnedFd) -> io::Result<Child> {
    let stdin_fd = slave.try_clone()?;
    let stdout_fd = slave.try_clone()?;
    let stderr_fd = slave.try_clone()?;

    let mut command = Command::new(&cmd.program);
    command
        .args(&cmd.args)
        .stdin(Stdio::from(stdin_fd))
        .stdout(Stdio::from(stdout_fd))
        .stderr(Stdio::from(stderr_fd));

    for (key, value) in &cmd.envs {
        command.env(key, value);
    }

    // SAFETY: pre_exec runs in the forked child before exec and only invokes
    // async-signal-safe syscalls (setsid, ioctl TIOCSCTTY, signal reset).
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY, 0 as libc::c_int) < 0 {
                return Err(io::Error::last_os_error());
            }
            for sig in [
                libc::SIGCHLD,
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGTERM,
                libc::SIGALRM,
                libc::SIGPIPE,
            ] {
                libc::signal(sig, libc::SIG_DFL);
            }
            Ok(())
        });
    }

    command.spawn()
}
