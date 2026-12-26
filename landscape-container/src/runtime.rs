//! Embedded OCI container runtime backed by `libcontainer` (youki core) with a
//! per-container single-threaded shim.
//!
//! ## Per-container shim model
//!
//! Calling `libcontainer`'s `clone`/`fork` directly from a multi-threaded Tokio
//! process is unsafe. Instead, [`ContainerRuntime::start`] re-executes the
//! current binary with [`HELPER_ARG`] (`__landscape-container-runtime`), which
//! [`try_exec_helper_from_env`] intercepts at the very top of `main()` **before**
//! Tokio starts.
//!
//! Rather than detaching and exiting immediately, each helper stays alive as a
//! tiny single-threaded shim for its container:
//! 1. Sets `PR_SET_CHILD_SUBREAPER` so the container init process is reparented
//!    to the shim (allowing direct `waitpid` for the exact exit code).
//! 2. Creates and starts the container with `libcontainer`, then signals
//!    `OK <pid>` over the startup handshake pipe and closes stdout.
//! 3. Streams container stdout/stderr into disk-backed rotating log files
//!    (3 files × 5 MiB by default).
//! 4. Forwards `SIGTERM` from the parent to the container (escalating to
//!    `SIGKILL` after the stop timeout), waits for container exit, flushes logs,
//!    deletes `libcontainer` state/cgroup, unmounts `rootfs/` (preserving
//!    `upper/`), and exits with the container's exact exit code.
//!
//! The parent Tokio process simply holds a `Child` watcher per running
//! container — zero polling, exact exit codes for `RestartPolicy::OnFailure`,
//! and zero race conditions between log flushing, unmounting, and removal.

use std::{
    collections::HashMap,
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    os::{
        fd::{AsRawFd as _, OwnedFd},
        unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use landscape_common::system::container::ContainerConfig;
use libcontainer::{
    container::{
        Container as LibContainer, ContainerStatus as LibStatus, builder::ContainerBuilder,
    },
    signal::Signal,
    syscall::syscall::SyscallType,
};
use nix::{
    errno::Errno,
    sys::{
        signal::{SaFlags, SigAction, SigHandler, SigSet, Signal as NixSignal, kill, sigaction},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::Pid,
};
use tokio::sync::{mpsc, watch};

use crate::{
    bundle::{
        self, BundleOptions, dir_disk_usage_bytes, remove_container_dir, reset_writable_layer,
        teardown_runtime_dir, validate_container_id,
    },
    error::{ContainerError, ContainerResult},
    image::PulledImage,
};

/// Hidden first CLI argument used when re-executing the current binary as a
/// per-container single-threaded `libcontainer` shim.
pub const HELPER_ARG: &str = "__landscape-container-runtime";

/// Default maximum size of a single rotated container log file (5 MiB).
pub const DEFAULT_LOG_FILE_MAX_BYTES: u64 = 5 * 1024 * 1024;
/// Maximum number of log files retained per container (`current.log`, `.1`, `.2`).
pub const DEFAULT_LOG_MAX_FILES: usize = 3;
/// Hard ceiling for a single log file size (64 MiB) to protect router storage.
const MAX_LOG_FILE_BYTES: u64 = 64 * 1024 * 1024;
const ACTIVE_LOG_FILE: &str = "current.log";

/// Maximum time to wait for the shim to create + start a container and report
/// `OK <pid>` on its startup pipe.
const STARTUP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default grace period inside the shim between `SIGTERM` and `SIGKILL`.
const SHIM_DEFAULT_STOP_SECS: u64 = 5;
/// Maximum stderr bytes retained from the shim for startup error reporting.
const SHIM_STDERR_MAX_BYTES: usize = 64 * 1024;
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Lifecycle status of a container managed by [`ContainerRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerRuntimePhase {
    Creating,
    Created,
    Running,
    Stopped,
    Paused,
}

/// Snapshot of a container's live runtime state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerRuntimeSnapshot {
    pub id: String,
    pub status: ContainerRuntimePhase,
    pub pid: Option<i32>,
    pub bundle: PathBuf,
    pub created: Option<String>,
}

/// Live cgroup v2 resource usage snapshot read from `/sys/fs/cgroup`.
#[derive(Debug, Clone, Default)]
pub struct ContainerCgroupStats {
    pub memory_current_bytes: Option<u64>,
    pub memory_limit_bytes: Option<u64>,
    pub pids_current: Option<u64>,
    pub pids_limit: Option<u64>,
    pub cpu_usage_usec: Option<u64>,
}

/// Returned by [`ContainerRuntime::start`]: live state plus a watch channel
/// that fires `Some(exit_code)` as soon as the container (and its shim cleanup)
/// exits.
#[derive(Debug, Clone)]
pub struct StartedContainer {
    pub mount_identities: std::collections::HashMap<PathBuf, (u64, u64)>,
    pub state: ContainerRuntimeSnapshot,
    pub exit_rx: watch::Receiver<Option<i32>>,
}

/// Disk-backed rotating log writer (`current.log`, `current.log.1`, ...,
/// up to `max_files` files, each capped at `max_file_bytes`).
#[derive(Debug)]
pub struct RotatingLogWriter {
    dir: PathBuf,
    max_file_bytes: u64,
    max_files: usize,
    file: File,
    current_size: u64,
}

impl RotatingLogWriter {
    pub fn open(dir: PathBuf, max_file_bytes: u64, max_files: usize) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        let active_path = dir.join(ACTIVE_LOG_FILE);
        let file = open_private_log_file(&active_path, true)?;
        let current_size = file.metadata()?.len();
        Ok(Self {
            dir,
            max_file_bytes: max_file_bytes.max(1),
            max_files: max_files.max(1),
            file,
            current_size,
        })
    }

    pub fn write_chunk(&mut self, mut chunk: &[u8]) -> std::io::Result<()> {
        while !chunk.is_empty() {
            if self.current_size >= self.max_file_bytes {
                self.rotate()?;
            }
            let remaining = (self.max_file_bytes - self.current_size) as usize;
            let to_write = chunk.len().min(remaining);
            self.file.write_all(&chunk[..to_write])?;
            self.current_size += to_write as u64;
            chunk = &chunk[to_write..];
        }
        Ok(())
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        self.file.flush()?;
        let archives = self.max_files.saturating_sub(1);
        if archives > 0 {
            let oldest = self.dir.join(format!("{ACTIVE_LOG_FILE}.{archives}"));
            let _ = std::fs::remove_file(&oldest);
            for idx in (1..archives).rev() {
                let src = self.dir.join(format!("{ACTIVE_LOG_FILE}.{idx}"));
                let dst = self.dir.join(format!("{ACTIVE_LOG_FILE}.{}", idx + 1));
                if src.exists() {
                    std::fs::rename(&src, &dst)?;
                }
            }
            let active = self.dir.join(ACTIVE_LOG_FILE);
            let first_archive = self.dir.join(format!("{ACTIVE_LOG_FILE}.1"));
            if active.exists() {
                std::fs::rename(&active, &first_archive)?;
            }
        } else {
            let _ = std::fs::remove_file(self.dir.join(ACTIVE_LOG_FILE));
        }

        let active_path = self.dir.join(ACTIVE_LOG_FILE);
        self.file = open_private_log_file(&active_path, false)?;
        self.current_size = 0;
        Ok(())
    }
}

fn open_private_log_file(path: &Path, append: bool) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).mode(0o600);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    let file = opts.open(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Read rotated log files in `dir` in chronological order (oldest -> newest).
///
/// When `max_bytes` is `Some(limit)`, seeks directly to the tail of each file
/// so at most `limit` bytes are ever loaded into memory.
pub fn read_rotated_logs(dir: &Path, max_files: usize, max_bytes: Option<usize>) -> String {
    if !dir.is_dir() || max_bytes == Some(0) {
        return String::new();
    }

    let mut paths = Vec::with_capacity(max_files);
    paths.push(dir.join(ACTIVE_LOG_FILE));
    for idx in 1..max_files {
        paths.push(dir.join(format!("{ACTIVE_LOG_FILE}.{idx}")));
    }

    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut collected: usize = 0;
    for path in paths {
        let remaining = max_bytes.map(|limit| limit.saturating_sub(collected));
        if remaining == Some(0) {
            break;
        }
        let Ok(data) = read_file_tail(&path, remaining) else {
            continue;
        };
        collected += data.len();
        chunks.push(data);
        if let Some(limit) = max_bytes
            && collected >= limit
        {
            break;
        }
    }

    let total: usize = chunks.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for chunk in chunks.into_iter().rev() {
        out.extend_from_slice(&chunk);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn read_file_tail(path: &Path, max_bytes: Option<usize>) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let to_read = match max_bytes {
        Some(limit) => len.min(limit as u64),
        None => len,
    };
    if to_read < len {
        file.seek(SeekFrom::End(-(to_read as i64)))?;
    }
    let mut buf = Vec::with_capacity(usize::try_from(to_read).unwrap_or(0));
    file.take(to_read).read_to_end(&mut buf)?;
    Ok(buf)
}

#[derive(Clone)]
struct RunningShim {
    sig_tx: mpsc::UnboundedSender<NixSignal>,
    state: ContainerRuntimeSnapshot,
    exit_rx: watch::Receiver<Option<i32>>,
}

/// Manages OCI container lifecycles on disk and via per-container shims.
#[derive(Clone)]
pub struct ContainerRuntime {
    root: PathBuf,
    helper_exe: PathBuf,
    /// Weak per-container mutexes so `start`/`stop`/`remove` for the same ID
    /// never race, and entries are reclaimed even if a waiter is cancelled.
    locks: Arc<Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>>,
    /// Live shims owned by this runtime instance.
    running: Arc<Mutex<HashMap<String, RunningShim>>>,
}

impl ContainerRuntime {
    /// Create a runtime rooted at `root`, using `std::env::current_exe()` as
    /// the single-threaded shim executable.
    pub fn new(root: impl Into<PathBuf>) -> ContainerResult<Self> {
        let helper_exe = std::env::current_exe()?;
        Ok(Self::with_helper_exe(root, helper_exe))
    }

    /// Create a runtime with an explicit shim executable (useful in tests).
    pub fn with_helper_exe(root: impl Into<PathBuf>, helper_exe: PathBuf) -> Self {
        Self {
            root: root.into(),
            helper_exe,
            locks: Arc::new(Mutex::new(HashMap::new())),
            running: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn bundles_dir(&self) -> PathBuf {
        self.root.join("bundles")
    }

    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    /// Build the executable path and argument vector for spawning an interactive
    /// exec session inside a running container via the single-threaded helper.
    pub fn exec_helper_command(
        &self,
        container_id: &str,
        shell: &str,
    ) -> ContainerResult<(PathBuf, Vec<String>)> {
        validate_container_id(container_id)?;
        let shell = shell.trim();
        if shell.is_empty() {
            return Err(ContainerError::Runtime(
                "exec shell command must not be empty".to_string(),
            ));
        }
        let args = vec![
            HELPER_ARG.to_string(),
            "exec".to_string(),
            "--root".to_string(),
            self.state_dir().to_string_lossy().into_owned(),
            "--id".to_string(),
            container_id.to_string(),
            "--shell".to_string(),
            shell.to_string(),
        ];
        Ok((self.helper_exe.clone(), args))
    }

    /// Read live cgroup v2 resource statistics for a running container.
    pub async fn inspect_cgroup_stats(&self, container_id: &str) -> Option<ContainerCgroupStats> {
        let state = self.state(container_id).await.ok().flatten()?;
        if state.status != ContainerRuntimePhase::Running {
            return None;
        }
        let pid = state.pid?;
        tokio::task::spawn_blocking(move || read_cgroup_v2_stats(pid)).await.ok().flatten()
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    fn container_log_dir(&self, container_id: &str) -> PathBuf {
        self.logs_dir().join(container_id)
    }

    fn ensure_dirs(&self) -> ContainerResult<()> {
        for dir in [&self.root, &self.bundles_dir(), &self.state_dir(), &self.logs_dir()] {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    fn container_lock(&self, container_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = locks.get(container_id).and_then(Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(container_id.to_string(), Arc::downgrade(&lock));
        lock
    }

    /// Start (or restart) a container under a dedicated per-container shim,
    /// preserving any existing `upper/` writable layer from prior runs.
    pub async fn start(
        &self,
        container_id: &str,
        image: &PulledImage,
        config: &ContainerConfig,
        options: &BundleOptions,
    ) -> ContainerResult<StartedContainer> {
        validate_container_id(container_id)?;
        let lock = self.container_lock(container_id);
        let _guard = lock.lock().await;
        self.start_locked(container_id, image, config, options).await
    }

    async fn start_locked(
        &self,
        container_id: &str,
        image: &PulledImage,
        config: &ContainerConfig,
        options: &BundleOptions,
    ) -> ContainerResult<StartedContainer> {
        if self.running.lock().unwrap_or_else(|e| e.into_inner()).contains_key(container_id) {
            return Err(ContainerError::Runtime(format!(
                "container '{container_id}' is already running"
            )));
        }

        let this = self.clone();
        let id = container_id.to_string();
        let image = image.clone();
        let config_owned = config.clone();
        let options_owned = options.clone();

        let bundle = tokio::task::spawn_blocking(move || -> ContainerResult<bundle::Bundle> {
            this.ensure_dirs()?;
            cleanup_stale_state_dir(&this.state_dir().join(&id))?;
            let bundle = bundle::build_bundle(
                &this.bundles_dir(),
                &id,
                &image,
                &config_owned,
                &options_owned,
            )?;
            Ok(bundle)
        })
        .await
        .map_err(|_| ContainerError::Runtime("container bundle task panicked".to_string()))??;

        let bundle_dir = bundle.dir;
        let mut mount_identities = std::collections::HashMap::new();
        for (target, fd) in &bundle.sources {
            let stat = nix::sys::stat::fstat(fd).map_err(std::io::Error::from)?;
            mount_identities.insert(target.clone(), (stat.st_dev, stat.st_ino));
        }
        let log_file_max_bytes: u64 = match config.log_max_bytes {
            Some(0) => 0,
            Some(n) => n.min(MAX_LOG_FILE_BYTES),
            None => DEFAULT_LOG_FILE_MAX_BYTES,
        };
        let log_dir = self.container_log_dir(container_id);
        if log_file_max_bytes == 0 {
            let _ = std::fs::remove_dir_all(&log_dir);
        }

        let mut cmd = tokio::process::Command::new(&self.helper_exe);
        cmd.arg(HELPER_ARG)
            .arg("shim")
            .arg("--root")
            .arg(self.state_dir())
            .arg("--bundle")
            .arg(&bundle_dir)
            .arg("--id")
            .arg(container_id)
            .arg("--stop-timeout")
            .arg(SHIM_DEFAULT_STOP_SECS.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        if log_file_max_bytes > 0 {
            cmd.arg("--log-dir")
                .arg(&log_dir)
                .arg("--log-max-bytes")
                .arg(log_file_max_bytes.to_string());
        }

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                let bundle_cleanup = bundle_dir.clone();
                let _ = tokio::task::spawn_blocking(move || teardown_runtime_dir(&bundle_cleanup))
                    .await;
                return Err(ContainerError::Runtime(format!(
                    "failed to spawn container shim: {e}"
                )));
            }
        };

        let Some(shim_pid) = child.id() else {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let bundle_cleanup = bundle_dir.clone();
            let _ =
                tokio::task::spawn_blocking(move || teardown_runtime_dir(&bundle_cleanup)).await;
            return Err(ContainerError::Runtime(
                "container shim exited before startup handshake".to_string(),
            ));
        };

        // Drain shim stderr concurrently so verbose startup errors never block.
        let stderr_task = child.stderr.take().map(|mut stderr| {
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt as _;
                let mut collected = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stderr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let remaining = SHIM_STDERR_MAX_BYTES.saturating_sub(collected.len());
                            if remaining > 0 {
                                collected.extend_from_slice(&buf[..n.min(remaining)]);
                            }
                        }
                    }
                }
                String::from_utf8_lossy(&collected).into_owned()
            })
        });

        // Wait for `OK <container_pid>\n` on shim stdout (shim closes stdout
        // right after `container.start()` succeeds).
        let stdout_pipe = child.stdout.take();
        let handshake = tokio::time::timeout(STARTUP_HANDSHAKE_TIMEOUT, async move {
            let mut line = String::new();
            if let Some(mut stdout) = stdout_pipe {
                use tokio::io::AsyncReadExt as _;
                stdout.read_to_string(&mut line).await?;
            }
            Ok::<String, std::io::Error>(line)
        })
        .await;

        let container_pid = match handshake {
            Ok(Ok(line)) => parse_handshake_pid(&line),
            Ok(Err(_)) | Err(_) => None,
        };

        let Some(container_pid) = container_pid else {
            let _ = kill(Pid::from_raw(shim_pid as i32), NixSignal::SIGKILL);
            let status = child.wait().await.ok();
            let err_msg = match stderr_task {
                Some(task) => tokio::time::timeout(Duration::from_secs(1), task)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default(),
                None => String::new(),
            };
            let state_cleanup = self.state_dir().join(container_id);
            let bundle_cleanup = bundle_dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = cleanup_stale_state_dir(&state_cleanup);
                let _ = teardown_runtime_dir(&bundle_cleanup);
            })
            .await;

            let detail = err_msg.trim();
            return Err(ContainerError::Runtime(if !detail.is_empty() {
                format!("container shim failed: {detail}")
            } else if let Some(status) = status {
                format!("container shim failed during startup ({status})")
            } else {
                format!("container '{container_id}' startup handshake timed out")
            }));
        };

        let state = ContainerRuntimeSnapshot {
            id: container_id.to_string(),
            status: ContainerRuntimePhase::Running,
            pid: Some(container_pid),
            bundle: bundle_dir,
            created: Some(chrono_now_rfc3339()),
        };

        let (exit_tx, exit_rx) = watch::channel(None);
        let (sig_tx, mut sig_rx) = mpsc::unbounded_channel::<NixSignal>();
        let sig_tx_check = sig_tx.clone();
        let handle = RunningShim {
            sig_tx,
            state: state.clone(),
            exit_rx: exit_rx.clone(),
        };
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(container_id.to_string(), handle);

        // Single event-driven watcher: owns `child` so signals are only ever
        // delivered while `child.wait()` has not yet reaped the PID (eliminating
        // any PID reuse window), then removes the entry and publishes exit_code.
        let running_map = self.running.clone();
        let id_owned = container_id.to_string();
        tokio::spawn(async move {
            let exit_code = loop {
                tokio::select! {
                    res = child.wait() => {
                        break match res {
                            Ok(status) => status.code().unwrap_or(1),
                            Err(_) => 1,
                        };
                    }
                    Some(sig) = sig_rx.recv() => {
                        if let Some(pid) = child.id() {
                            let _ = kill(Pid::from_raw(pid as i32), sig);
                        }
                    }
                }
            };
            if let Some(task) = stderr_task {
                task.abort();
            }
            {
                let mut map = running_map.lock().unwrap_or_else(|e| e.into_inner());
                if map.get(&id_owned).is_some_and(|entry| entry.sig_tx.same_channel(&sig_tx_check))
                {
                    map.remove(&id_owned);
                }
            }
            let _ = exit_tx.send(Some(exit_code));
        });

        drop(bundle.sources);
        Ok(StartedContainer { state, exit_rx, mount_identities })
    }

    /// Gracefully stop a running container by signalling its shim (`SIGTERM`),
    /// waiting for the shim to flush logs, delete OCI state, and unmount
    /// `rootfs/` (**preserving** `upper/` and `work/`).
    pub async fn stop(&self, container_id: &str, timeout: Duration) -> ContainerResult<()> {
        validate_container_id(container_id)?;
        let lock = self.container_lock(container_id);
        let _guard = lock.lock().await;
        self.stop_locked(container_id, timeout).await
    }

    async fn stop_locked(&self, container_id: &str, timeout: Duration) -> ContainerResult<()> {
        let running =
            self.running.lock().unwrap_or_else(|e| e.into_inner()).get(container_id).cloned();

        if let Some(mut shim) = running {
            // Ask the watcher (which owns `child` and has not reaped it yet) to
            // deliver SIGTERM to the shim so PID reuse cannot occur.
            let _ = shim.sig_tx.send(NixSignal::SIGTERM);

            let wait_limit =
                timeout.max(Duration::from_secs(SHIM_DEFAULT_STOP_SECS)) + Duration::from_secs(3);
            let exited = tokio::time::timeout(wait_limit, async {
                while shim.exit_rx.borrow().is_none() {
                    if shim.exit_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .is_ok();

            if !exited {
                tracing::warn!(
                    "shim for container '{container_id}' did not exit in time; sending SIGKILL"
                );
                let _ = shim.sig_tx.send(NixSignal::SIGKILL);
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    while shim.exit_rx.borrow().is_none() {
                        if shim.exit_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
                let mut map = self.running.lock().unwrap_or_else(|e| e.into_inner());
                if map
                    .get(container_id)
                    .is_some_and(|entry| entry.sig_tx.same_channel(&shim.sig_tx))
                {
                    map.remove(container_id);
                }
            }
        }

        // Ensure no stale OCI state or ephemeral runtime mount remains
        // (no-op when the shim exited cleanly, essential after a SIGKILL or crash).
        let state_path = self.state_dir().join(container_id);
        let bundle_dir = self.bundles_dir().join(container_id);
        tokio::task::spawn_blocking(move || -> ContainerResult<()> {
            cleanup_stale_state_dir(&state_path)?;
            if bundle_dir.try_exists()? {
                teardown_runtime_dir(&bundle_dir)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| ContainerError::Runtime("container stop cleanup panicked".to_string()))?
    }

    /// Return the on-disk bundle directory for `container_id` after validating
    /// the identifier.
    pub fn bundle_dir(&self, container_id: &str) -> ContainerResult<PathBuf> {
        validate_container_id(container_id)?;
        Ok(self.bundles_dir().join(container_id))
    }

    /// Delete the container's persistent writable overlay (`upper/` and `work/`),
    /// preserving its logs and configuration. Refuses if the container is running.
    pub async fn reset_rootfs(&self, container_id: &str) -> ContainerResult<()> {
        validate_container_id(container_id)?;
        let lock = self.container_lock(container_id);
        let guard = lock.lock_owned().await;

        let is_running =
            self.running.lock().unwrap_or_else(|e| e.into_inner()).contains_key(container_id);
        if is_running {
            return Err(ContainerError::Runtime(format!(
                "container '{container_id}' is still running; stop it before resetting rootfs"
            )));
        }

        let bundle_dir = self.bundles_dir().join(container_id);
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            reset_writable_layer(&bundle_dir)
        })
        .await
        .map_err(|_| ContainerError::Runtime("reset_rootfs task panicked".to_string()))?
    }

    /// Compute total regular-file bytes in the container's writable `upper/`
    /// directory. Returns `None` if `upper/` does not exist.
    pub async fn upper_size_bytes(&self, container_id: &str) -> Option<u64> {
        let upper = self.bundle_dir(container_id).ok()?.join("upper");
        tokio::task::spawn_blocking(move || dir_disk_usage_bytes(&upper)).await.ok().flatten()
    }

    /// Permanently remove a container, its persistent `upper/` writable layer,
    /// and its rotated disk logs.
    ///
    /// If the container is still running, returns an error unless `force` is `true`.
    pub async fn remove(&self, container_id: &str, force: bool) -> ContainerResult<()> {
        validate_container_id(container_id)?;
        let lock = self.container_lock(container_id);
        let _guard = lock.lock().await;
        self.remove_locked(container_id, force).await
    }

    async fn remove_locked(&self, container_id: &str, force: bool) -> ContainerResult<()> {
        let is_running =
            self.running.lock().unwrap_or_else(|e| e.into_inner()).contains_key(container_id);
        if is_running {
            if !force {
                return Err(ContainerError::Runtime(format!(
                    "container '{container_id}' is still running; stop it first or pass force=true"
                )));
            }
            self.stop_locked(container_id, Duration::from_secs(5)).await?;
        }

        let state_path = self.state_dir().join(container_id);
        let bundle_dir = self.bundles_dir().join(container_id);
        let log_dir = self.container_log_dir(container_id);
        tokio::task::spawn_blocking(move || -> ContainerResult<()> {
            cleanup_stale_state_dir(&state_path)?;
            remove_container_dir(&bundle_dir)?;
            match std::fs::remove_dir_all(&log_dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            Ok(())
        })
        .await
        .map_err(|_| ContainerError::Runtime("container remove task panicked".to_string()))?
    }

    /// Query the live state of `container_id`. Returns `Ok(None)` when not running.
    pub async fn state(
        &self,
        container_id: &str,
    ) -> ContainerResult<Option<ContainerRuntimeSnapshot>> {
        validate_container_id(container_id)?;
        Ok(self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(container_id)
            .map(|h| h.state.clone()))
    }

    /// List live states for all containers currently running under this runtime.
    pub async fn list_states(&self) -> ContainerResult<Vec<ContainerRuntimeSnapshot>> {
        Ok(self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|h| h.state.clone())
            .collect())
    }

    /// Gracefully stop all running containers and clean up any stale OCI state
    /// directories left behind by a previous crashed daemon (preserving `upper/`).
    /// Returns the IDs of any containers that failed to stop cleanly.
    pub async fn stop_all(&self, per_container_timeout: Duration) -> Vec<String> {
        let mut ids: Vec<String> =
            self.running.lock().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();

        // Also sweep any stale state dirs left on disk from an earlier crash.
        let state_dir = self.state_dir();
        if let Ok(stale) = tokio::task::spawn_blocking(move || -> Vec<String> {
            let mut found = Vec::new();
            if let Ok(entries) = std::fs::read_dir(&state_dir) {
                for entry in entries.flatten() {
                    if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if validate_container_id(&name).is_ok() {
                            found.push(name);
                        }
                    }
                }
            }
            found
        })
        .await
        {
            for id in stale {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }

        if ids.is_empty() {
            return Vec::new();
        }

        let tasks = ids.into_iter().map(|id| {
            let runtime = self.clone();
            async move {
                if let Err(error) = runtime.stop(&id, per_container_timeout).await {
                    tracing::warn!("failed to stop container '{id}': {error}");
                    Some(id)
                } else {
                    None
                }
            }
        });
        futures::future::join_all(tasks).await.into_iter().flatten().collect()
    }

    /// Return captured stdout/stderr logs for `container_id` across rotated
    /// files (up to [`DEFAULT_LOG_MAX_FILES`], oldest to newest).
    pub async fn logs(&self, container_id: &str, max_bytes: Option<usize>) -> String {
        if validate_container_id(container_id).is_err() {
            return String::new();
        }
        let log_dir = self.container_log_dir(container_id);
        tokio::task::spawn_blocking(move || {
            read_rotated_logs(&log_dir, DEFAULT_LOG_MAX_FILES, max_bytes)
        })
        .await
        .unwrap_or_default()
    }
}

/// Clean up a stale `libcontainer` state directory (used for crash recovery or
/// fallback after a shim `SIGKILL`).
fn cleanup_stale_state_dir(state_path: &Path) -> ContainerResult<()> {
    if !state_path.try_exists()? {
        return Ok(());
    }
    if !state_path.join("state.json").try_exists()? {
        std::fs::remove_dir_all(state_path)?;
        return Ok(());
    }
    let mut container = LibContainer::load(state_path.to_path_buf()).map_err(|e| {
        ContainerError::Runtime(format!("failed to load stale container state: {e}"))
    })?;
    let _ = container.refresh_status();
    if container.status().can_kill() {
        if let Ok(sigkill) = Signal::try_from("SIGKILL") {
            let _ = container.kill(sigkill, true);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let _ = container.refresh_status();
            if container.status() == LibStatus::Stopped {
                break;
            }
            std::thread::sleep(WAIT_POLL_INTERVAL);
        }
    }
    container.delete(true).map_err(|e| {
        ContainerError::Runtime(format!("failed to delete stale container state: {e}"))
    })?;
    Ok(())
}

fn parse_handshake_pid(line: &str) -> Option<i32> {
    let trimmed = line.trim();
    let pid_str = trimmed.strip_prefix("OK ")?;
    pid_str.trim().parse::<i32>().ok().filter(|&p| p > 0)
}

fn chrono_now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

// ============================================================================
// Single-threaded per-container shim entrypoint
// ============================================================================

static SHIM_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static EXEC_WINCH_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shim_stop_signal(_sig: libc::c_int) {
    SHIM_STOP_REQUESTED.store(true, Ordering::Release);
}

extern "C" fn handle_exec_winch(_sig: libc::c_int) {
    EXEC_WINCH_REQUESTED.store(true, Ordering::Release);
}

fn install_shim_signal_handlers() {
    let action = SigAction::new(
        SigHandler::Handler(handle_shim_stop_signal),
        SaFlags::empty(),
        SigSet::empty(),
    );
    // SAFETY: `handle_shim_stop_signal` only executes an async-signal-safe
    // `AtomicBool::store`.
    unsafe {
        let _ = sigaction(NixSignal::SIGTERM, &action);
        let _ = sigaction(NixSignal::SIGINT, &action);
    }
}

/// Inspect `std::env::args_os()`; if invoked with [`HELPER_ARG`], execute the
/// single-threaded per-container shim synchronously and return `Some(exit_code)`.
///
/// Must be called at the very top of `main()`, **before** creating any Tokio
/// runtime or spawning background threads.
pub fn try_exec_helper_from_env() -> Option<i32> {
    let mut args = std::env::args_os();
    let _exe = args.next();
    let first = args.next()?;
    if first != HELPER_ARG {
        return None;
    }
    let rest: Vec<OsString> = args.collect();
    let res = match rest.first().and_then(|s| s.to_str()) {
        Some("shim") => exec_shim(&rest),
        Some("exec") => exec_tenant(&rest),
        Some(other) => Err(ContainerError::Unsupported(format!(
            "unsupported runtime helper subcommand: {other}"
        ))),
        None => Err(ContainerError::Runtime("missing runtime helper subcommand".to_string())),
    };
    match res {
        Ok(exit_code) => Some(exit_code),
        Err(error) => {
            eprintln!("{error}");
            Some(1)
        }
    }
}

fn read_cgroup_v2_stats(pid: i32) -> Option<ContainerCgroupStats> {
    let cgroup_file = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let rel_path = cgroup_file.lines().find_map(|line| line.strip_prefix("0::")).map(str::trim)?;
    let cg_dir = PathBuf::from("/sys/fs/cgroup").join(rel_path.trim_start_matches('/'));
    if !cg_dir.is_dir() {
        return None;
    }

    let read_u64 = |name: &str| -> Option<u64> {
        let raw = std::fs::read_to_string(cg_dir.join(name)).ok()?;
        let trimmed = raw.trim();
        if trimmed == "max" {
            return None;
        }
        trimmed.parse::<u64>().ok()
    };

    let cpu_usage_usec = std::fs::read_to_string(cg_dir.join("cpu.stat")).ok().and_then(|raw| {
        raw.lines().find_map(|line| {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("usage_usec") {
                parts.next()?.parse::<u64>().ok()
            } else {
                None
            }
        })
    });

    Some(ContainerCgroupStats {
        memory_current_bytes: read_u64("memory.current"),
        memory_limit_bytes: read_u64("memory.max"),
        pids_current: read_u64("pids.current"),
        pids_limit: read_u64("pids.max"),
        cpu_usage_usec,
    })
}

fn exec_tenant(args: &[OsString]) -> ContainerResult<i32> {
    let mut root: Option<PathBuf> = None;
    let mut id: Option<String> = None;
    let mut shell: Option<String> = None;

    let mut idx = 1;
    while idx < args.len() {
        match args[idx].to_str() {
            Some("--root") => {
                idx += 1;
                root = args.get(idx).map(PathBuf::from);
            }
            Some("--id") => {
                idx += 1;
                id = args.get(idx).and_then(|s| s.to_str()).map(str::to_string);
            }
            Some("--shell") => {
                idx += 1;
                shell = args.get(idx).and_then(|s| s.to_str()).map(str::to_string);
            }
            other => {
                return Err(ContainerError::Runtime(format!(
                    "unknown runtime exec flag: {other:?}"
                )));
            }
        }
        idx += 1;
    }

    let root =
        root.ok_or_else(|| ContainerError::Runtime("missing --root argument".to_string()))?;
    let id = id.ok_or_else(|| ContainerError::Runtime("missing --id argument".to_string()))?;
    let shell =
        shell.ok_or_else(|| ContainerError::Runtime("missing --shell argument".to_string()))?;
    validate_container_id(&id)?;

    // Reparent the tenant process to this helper so we can waitpid directly
    // and forward termination signals when the WebSocket/PTY closes.
    // SAFETY: `PR_SET_CHILD_SUBREAPER` with arg2=1 is a standard Linux prctl.
    let rc = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(ContainerError::Io(std::io::Error::last_os_error()));
    }

    // Only stop on SIGTERM/SIGHUP (WebSocket/outer PTY close); never catch
    // SIGINT here because Ctrl+C must be forwarded raw to the container's PTY.
    let stop_action = SigAction::new(
        SigHandler::Handler(handle_shim_stop_signal),
        SaFlags::empty(),
        SigSet::empty(),
    );
    let winch_action =
        SigAction::new(SigHandler::Handler(handle_exec_winch), SaFlags::empty(), SigSet::empty());
    // SAFETY: both handlers only perform an async-signal-safe AtomicBool store;
    // ignoring SIGPIPE ensures a closed outer stdout yields EPIPE instead of
    // terminating the helper before it can signal the container process.
    unsafe {
        let _ = sigaction(NixSignal::SIGTERM, &stop_action);
        let _ = sigaction(NixSignal::SIGHUP, &stop_action);
        let _ = sigaction(NixSignal::SIGWINCH, &winch_action);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    // Put the outer PTY slave (fd 0) into raw mode so control keys (Ctrl+C,
    // Ctrl+Z, Ctrl+\, Tab, arrows) pass straight through to the container PTY.
    set_fd_raw_mode(libc::STDIN_FILENO);

    let mut env = HashMap::new();
    env.insert(
        "TERM".to_string(),
        std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_string()),
    );

    let (pid, foreground_pty) = ContainerBuilder::new(id, SyscallType::Linux)
        .with_root_path(&root)
        .map_err(|e| ContainerError::Runtime(format!("libcontainer root path error: {e}")))?
        .as_tenant()
        .with_container_args(vec![shell])
        .with_env(env)
        .with_tty(true)
        .with_detach(false)
        .build()
        .map_err(|e| ContainerError::Runtime(format!("libcontainer exec failed: {e}")))?;

    let inner_pty = foreground_pty.ok_or_else(|| {
        let _ = kill(pid, NixSignal::SIGKILL);
        let _ = waitpid(pid, None);
        ContainerError::Runtime("libcontainer exec did not return a foreground PTY".to_string())
    })?;
    let inner_fd = inner_pty.as_raw_fd();

    // libcontainer clears ONLCR on foreground PTYs assuming the host tty handles
    // OPOST; since our outer tty is raw, re-enable ONLCR so `\n` renders as `\r\n`.
    enable_pty_onlcr(inner_fd);
    sync_pty_winsize(libc::STDIN_FILENO, inner_fd);

    let mut fds = [
        libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd { fd: inner_fd, events: libc::POLLIN, revents: 0 },
    ];
    let mut buf = [0u8; 4096];
    let mut stop_sent_at: Option<Instant> = None;

    loop {
        if EXEC_WINCH_REQUESTED.swap(false, Ordering::Acquire) {
            sync_pty_winsize(libc::STDIN_FILENO, inner_fd);
        }

        if SHIM_STOP_REQUESTED.load(Ordering::Acquire) {
            if let Some(sent_at) = stop_sent_at {
                if sent_at.elapsed() >= Duration::from_secs(2) {
                    let _ = kill(pid, NixSignal::SIGKILL);
                }
            } else {
                let _ = kill(pid, NixSignal::SIGTERM);
                stop_sent_at = Some(Instant::now());
            }
        }

        fds[0].revents = 0;
        fds[1].revents = 0;
        // SAFETY: fds points to a valid 2-element pollfd array.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 25) };
        if ready > 0 {
            if (fds[0].revents & libc::POLLIN) != 0 {
                // SAFETY: buf is a valid writable byte slice.
                let n =
                    unsafe { libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    if !write_all_raw(inner_fd, &buf[..n as usize]) {
                        fds[0].fd = -1;
                    }
                } else if n == 0
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                {
                    SHIM_STOP_REQUESTED.store(true, Ordering::Release);
                    fds[0].fd = -1;
                }
            } else if (fds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                SHIM_STOP_REQUESTED.store(true, Ordering::Release);
                fds[0].fd = -1;
            }

            if (fds[1].revents & libc::POLLIN) != 0 {
                // SAFETY: buf is a valid writable byte slice.
                let n = unsafe { libc::read(inner_fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    if !write_all_raw(libc::STDOUT_FILENO, &buf[..n as usize]) {
                        SHIM_STOP_REQUESTED.store(true, Ordering::Release);
                        fds[1].fd = -1;
                    }
                } else if n == 0
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                {
                    fds[1].fd = -1;
                }
            } else if (fds[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                fds[1].fd = -1;
            }
        }

        match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {}
            Ok(WaitStatus::Exited(_, code)) => {
                drain_pty_to_stdout(inner_fd);
                return Ok(code);
            }
            Ok(WaitStatus::Signaled(_, sig, _)) => {
                drain_pty_to_stdout(inner_fd);
                return Ok(128 + sig as i32);
            }
            Ok(_) => {}
            Err(Errno::EINTR) => {}
            Err(Errno::ECHILD) => {
                drain_pty_to_stdout(inner_fd);
                return Ok(0);
            }
            Err(e) => return Err(ContainerError::Io(std::io::Error::from(e))),
        }
    }
}

fn set_fd_raw_mode(fd: libc::c_int) {
    // SAFETY: termios is POD and initialized by tcgetattr before modification.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut t) == 0 {
            libc::cfmakeraw(&mut t);
            let _ = libc::tcsetattr(fd, libc::TCSANOW, &t);
        }
    }
}

fn enable_pty_onlcr(fd: libc::c_int) {
    // SAFETY: termios is POD and initialized by tcgetattr before modification.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut t) == 0 {
            t.c_oflag |= libc::OPOST | libc::ONLCR;
            let _ = libc::tcsetattr(fd, libc::TCSANOW, &t);
        }
    }
}

fn sync_pty_winsize(src_fd: libc::c_int, dst_fd: libc::c_int) {
    // SAFETY: winsize is POD; TIOCGWINSZ reads from src_fd and TIOCSWINSZ applies to dst_fd.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(src_fd, libc::TIOCGWINSZ, &mut ws) == 0 && (ws.ws_row > 0 || ws.ws_col > 0) {
            let _ = libc::ioctl(dst_fd, libc::TIOCSWINSZ, &ws);
        }
    }
}

fn write_all_raw(fd: libc::c_int, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        // SAFETY: data points to a valid readable byte slice.
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n > 0 {
            data = &data[n as usize..];
        } else if n < 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            if err == Some(libc::EINTR) {
                continue;
            }
            return false;
        } else {
            return false;
        }
    }
    true
}

fn drain_pty_to_stdout(inner_fd: libc::c_int) {
    let mut pfd = libc::pollfd { fd: inner_fd, events: libc::POLLIN, revents: 0 };
    let mut buf = [0u8; 4096];
    for _ in 0..32 {
        pfd.revents = 0;
        // SAFETY: pfd is a valid single pollfd.
        let ready = unsafe { libc::poll(&mut pfd, 1, 10) };
        if ready <= 0 || (pfd.revents & libc::POLLIN) == 0 {
            break;
        }
        // SAFETY: buf is a valid writable byte slice.
        let n = unsafe { libc::read(inner_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 || !write_all_raw(libc::STDOUT_FILENO, &buf[..n as usize]) {
            break;
        }
    }
}

fn exec_shim(args: &[OsString]) -> ContainerResult<i32> {
    let subcmd = args
        .first()
        .and_then(|s| s.to_str())
        .ok_or_else(|| ContainerError::Runtime("missing runtime shim subcommand".to_string()))?;
    if subcmd != "shim" {
        return Err(ContainerError::Unsupported(format!(
            "unsupported runtime shim subcommand: {subcmd}"
        )));
    }

    let mut root: Option<PathBuf> = None;
    let mut bundle: Option<PathBuf> = None;
    let mut id: Option<String> = None;
    let mut log_dir: Option<PathBuf> = None;
    let mut log_max_bytes: u64 = 0;
    let mut stop_timeout_secs: u64 = SHIM_DEFAULT_STOP_SECS;

    let mut idx = 1;
    while idx < args.len() {
        match args[idx].to_str() {
            Some("--root") => {
                idx += 1;
                root = args.get(idx).map(PathBuf::from);
            }
            Some("--bundle") => {
                idx += 1;
                bundle = args.get(idx).map(PathBuf::from);
            }
            Some("--id") => {
                idx += 1;
                id = args.get(idx).and_then(|s| s.to_str()).map(str::to_string);
            }
            Some("--log-dir") => {
                idx += 1;
                log_dir = args.get(idx).map(PathBuf::from);
            }
            Some("--log-max-bytes") => {
                idx += 1;
                log_max_bytes = args
                    .get(idx)
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            }
            Some("--stop-timeout") => {
                idx += 1;
                stop_timeout_secs = args
                    .get(idx)
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(SHIM_DEFAULT_STOP_SECS);
            }
            other => {
                return Err(ContainerError::Runtime(format!(
                    "unknown runtime shim flag: {other:?}"
                )));
            }
        }
        idx += 1;
    }

    let root =
        root.ok_or_else(|| ContainerError::Runtime("missing --root argument".to_string()))?;
    let bundle =
        bundle.ok_or_else(|| ContainerError::Runtime("missing --bundle argument".to_string()))?;
    let id = id.ok_or_else(|| ContainerError::Runtime("missing --id argument".to_string()))?;
    validate_container_id(&id)?;

    // Become a subreaper so `libcontainer`'s double-forked container init
    // process is reparented to this shim instead of PID 1, allowing direct
    // `waitpid` for its exact exit status.
    // SAFETY: `PR_SET_CHILD_SUBREAPER` with arg2=1 is a standard Linux prctl.
    let rc = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(ContainerError::Io(std::io::Error::last_os_error()));
    }
    install_shim_signal_handlers();

    let dev_null_in = File::open("/dev/null")?;
    let mut builder = ContainerBuilder::new(id.clone(), SyscallType::Linux)
        .with_root_path(&root)
        .map_err(|e| ContainerError::Runtime(format!("libcontainer root path error: {e}")))?
        .with_stdin(OwnedFd::from(dev_null_in));

    let log_reader = if let Some(dir) = log_dir
        && log_max_bytes > 0
    {
        let (reader, writer) = std::io::pipe()?;
        let writer_dup = writer.try_clone()?;
        builder = builder.with_stdout(OwnedFd::from(writer)).with_stderr(OwnedFd::from(writer_dup));
        Some((reader, dir, log_max_bytes))
    } else {
        let dev_null_out = OpenOptions::new().write(true).open("/dev/null")?;
        let dev_null_err = OpenOptions::new().write(true).open("/dev/null")?;
        builder = builder
            .with_stdout(OwnedFd::from(dev_null_out))
            .with_stderr(OwnedFd::from(dev_null_err));
        None
    };

    let (mut container, _pidfd) = builder
        .as_init(&bundle)
        .with_systemd(false)
        .with_detach(true)
        .build()
        .map_err(|e| ContainerError::Runtime(format!("libcontainer create failed: {e}")))?;

    if let Err(e) = container.start() {
        let _ = container.delete(true);
        let _ = teardown_runtime_dir(&bundle);
        return Err(ContainerError::Runtime(format!("libcontainer start failed: {e}")));
    }

    let container_pid = container.pid().ok_or_else(|| {
        let _ = container.delete(true);
        let _ = teardown_runtime_dir(&bundle);
        ContainerError::Runtime("container started without a PID".to_string())
    })?;

    // Notify parent that the container is live and close stdout so the parent's
    // startup handshake completes immediately.
    {
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "OK {}", container_pid.as_raw())?;
        stdout.flush()?;
    }
    // SAFETY: FD 1 is the startup handshake pipe; closing it signals EOF to the
    // parent while leaving FD 2 intact.
    unsafe {
        libc::close(1);
    }

    // All `libcontainer` fork/clone calls are finished; spawn a tiny thread to
    // drain the container's stdout/stderr pipe into rotated disk logs.
    let log_thread = log_reader.map(|(mut reader, dir, max_bytes)| {
        std::thread::spawn(move || {
            let mut writer = RotatingLogWriter::open(dir, max_bytes, DEFAULT_LOG_MAX_FILES).ok();
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(w) = writer.as_mut()
                            && w.write_chunk(&buf[..n]).is_err()
                        {
                            // Keep draining on write error so the container
                            // never receives SIGPIPE.
                            writer = None;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
    });

    // Wait for container exit, forwarding SIGTERM -> SIGKILL if stop requested.
    let stop_grace = Duration::from_secs(stop_timeout_secs);
    let mut exit_code: i32 = 1;
    let mut sent_sigterm = false;
    let mut sent_sigkill = false;
    let mut kill_deadline: Option<Instant> = None;

    loop {
        match waitpid(container_pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(_, code)) => {
                exit_code = code;
                break;
            }
            Ok(WaitStatus::Signaled(_, sig, _)) => {
                exit_code = 128 + (sig as i32);
                break;
            }
            Ok(WaitStatus::StillAlive) => {}
            Ok(_) => {}
            Err(Errno::EINTR) => continue,
            Err(Errno::ECHILD) => break,
            Err(_) => break,
        }

        if SHIM_STOP_REQUESTED.load(Ordering::Acquire) {
            if !sent_sigterm {
                sent_sigterm = true;
                if let Ok(sigterm) = Signal::try_from("SIGTERM") {
                    let _ = container.kill(sigterm, false);
                }
                kill_deadline = Some(Instant::now() + stop_grace);
            } else if !sent_sigkill && kill_deadline.is_some_and(|d| Instant::now() >= d) {
                sent_sigkill = true;
                if let Ok(sigkill) = Signal::try_from("SIGKILL") {
                    let _ = container.kill(sigkill, true);
                }
            }
        }

        std::thread::sleep(WAIT_POLL_INTERVAL);
    }

    // Ensure no lingering child processes inside the container cgroup hold the
    // log pipe write end open before joining the log thread.
    if let Ok(sigkill) = Signal::try_from("SIGKILL") {
        let _ = container.kill(sigkill, true);
    }

    // Wait for log thread to hit EOF and flush final bytes to disk.
    if let Some(thread) = log_thread {
        let _ = thread.join();
    }

    // Clean up OCI state/cgroup and unmount `rootfs/` (preserving `upper/`).
    let deleted = container.delete(true);
    teardown_runtime_dir(&bundle)?;
    deleted.map_err(|e| ContainerError::Runtime(format!("shim OCI teardown failed: {e}")))?;
    Ok(exit_code)
}

#[cfg(test)]
mod tests {
    use super::{
        ACTIVE_LOG_FILE, ContainerRuntime, DEFAULT_LOG_MAX_FILES, RotatingLogWriter,
        parse_handshake_pid, read_rotated_logs,
    };
    use std::path::PathBuf;

    #[test]
    fn parses_handshake_pid() {
        assert_eq!(parse_handshake_pid("OK 12345\n"), Some(12345));
        assert_eq!(parse_handshake_pid("OK 0\n"), None);
        assert_eq!(parse_handshake_pid("ERR nope\n"), None);
    }

    #[test]
    fn rotating_log_caps_file_count_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let log_dir = dir.path().join("logs");

        // 3 files max, 5 bytes each -> max 15 bytes retained.
        let mut writer = RotatingLogWriter::open(log_dir.clone(), 5, 3).unwrap();
        writer.write_chunk(b"11111222223333344444").unwrap();
        drop(writer);

        assert!(log_dir.join(ACTIVE_LOG_FILE).exists());
        assert!(log_dir.join(format!("{ACTIVE_LOG_FILE}.1")).exists());
        assert!(log_dir.join(format!("{ACTIVE_LOG_FILE}.2")).exists());
        assert!(!log_dir.join(format!("{ACTIVE_LOG_FILE}.3")).exists());

        for name in [
            ACTIVE_LOG_FILE.to_string(),
            format!("{ACTIVE_LOG_FILE}.1"),
            format!("{ACTIVE_LOG_FILE}.2"),
        ] {
            let len = std::fs::metadata(log_dir.join(name)).unwrap().len();
            assert!(len <= 5, "rotated log file exceeded max size: {len}");
        }

        assert_eq!(read_rotated_logs(&log_dir, 3, None), "222223333344444");
        assert_eq!(read_rotated_logs(&log_dir, 3, Some(7)), "3344444");
    }

    #[test]
    fn rotating_log_appends_across_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let log_dir = dir.path().join("logs");

        {
            let mut w =
                RotatingLogWriter::open(log_dir.clone(), 10, DEFAULT_LOG_MAX_FILES).unwrap();
            w.write_chunk(b"run1\n").unwrap();
        }
        {
            let mut w =
                RotatingLogWriter::open(log_dir.clone(), 10, DEFAULT_LOG_MAX_FILES).unwrap();
            w.write_chunk(b"run2\n").unwrap();
        }
        assert_eq!(read_rotated_logs(&log_dir, DEFAULT_LOG_MAX_FILES, None), "run1\nrun2\n");
    }

    #[tokio::test]
    async fn state_returns_none_for_unknown_container() {
        let root = tempfile::tempdir().unwrap();
        let runtime = ContainerRuntime::with_helper_exe(root.path(), PathBuf::from("/bin/true"));
        assert_eq!(runtime.state("does-not-exist").await.unwrap(), None);
        assert!(runtime.list_states().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn stop_and_remove_preserve_then_delete_upper_and_logs() {
        let root = tempfile::tempdir().unwrap();
        let runtime = ContainerRuntime::with_helper_exe(root.path(), PathBuf::from("/bin/true"));
        let bundle_dir = runtime.bundles_dir().join("app1");
        let upper = bundle_dir.join("upper");
        std::fs::create_dir_all(&upper).unwrap();
        std::fs::write(upper.join("state.txt"), b"persist").unwrap();
        std::fs::write(bundle_dir.join("config.json"), b"{}").unwrap();

        let log_dir = runtime.logs_dir().join("app1");
        let mut w = RotatingLogWriter::open(log_dir.clone(), 1024, DEFAULT_LOG_MAX_FILES).unwrap();
        w.write_chunk(b"hello log\n").unwrap();
        drop(w);

        runtime.stop("app1", std::time::Duration::from_secs(1)).await.unwrap();
        assert!(!bundle_dir.join("config.json").exists());
        assert_eq!(std::fs::read_to_string(upper.join("state.txt")).unwrap(), "persist");
        assert_eq!(runtime.logs("app1", None).await, "hello log\n");

        runtime.remove("app1", false).await.unwrap();
        assert!(!bundle_dir.exists());
        assert!(!log_dir.exists());
        assert_eq!(runtime.logs("app1", None).await, "");
    }

    #[test]
    fn exec_pty_helpers_configure_raw_mode_onlcr_and_winsize() {
        use super::{enable_pty_onlcr, set_fd_raw_mode, sync_pty_winsize};
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

        let open_pair = || -> (OwnedFd, OwnedFd) {
            unsafe {
                let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
                assert!(m >= 0);
                let master = OwnedFd::from_raw_fd(m);
                assert_eq!(libc::grantpt(master.as_raw_fd()), 0);
                assert_eq!(libc::unlockpt(master.as_raw_fd()), 0);
                let mut name = [0 as libc::c_char; 128];
                assert_eq!(libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len()), 0);
                let s = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
                assert!(s >= 0);
                (master, OwnedFd::from_raw_fd(s))
            }
        };

        let (outer_m, outer_s) = open_pair();
        let (inner_m, _inner_s) = open_pair();

        // 1. Raw mode clears ISIG / ICANON / ECHO so Ctrl+C (0x03) passes through untouched.
        set_fd_raw_mode(outer_s.as_raw_fd());
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(outer_s.as_raw_fd(), &mut t), 0);
            assert_eq!(t.c_lflag & (libc::ISIG | libc::ICANON | libc::ECHO), 0);
        }

        // 2. enable_pty_onlcr restores OPOST | ONLCR even after raw mode cleared it.
        set_fd_raw_mode(inner_m.as_raw_fd());
        enable_pty_onlcr(inner_m.as_raw_fd());
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(inner_m.as_raw_fd(), &mut t), 0);
            assert_eq!(t.c_oflag & (libc::OPOST | libc::ONLCR), libc::OPOST | libc::ONLCR);
        }

        // 3. sync_pty_winsize propagates rows/cols from outer PTY to inner PTY.
        unsafe {
            let ws = libc::winsize {
                ws_row: 42,
                ws_col: 132,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            assert_eq!(libc::ioctl(outer_m.as_raw_fd(), libc::TIOCSWINSZ, &ws), 0);
        }
        sync_pty_winsize(outer_s.as_raw_fd(), inner_m.as_raw_fd());
        unsafe {
            let mut got: libc::winsize = std::mem::zeroed();
            assert_eq!(libc::ioctl(inner_m.as_raw_fd(), libc::TIOCGWINSZ, &mut got), 0);
            assert_eq!((got.ws_row, got.ws_col), (42, 132));
        }
    }

    #[test]
    fn cancelled_reset_keeps_lock_until_blocking_cleanup_finishes() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let root = tempfile::tempdir().unwrap();
            let runtime = ContainerRuntime::with_helper_exe(root.path(), "/bin/true".into());
            let lock = runtime.container_lock("app");
            let (release, wait) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || wait.recv());
            // Poll the reset through lock acquisition and queue the blocking
            // cleanup behind the blocker. Dropping the future simulates disconnect.
            tokio::select! {
                biased;
                result = runtime.reset_rootfs("app") => panic!("unexpected early completion {result:?}"),
                _ = std::future::ready(()) => {}
            }
            assert!(lock.try_lock().is_err());
            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            let _guard = lock.lock().await;
        });
    }

    #[tokio::test]
    async fn reset_rootfs_clears_upper_and_keeps_logs() {
        let root = tempfile::tempdir().unwrap();
        let rt = super::ContainerRuntime::new(root.path()).unwrap();
        let id = "reset-test";
        let bundle = rt.bundle_dir(id).unwrap();
        let upper = bundle.join("upper");
        let work = bundle.join("work");
        let log_dir = rt.container_log_dir(id);
        std::fs::create_dir_all(&upper).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(upper.join("state.bin"), b"1234567890").unwrap();
        std::fs::write(log_dir.join(super::ACTIVE_LOG_FILE), b"keep-me\n").unwrap();

        assert_eq!(rt.upper_size_bytes(id).await, Some(10));
        rt.reset_rootfs(id).await.unwrap();
        assert_eq!(rt.upper_size_bytes(id).await, None);
        assert!(!upper.exists());
        assert!(!work.exists());
        assert_eq!(rt.logs(id, None).await, "keep-me\n");
    }
}
