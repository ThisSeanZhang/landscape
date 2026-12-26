//! Assemble an OCI runtime bundle (`rootfs/` + `config.json`) from a pulled
//! image and a [`ContainerConfig`].
//!
//! The container rootfs is a per-container overlayfs whose lower layers are the
//! shared, read-only per-layer directories from [`PulledImage::layers`]. The
//! lowerdir list is reversed so the topmost image layer wins. overlayfs is
//! required: image layers carry `trusted.overlay.*` whiteout metadata, so a
//! plain recursive copy would resolve deletions incorrectly.
//!
//! Networking is not handled here. When `BundleOptions::netns_path` is set the
//! container joins that existing network namespace, otherwise it gets a fresh
//! one.
//!
//! The generated spec targets libcontainer (youki core), which interprets
//! `SCMP_CMP_MASKED_EQ` operands in the opposite order from runc/crun.
//!
//! The libcontainer dependency must enable its `cgroupsv2_devices` feature (or
//! the `systemd` feature, which implies it) for `linux.resources.devices` to be
//! enforced on cgroup v2.

use std::{
    collections::{BTreeMap, HashMap},
    io::Write as _,
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Component, Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use landscape_common::system::container::ContainerConfig;
use oci_spec::runtime::{
    Arch, Capabilities, Capability, LinuxBuilder, LinuxCapabilitiesBuilder, LinuxCpuBuilder,
    LinuxDevice, LinuxDeviceBuilder, LinuxDeviceCgroup, LinuxDeviceCgroupBuilder, LinuxDeviceType,
    LinuxMemoryBuilder, LinuxNamespace, LinuxNamespaceBuilder, LinuxNamespaceType,
    LinuxPidsBuilder, LinuxResourcesBuilder, LinuxSeccomp, LinuxSeccompAction, LinuxSeccompArg,
    LinuxSeccompArgBuilder, LinuxSeccompBuilder, LinuxSeccompOperator, LinuxSyscallBuilder,
    MountBuilder, ProcessBuilder, RootBuilder, Spec, SpecBuilder, UserBuilder,
};
use serde::Deserialize;

use crate::{
    error::{ContainerError, ContainerResult},
    image::PulledImage,
    user::{self, UserIdentity},
};

/// OCI runtime spec version written to `config.json`.
const OCI_VERSION: &str = "1.0.2";
/// Linux `HOST_NAME_MAX`, excluding the trailing NUL.
const HOSTNAME_MAX_BYTES: usize = 64;
/// Docker's default seccomp profile, vendored from
/// <https://github.com/moby/profiles/blob/main/seccomp/default.json>
/// (Copyright The Moby Authors, Apache-2.0).
const DEFAULT_SECCOMP_PROFILE: &str = include_str!("seccomp_default.json");
/// Marker written by the image store once a layer directory is complete.
const LAYER_READY: &str = ".ready";

/// A bind mount injected into the container's `/ld_unix_link`.
#[derive(Debug, Clone)]
pub struct UnixLinkMount {
    pub source: PathBuf,
    pub target: String,
}

/// Options that the service layer controls when building a bundle.
#[derive(Debug, Clone, Default)]
pub struct BundleOptions {
    /// Existing network namespace to join (`/run/netns/ld-<id>`).
    pub netns_path: Option<PathBuf>,
    /// Optional bind mount used by the in-container registration helper.
    pub unix_link: Option<UnixLinkMount>,
    /// Capabilities added on top of the default set (e.g. `CAP_NET_ADMIN`).
    pub extra_caps: Vec<String>,
    /// Linux sysctls applied inside the container.
    pub sysctls: BTreeMap<String, String>,
    pub hostname: Option<String>,
    /// Nameserver written to the container's `/etc/resolv.conf`. The service
    /// layer sets this to the host-side peer IP (veth) or bridge gateway.
    pub dns_server: Option<String>,
    /// Explicitly resolved run-as identity; when set it always wins.
    ///
    /// Leave it `None` to resolve `config.security.run_as`, then the image's
    /// own `User` against the image rootfs, falling back to `landscape-app`.
    /// Root still needs `security.run_as_root`.
    pub run_as: Option<UserIdentity>,
    /// Optional explicit cgroups path (defaults to `/landscape-containers/<container_id>`).
    pub cgroups_path: Option<PathBuf>,
}

/// An active OCI runtime bundle on disk.
///
/// The container's writable overlay layer (`upper/` and `work/`) lives under
/// `dir` and survives [`Bundle::teardown`]. Only [`Bundle::destroy`] (or
/// [`remove_container_dir`]) deletes the persistent writable layer.
#[derive(Debug)]
pub struct Bundle {
    pub dir: PathBuf,
    pub rootfs: PathBuf,
    // Opened source descriptors captured at bundle build time so runtime can
    // record their `(st_dev, st_ino)` identities without re-stating by path.
    pub(crate) sources: std::collections::HashMap<PathBuf, std::os::fd::OwnedFd>,
}

impl Bundle {
    /// Unmount the overlay rootfs and remove ephemeral runtime files
    /// (`config.json`, `rootfs/`), **preserving** the persistent writable
    /// layer (`upper/`, `work/`) so the container can be restarted later.
    pub fn teardown(self) -> ContainerResult<()> {
        teardown_runtime_dir(&self.dir)
    }

    /// Unmount the overlay (if any) and delete the entire container directory,
    /// including its persistent writable layer (`upper/`, `work/`).
    pub fn destroy(self) -> ContainerResult<()> {
        remove_container_dir(&self.dir)
    }
}

/// Strictly unmount `rootfs` using `MNT_DETACH`.
///
/// Only `EINVAL` (not a mount point) and `ENOENT` (does not exist) are
/// ignored; any other error aborts cleanup so we never recurse into a still-
/// mounted filesystem.
fn unmount_rootfs(rootfs: &Path) -> ContainerResult<()> {
    if !rootfs.try_exists()? {
        return Ok(());
    }
    match nix::mount::umount2(rootfs, nix::mount::MntFlags::MNT_DETACH) {
        Ok(()) | Err(nix::errno::Errno::EINVAL) | Err(nix::errno::Errno::ENOENT) => Ok(()),
        Err(error) => Err(ContainerError::Io(std::io::Error::from(error))),
    }
}

/// Detach a mounted overlay rootfs and remove ephemeral runtime files
/// (`config.json` and `rootfs/`), while preserving `upper/` and `work/`.
pub fn teardown_runtime_dir(dir: &Path) -> ContainerResult<()> {
    let rootfs = dir.join("rootfs");
    unmount_rootfs(&rootfs)?;
    if rootfs.exists() {
        match std::fs::remove_dir(&rootfs) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let config_json = dir.join("config.json");
    match std::fs::remove_file(&config_json) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Detach a possibly-mounted overlay rootfs, then remove the entire container
/// directory including its persistent `upper/` and `work/` directories.
///
/// Safe to call on a stale container directory left behind by a previous process.
pub fn remove_container_dir(dir: &Path) -> ContainerResult<()> {
    teardown_runtime_dir(dir)?;
    match std::fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Backwards-compatible alias for [`remove_container_dir`].
pub fn cleanup_bundle_dir(dir: &Path) -> ContainerResult<()> {
    remove_container_dir(dir)
}

/// Tear down any active runtime mount and delete the persistent writable
/// overlay directories (`upper/` and `work/`), keeping the container directory
/// and logs intact.
pub fn reset_writable_layer(dir: &Path) -> ContainerResult<()> {
    teardown_runtime_dir(dir)?;
    for sub in ["upper", "work"] {
        let path = dir.join(sub);
        match std::fs::remove_dir_all(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Compute total regular-file byte size under `path` using descriptor-relative
/// depth-first traversal (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS)`), bounding simultaneously open descriptors to
/// `O(MAX_DEPTH)` (`MAX_DEPTH = 64` directory fds plus active `read_dir`
/// streams) regardless of tree width.
/// Returns `None` if `path` does not exist or is not a real directory.
pub fn dir_disk_usage_bytes(path: &Path) -> Option<u64> {
    use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2};
    use nix::sys::stat::{Mode, SFlag, fstat};
    use std::os::fd::{AsRawFd as _, OwnedFd};

    const MAX_ENTRIES: usize = 200_000;
    const MAX_DEPTH: usize = 64;

    fn walk(
        dir_fd: &OwnedFd,
        depth: usize,
        opath_how: OpenHow,
        dir_how: OpenHow,
        total: &mut u64,
        visited: &mut usize,
    ) {
        let proc_dir = PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()));
        let Ok(entries) = std::fs::read_dir(&proc_dir) else {
            return;
        };
        for entry in entries.flatten() {
            *visited += 1;
            if *visited > MAX_ENTRIES {
                return;
            }
            let raw_name = entry.file_name();
            let Ok(child_fd) = openat2(dir_fd, raw_name.as_os_str(), opath_how) else {
                continue;
            };
            let Ok(stat) = fstat(&child_fd) else {
                continue;
            };
            drop(child_fd);
            let fmt = stat.st_mode & SFlag::S_IFMT.bits();
            if fmt == SFlag::S_IFDIR.bits() {
                if depth < MAX_DEPTH
                    && let Ok(sub_fd) = openat2(dir_fd, raw_name.as_os_str(), dir_how)
                {
                    walk(&sub_fd, depth + 1, opath_how, dir_how, total, visited);
                }
            } else if fmt == SFlag::S_IFREG.bits() {
                *total = total.saturating_add(u64::try_from(stat.st_size).unwrap_or(0));
            }
        }
    }

    let root_fd = open(
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()?;

    let opath_how = OpenHow::new()
        .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
        .mode(Mode::empty())
        .resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_MAGICLINKS,
        );
    let dir_how = OpenHow::new()
        .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
        .mode(Mode::empty())
        .resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_MAGICLINKS,
        );

    let mut total: u64 = 0;
    let mut visited: usize = 0;
    walk(&root_fd, 0, opath_how, dir_how, &mut total, &mut visited);
    Some(total)
}

static BUNDLE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Write `bytes` atomically with `0o600` permissions (temp file + rename) so
/// sensitive runtime config (such as `process.env`) is never world-readable.
fn write_file_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let seq = BUNDLE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".config.json.tmp-{}-{seq}", std::process::id()));
    let write_res = (|| {
        let mut file =
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        file.write_all(bytes)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
    })();
    if let Err(error) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&tmp);
            Err(error)
        }
    }
}

/// Prepare (or re-prepare) the OCI runtime bundle for `container_id` under
/// `bundles_root`.
///
/// If an earlier runtime mount exists it is torn down first, **without**
/// deleting the container's persistent `upper/` writable layer.
pub fn build_bundle(
    bundles_root: &Path,
    container_id: &str,
    image: &PulledImage,
    config: &ContainerConfig,
    options: &BundleOptions,
) -> ContainerResult<Bundle> {
    validate_container_id(container_id)?;
    landscape_common::system::container::store::validate_mounts(config)
        .map_err(ContainerError::Runtime)?;
    let dir = bundles_root.join(container_id);
    if dir.exists() {
        teardown_runtime_dir(&dir)?;
    }
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;

    let result = (|| {
        let (pinned, sources) = prepare_bind_mounts(config)?;
        let rootfs = materialize_rootfs(&image.layers, &dir, config.security.no_new_privileges)?;

        // The image's `User` is resolved against the mounted rootfs, so the
        // spec must be built after the overlay is in place.
        let run_as = resolve_identity(image, config, options, &rootfs)?;
        let hostname = resolve_hostname(config, options)?;
        let spec = build_spec_for(container_id, image, &pinned, options, &run_as, &hostname)?;
        write_container_files(&rootfs, &hostname, options.dns_server.as_deref())?;
        let spec_json = serde_json::to_vec_pretty(&spec)?;
        write_file_atomic(&dir.join("config.json"), &spec_json)?;
        Ok::<_, ContainerError>((rootfs, sources))
    })();

    match result {
        Ok((rootfs, sources)) => Ok(Bundle { dir, rootfs, sources }),
        Err(error) => {
            let _ = teardown_runtime_dir(&dir);
            Err(error)
        }
    }
}

fn prepare_bind_mounts(
    config: &ContainerConfig,
) -> ContainerResult<(ContainerConfig, std::collections::HashMap<PathBuf, std::os::fd::OwnedFd>)> {
    let mut sources = std::collections::HashMap::new();
    let mut pinned = config.clone();
    for mount in &mut pinned.mounts {
        let (source, target) = validate_bind_mount(&mount.source, &mount.target)?;
        let fd = open_bind_source(&source, mount.create_source, nix::fcntl::OFlag::O_PATH)?;
        // Write the validated host path instead of `/proc/<pid>/fd/<n>`:
        // libcontainer runs `open_tree(OPEN_TREE_CLONE)` inside a new mount
        // namespace, where the kernel rejects cross-mntns procfs fds with EINVAL.
        mount.source = source
            .to_str()
            .ok_or_else(|| ContainerError::Runtime("non-UTF-8 bind mount source".into()))?
            .to_string();
        if sources.insert(target, fd).is_some() {
            return Err(ContainerError::Runtime("duplicate mount destination".into()));
        }
    }

    // Only the implicit timezone source may follow the system symlink.
    let timezone = Path::new("/etc/localtime");
    if pinned.sync_timezone && !sources.contains_key(timezone) && timezone.try_exists()? {
        let canon = timezone.canonicalize()?;
        let fd = open_bind_source(&canon, false, nix::fcntl::OFlag::O_PATH)?;
        pinned.mounts.push(landscape_common::system::container::MountSpec {
            source: canon
                .to_str()
                .ok_or_else(|| ContainerError::Runtime("non-UTF-8 timezone path".into()))?
                .to_string(),
            target: "/etc/localtime".into(),
            readonly: true,
            create_source: false,
        });
        sources.insert(timezone.to_owned(), fd);
    }
    pinned.sync_timezone = false;
    Ok((pinned, sources))
}

/// Reject ids that could escape `bundles_root` or corrupt mount options.
pub(crate) fn validate_container_id(container_id: &str) -> ContainerResult<()> {
    let valid = !container_id.is_empty()
        && container_id.len() <= 128
        && container_id != "."
        && container_id != ".."
        && container_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'));
    if valid {
        Ok(())
    } else {
        Err(ContainerError::Runtime(format!("invalid container id: {container_id:?}")))
    }
}

/// Compose the overlayfs `lowerdir` option from per-layer directories.
///
/// `layers` is ordered base -> top, while overlayfs expects the leftmost
/// `lowerdir` to be the highest priority, so the list is reversed.
fn overlay_lowerdir(layers: &[PathBuf]) -> ContainerResult<String> {
    if layers.is_empty() {
        return Err(ContainerError::Unsupported("image has no layers".to_string()));
    }

    let mut parts = Vec::with_capacity(layers.len());
    for layer in layers.iter().rev() {
        parts.push(overlay_list_path(layer)?);
    }
    Ok(parts.join(":"))
}

/// Encode one layer path inside the colon-separated `lowerdir` option.
fn overlay_list_path(path: &Path) -> ContainerResult<String> {
    let raw = overlay_single_path(path, "layer")?;
    Ok(escape_overlay_path(&raw))
}

/// Encode a standalone overlayfs option value (e.g. `upperdir=`).
///
/// These are not colon-separated, so `:` and `\` are literal characters here.
fn overlay_single_path(path: &Path, kind: &str) -> ContainerResult<String> {
    let raw = path.to_str().ok_or_else(|| {
        ContainerError::Unsupported(format!("non-UTF-8 {kind} path: {}", path.display()))
    })?;
    if raw.contains(',') {
        return Err(ContainerError::Unsupported(format!(
            "{kind} path contains a comma, which overlayfs mount options cannot express: {raw}"
        )));
    }
    Ok(raw.to_string())
}

/// Escape `:` and `\` so overlayfs treats them as literal path characters.
fn escape_overlay_path(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == ':' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn materialize_rootfs(
    layers: &[PathBuf],
    bundle_dir: &Path,
    no_new_privileges: bool,
) -> ContainerResult<PathBuf> {
    let merged = bundle_dir.join("rootfs");
    let upper = bundle_dir.join("upper");
    let work = bundle_dir.join("work");
    std::fs::create_dir_all(&merged)?;
    std::fs::create_dir_all(&upper)?;
    std::fs::create_dir_all(&work)?;

    for layer in layers {
        let ready = layer.is_dir()
            && (layer.parent().is_some_and(|p| p.join(LAYER_READY).exists())
                || layer.join(LAYER_READY).exists());
        if !ready {
            return Err(ContainerError::Unsupported(format!(
                "image layer is missing or incomplete: {}",
                layer.display()
            )));
        }
    }

    let lowerdir = overlay_lowerdir(layers)?;
    let upper = overlay_single_path(&upper, "upper")?;
    let work = overlay_single_path(&work, "work")?;
    let data = format!("lowerdir={lowerdir},upperdir={upper},workdir={work}");
    let mut mount_flags = nix::mount::MsFlags::MS_NODEV;
    if no_new_privileges {
        mount_flags |= nix::mount::MsFlags::MS_NOSUID;
    }
    nix::mount::mount(
        Some("overlay"),
        merged.as_path(),
        Some("overlay"),
        mount_flags,
        Some(data.as_str()),
    )
    .map_err(|error| {
        ContainerError::Unsupported(format!(
            "overlayfs mount failed; overlayfs is required for container rootfs: {error}"
        ))
    })?;

    Ok(merged)
}

/// Write a minimal `/etc/resolv.conf` pointing at the host-side nameserver.
///
/// The file is written through the overlay mount, so it lands in the per
/// container upper layer and the shared image layers are never modified.
fn write_resolv_conf(rootfs: &Path, nameserver: &str) -> ContainerResult<()> {
    let nameserver: std::net::IpAddr = nameserver.trim().parse().map_err(|_| {
        ContainerError::Runtime(format!("invalid dns server address: {nameserver:?}"))
    })?;

    // `rootfs` access is symlink-safe: an image-supplied `/etc` symlink must
    // never make this write escape to the host filesystem.
    let content = format!("nameserver {nameserver}\n");
    crate::rootfs::write_file(
        rootfs,
        Path::new("etc/resolv.conf"),
        content.as_bytes(),
        rootfs_file_mode(),
    )
}

/// Resolve who the container runs as.
///
/// Precedence:
/// 1. Explicit `options.run_as` (already resolved by the caller)
/// 2. `config.security.run_as` (resolved against host NSS / numeric id)
/// 3. Image `User` (resolved against `<rootfs>/etc/passwd` + `/etc/group`)
/// 4. Dedicated `landscape-app` default identity
///
/// Root (`uid == 0 || gid == 0`) still requires `config.security.run_as_root`.
fn resolve_identity(
    image: &PulledImage,
    config: &ContainerConfig,
    options: &BundleOptions,
    rootfs: &Path,
) -> ContainerResult<UserIdentity> {
    let identity = if let Some(identity) = &options.run_as {
        identity.clone()
    } else if let Some(spec) =
        config.security.run_as.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        user::resolve(spec)?
    } else if let Some(user_spec) = image.user().map(str::trim).filter(|user| !user.is_empty()) {
        user::resolve_in_image(user_spec, rootfs)?
    } else {
        user::default_identity()
    };

    user::ensure_identity(identity, config.security.run_as_root)
}

#[cfg(test)]
fn build_spec(
    image: &PulledImage,
    config: &ContainerConfig,
    options: &BundleOptions,
    run_as: UserIdentity,
) -> ContainerResult<Spec> {
    let hostname = resolve_hostname(config, options)?;
    build_spec_for(&hostname, image, config, options, &run_as, &hostname)
}

fn build_spec_for(
    container_id: &str,
    image: &PulledImage,
    config: &ContainerConfig,
    options: &BundleOptions,
    run_as: &UserIdentity,
    hostname: &str,
) -> ContainerResult<Spec> {
    let args = resolve_args(image, config);
    if args.is_empty() {
        return Err(ContainerError::Runtime(
            "image has no entrypoint/cmd and no args were provided".to_string(),
        ));
    }

    let (uid, gid) = (run_as.uid, run_as.gid);
    let env = resolve_env(image, config)?;
    let cwd = resolve_working_dir(image, config)?;

    // Root keeps the broad default set. Non-root starts empty and only gets
    // explicitly requested capabilities, granted through ambient caps.
    // Validate `cap_drop` and apply drops *before* adds so `cap_drop: ["ALL"]`
    // + `cap_add: ["NET_BIND_SERVICE"]` works per Docker/OCI convention.
    let mut caps = if uid == 0 { default_caps() } else { Vec::new() };
    for drop in &config.security.cap_drop {
        let normalized = normalize_cap(drop);
        if normalized == "CAP_ALL" {
            caps.clear();
        } else {
            validate_capability_name(&normalized)?;
            remove_cap(&mut caps, &normalized);
        }
    }
    for extra in options.extra_caps.iter().chain(config.security.cap_add.iter()) {
        push_cap(&mut caps, extra);
    }
    let cap_names = caps;
    let caps = parse_capabilities(&cap_names)?;

    let capabilities = if uid == 0 {
        LinuxCapabilitiesBuilder::default()
            .bounding(caps.clone())
            .effective(caps.clone())
            .permitted(caps.clone())
            .inheritable(Capabilities::new())
            .ambient(Capabilities::new())
            .build()
            .map_err(oci_err)?
    } else {
        LinuxCapabilitiesBuilder::default()
            .bounding(caps.clone())
            .effective(caps.clone())
            .permitted(caps.clone())
            .inheritable(caps.clone())
            .ambient(caps.clone())
            .build()
            .map_err(oci_err)?
    };

    let mut user_builder = UserBuilder::default().uid(uid).gid(gid);
    if !run_as.additional_gids.is_empty() {
        user_builder = user_builder.additional_gids(run_as.additional_gids.clone());
    }
    let user = user_builder.build().map_err(oci_err)?;
    let process = ProcessBuilder::default()
        .terminal(false)
        .user(user)
        .args(args)
        .env(env)
        .cwd(cwd)
        .capabilities(capabilities)
        .no_new_privileges(config.security.no_new_privileges)
        .build()
        .map_err(oci_err)?;

    let root = RootBuilder::default()
        .path("rootfs")
        .readonly(config.security.readonly_rootfs)
        .build()
        .map_err(oci_err)?;

    let shm_size_opt = match config.shm_size_bytes {
        Some(bytes) => {
            validate_tmpfs_size(bytes, "shm_size_bytes")?;
            format!("size={bytes}")
        }
        None => "size=65536k".to_string(),
    };
    let mut mounts = vec![
        mount_config("/proc", "proc", "proc", &["nosuid", "noexec", "nodev"])?,
        mount_config(
            "/dev",
            "tmpfs",
            "tmpfs",
            &["nosuid", "strictatime", "mode=755", "size=65536k"],
        )?,
        mount_config(
            "/dev/pts",
            "devpts",
            "devpts",
            &["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"],
        )?,
        mount_config(
            "/dev/shm",
            "tmpfs",
            "shm",
            &["nosuid", "noexec", "nodev", "mode=1777", &shm_size_opt],
        )?,
        mount_config("/sys", "sysfs", "sysfs", &["nosuid", "noexec", "nodev", "ro"])?,
        mount_config(
            "/sys/fs/cgroup",
            "cgroup",
            "cgroup",
            &["nosuid", "noexec", "nodev", "relatime", "ro"],
        )?,
    ];

    // Custom tmpfs mounts (e.g. /tmp, /run when readonly_rootfs is enabled).
    let user_start = mounts.len();
    for tmpfs in &config.tmpfs {
        let target = validate_mount_target(&tmpfs.target)?;
        let mut opts = vec!["nosuid".to_string(), "nodev".to_string()];
        if tmpfs.noexec {
            opts.push("noexec".to_string());
        }
        if let Some(size) = tmpfs.size_bytes {
            validate_tmpfs_size(size, "tmpfs size_bytes")?;
            opts.push(format!("size={size}"));
        }
        if let Some(mode) = tmpfs.mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            validate_octal_mode(mode)?;
            opts.push(format!("mode={mode}"));
        }
        mounts.push(
            MountBuilder::default()
                .destination(target)
                .typ("tmpfs")
                .source("tmpfs")
                .options(opts)
                .build()
                .map_err(oci_err)?,
        );
    }

    let mut user_mounts: Vec<(PathBuf, PathBuf, bool)> = Vec::with_capacity(config.mounts.len());
    let mut has_localtime_mount = false;
    for mount in &config.mounts {
        let (source, target) = validate_bind_mount(&mount.source, &mount.target)?;
        if target == Path::new("/etc/localtime") {
            has_localtime_mount = true;
        }
        user_mounts.push((source, target, mount.readonly));
    }
    if config.sync_timezone && !has_localtime_mount && Path::new("/etc/localtime").exists() {
        user_mounts.push((PathBuf::from("/etc/localtime"), PathBuf::from("/etc/localtime"), true));
    }

    for (source, target, readonly) in user_mounts {
        let mut opts = vec![
            "rbind".to_string(),
            "rprivate".to_string(),
            "nosuid".to_string(),
            "nodev".to_string(),
        ];
        opts.push(if readonly { "ro".to_string() } else { "rw".to_string() });
        mounts.push(
            MountBuilder::default()
                .destination(target)
                .typ("bind")
                .source(source)
                .options(opts)
                .build()
                .map_err(oci_err)?,
        );
    }
    let mut destinations = std::collections::HashSet::new();
    for m in &mounts[user_start..] {
        if !destinations.insert(m.destination()) {
            return Err(ContainerError::Runtime(format!(
                "duplicate mount destination: {:?}",
                m.destination()
            )));
        }
    }
    mounts[user_start..].sort_by_key(|m| m.destination().components().count());
    if let Some(unix_link) = &options.unix_link {
        let source_str = unix_link.source.to_str().ok_or_else(|| {
            ContainerError::Runtime("non-UTF-8 unix_link source path".to_string())
        })?;
        let (source, target) = validate_bind_mount(source_str, &unix_link.target)?;
        mounts.push(
            MountBuilder::default()
                .destination(target)
                .typ("bind")
                .source(source)
                .options(vec![
                    "rbind".to_string(),
                    "rprivate".to_string(),
                    "nosuid".to_string(),
                    "nodev".to_string(),
                    "ro".to_string(),
                ])
                .build()
                .map_err(oci_err)?,
        );
    }

    let mut namespaces = Vec::with_capacity(6);
    for namespace_type in [
        LinuxNamespaceType::Pid,
        LinuxNamespaceType::Ipc,
        LinuxNamespaceType::Uts,
        LinuxNamespaceType::Mount,
        LinuxNamespaceType::Cgroup,
    ] {
        namespaces.push(namespace(namespace_type, None)?);
    }
    let network = match &options.netns_path {
        Some(path) => {
            if !path.is_absolute() {
                return Err(ContainerError::Runtime(format!(
                    "netns_path must be absolute: {}",
                    path.display()
                )));
            }
            namespace(LinuxNamespaceType::Network, Some(path.clone()))?
        }
        None => namespace(LinuxNamespaceType::Network, None)?,
    };
    namespaces.push(network);

    let devices = default_devices()?;
    let device_rules = device_cgroup_rules(&devices)?;
    let mut resources_builder = LinuxResourcesBuilder::default().devices(device_rules);

    let res = &config.resources;
    if res.memory_limit_bytes.is_some() || res.memory_swap_bytes.is_some() {
        let mut mem_builder = LinuxMemoryBuilder::default();
        if let Some(limit) = res.memory_limit_bytes {
            if limit == 0 || limit > i64::MAX as u64 {
                return Err(ContainerError::Runtime("invalid memory_limit_bytes".to_string()));
            }
            mem_builder = mem_builder.limit(limit as i64);
        }
        if let Some(swap) = res.memory_swap_bytes {
            if swap == 0 || swap > i64::MAX as u64 {
                return Err(ContainerError::Runtime("invalid memory_swap_bytes".to_string()));
            }
            if let Some(limit) = res.memory_limit_bytes
                && swap < limit
            {
                return Err(ContainerError::Runtime(
                    "memory_swap_bytes must be >= memory_limit_bytes".to_string(),
                ));
            }
            mem_builder = mem_builder.swap(swap as i64);
        }
        resources_builder = resources_builder.memory(mem_builder.build().map_err(oci_err)?);
    }
    if let Some(millicores) = res.cpu_quota_millicores {
        if millicores == 0 {
            return Err(ContainerError::Runtime("cpu_quota_millicores must be > 0".to_string()));
        }
        const CPU_PERIOD_US: u64 = 100_000;
        let quota_us = (millicores as i64).saturating_mul(100);
        let cpu = LinuxCpuBuilder::default()
            .period(CPU_PERIOD_US)
            .quota(quota_us)
            .build()
            .map_err(oci_err)?;
        resources_builder = resources_builder.cpu(cpu);
    }
    if let Some(pids_limit) = res.pids_limit {
        if pids_limit <= 0 {
            return Err(ContainerError::Runtime("pids_limit must be > 0".to_string()));
        }
        let pids = LinuxPidsBuilder::default().limit(pids_limit).build().map_err(oci_err)?;
        resources_builder = resources_builder.pids(pids);
    }
    let resources = resources_builder.build().map_err(oci_err)?;

    let cgroups_path = options
        .cgroups_path
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("/landscape-containers/{container_id}")));

    let seccomp = default_seccomp(&cap_names)?;
    let mut linux = LinuxBuilder::default()
        .cgroups_path(cgroups_path)
        .namespaces(namespaces)
        .devices(devices)
        .resources(resources)
        .seccomp(seccomp)
        .masked_paths(default_masked_paths());
    if !options.sysctls.is_empty() {
        let sysctls: HashMap<String, String> =
            options.sysctls.iter().map(|(key, value)| (key.clone(), value.clone())).collect();
        linux = linux.sysctl(sysctls);
    }
    let linux = linux.build().map_err(oci_err)?;

    let mut spec = SpecBuilder::default()
        .version(OCI_VERSION)
        .root(root)
        .process(process)
        .mounts(mounts)
        .linux(linux);

    spec = spec.hostname(hostname);
    if !config.labels.is_empty() {
        spec = spec.annotations(config.labels.clone());
    }

    spec.build().map_err(oci_err)
}

fn normalize_absolute_path(raw: &str, kind: &str) -> ContainerResult<PathBuf> {
    landscape_common::system::container::store::normalize_absolute_path(raw, kind)
        .map_err(ContainerError::Runtime)
}

const MIN_TMPFS_BYTES: u64 = 4096;
const MAX_TMPFS_BYTES: u64 = 16 * 1024 * 1024 * 1024;

fn validate_tmpfs_size(bytes: u64, field: &str) -> ContainerResult<()> {
    if !(MIN_TMPFS_BYTES..=MAX_TMPFS_BYTES).contains(&bytes) {
        return Err(ContainerError::Runtime(format!(
            "invalid {field}: {bytes} (must be between {MIN_TMPFS_BYTES} and {MAX_TMPFS_BYTES})"
        )));
    }
    Ok(())
}

fn validate_octal_mode(mode: &str) -> ContainerResult<()> {
    let valid = (3..=4).contains(&mode.len()) && mode.bytes().all(|b| (b'0'..=b'7').contains(&b));
    if !valid {
        return Err(ContainerError::Runtime(format!(
            "invalid tmpfs octal mode: {mode:?} (expected 3-4 octal digits, e.g. '1777')"
        )));
    }
    Ok(())
}

fn resolve_working_dir(image: &PulledImage, config: &ContainerConfig) -> ContainerResult<PathBuf> {
    let raw = config
        .working_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| image.working_dir().map(str::trim).filter(|s| !s.is_empty()));
    match raw {
        Some(dir) => normalize_absolute_path(dir, "working_dir"),
        None => Ok(PathBuf::from("/")),
    }
}

pub fn validate_mount_target(target: &str) -> ContainerResult<PathBuf> {
    landscape_common::system::container::store::validate_mount_target(target)
        .map_err(ContainerError::Runtime)
}

/// Check existing components without creating directories. Sources can appear
/// after a config is saved, so bundle creation must still pin and verify them.
pub fn check_bind_source(source: &str) -> ContainerResult<()> {
    let path = normalize_absolute_path(source, "source")?;
    match open_bind_source(&path, false, nix::fcntl::OFlag::O_PATH) {
        Ok(_) => Ok(()),
        Err(ContainerError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

pub(crate) fn open_bind_source(
    path: &Path,
    create: bool,
    flags: nix::fcntl::OFlag,
) -> ContainerResult<std::os::fd::OwnedFd> {
    use nix::errno::Errno;
    use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2};
    use nix::sys::stat::Mode;
    let io = |e: Errno| ContainerError::Io(e.into());
    let dir_flags = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    let mut parent = open("/", dir_flags, Mode::empty()).map_err(io)?;
    let mut components = path
        .strip_prefix("/")
        .map_err(|_| ContainerError::Runtime("relative mount source".into()))?
        .components()
        .peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(ContainerError::Runtime("invalid mount source".into()));
        };
        let how = OpenHow::new()
            .flags(if components.peek().is_some() { dir_flags } else { flags | OFlag::O_CLOEXEC })
            .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_NO_MAGICLINKS);
        parent = match openat2(&parent, name, how) {
            Err(Errno::ENOENT) if create => {
                match nix::sys::stat::mkdirat(&parent, name, Mode::from_bits_truncate(0o755)) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(e) => return Err(io(e)),
                }
                openat2(&parent, name, how).map_err(io)?
            }
            Err(Errno::ELOOP) => {
                // A create_source destination may not exist yet. Resolve the
                // symlink prefix for display only, never for opening the mount.
                let canonical = path.canonicalize().ok().or_else(|| {
                    let prefix = path.ancestors().nth(components.count())?;
                    let suffix = path.strip_prefix(prefix).ok()?;
                    Some(prefix.canonicalize().ok()?.join(suffix))
                });
                let hint =
                    canonical.map(|canon| format!(" ({})", canon.display())).unwrap_or_default();
                return Err(ContainerError::MountSourceSymlink {
                    path: path.display().to_string(),
                    hint,
                });
            }
            res => res.map_err(io)?,
        };
    }
    if path == Path::new("/") {
        return open("/", flags | OFlag::O_CLOEXEC, Mode::empty()).map_err(io);
    }
    Ok(parent)
}

pub fn validate_bind_mount(source: &str, target: &str) -> ContainerResult<(PathBuf, PathBuf)> {
    let norm_src = normalize_absolute_path(source, "source")?;
    let norm_dst = validate_mount_target(target)?;
    Ok((norm_src, norm_dst))
}

fn mount_config(
    destination: &str,
    typ: &str,
    source: &str,
    options: &[&str],
) -> ContainerResult<oci_spec::runtime::Mount> {
    MountBuilder::default()
        .destination(destination)
        .typ(typ)
        .source(source)
        .options(options.iter().map(|option| option.to_string()).collect::<Vec<_>>())
        .build()
        .map_err(oci_err)
}

fn namespace(
    namespace_type: LinuxNamespaceType,
    path: Option<PathBuf>,
) -> ContainerResult<LinuxNamespace> {
    let mut builder = LinuxNamespaceBuilder::default().typ(namespace_type);
    if let Some(path) = path {
        builder = builder.path(path);
    }
    builder.build().map_err(oci_err)
}

fn oci_err(error: impl std::fmt::Display) -> ContainerError {
    ContainerError::Runtime(format!("oci spec error: {error}"))
}

fn resolve_args(image: &PulledImage, config: &ContainerConfig) -> Vec<String> {
    if let Some(entrypoint) = &config.entrypoint
        && !entrypoint.is_empty()
    {
        // Per OCI/Docker semantics, overriding entrypoint clears the image's
        // default Cmd unless args are also explicitly provided.
        let mut args = entrypoint.clone();
        args.extend(config.args.iter().cloned());
        return args;
    }

    let mut args = image.entrypoint().to_vec();
    let cmd = if config.args.is_empty() { image.cmd().to_vec() } else { config.args.clone() };
    args.extend(cmd);
    args
}

fn resolve_env(image: &PulledImage, config: &ContainerConfig) -> ContainerResult<Vec<String>> {
    let mut merged: Vec<(String, String)> = Vec::new();

    for item in image.env() {
        if let Some((key, value)) = item.split_once('=') {
            merged.retain(|(existing, _)| existing != key);
            merged.push((key.to_string(), value.to_string()));
        }
    }
    let sorted_env: BTreeMap<&String, &String> = config.env.iter().collect();
    for (key, value) in sorted_env {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(ContainerError::Runtime(format!("invalid env key: {key:?}")));
        }
        merged.retain(|(existing, _)| existing != key);
        merged.push((key.clone(), value.clone()));
    }

    if !merged.iter().any(|(key, _)| key == "PATH") {
        merged.push((
            "PATH".to_string(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        ));
    }

    Ok(merged.into_iter().map(|(key, value)| format!("{key}={value}")).collect())
}

fn resolve_hostname(config: &ContainerConfig, options: &BundleOptions) -> ContainerResult<String> {
    let hostname = options
        .hostname
        .as_deref()
        .or(config.hostname.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(config.name.as_str())
        .to_string();
    let valid = !hostname.is_empty()
        && hostname.len() <= HOSTNAME_MAX_BYTES
        && hostname.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && !hostname.starts_with('-')
        && !hostname.starts_with('.')
        && !hostname.ends_with('-')
        && !hostname.ends_with('.');
    if !valid {
        return Err(ContainerError::Runtime(format!("invalid hostname: {hostname:?}")));
    }
    Ok(hostname)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DockerSeccompProfile {
    default_action: LinuxSeccompAction,
    #[serde(default)]
    default_errno_ret: Option<u32>,
    #[serde(default)]
    arch_map: Vec<DockerArchMap>,
    #[serde(default)]
    syscalls: Vec<DockerSyscall>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DockerArchMap {
    architecture: Arch,
    #[serde(default)]
    sub_architectures: Option<Vec<Arch>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DockerSyscall {
    #[serde(default)]
    names: Vec<String>,
    action: LinuxSeccompAction,
    #[serde(default)]
    errno_ret: Option<u32>,
    #[serde(default)]
    args: Option<Vec<LinuxSeccompArg>>,
    #[serde(default)]
    includes: Option<DockerFilter>,
    #[serde(default)]
    excludes: Option<DockerFilter>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DockerFilter {
    #[serde(default)]
    arches: Option<Vec<String>>,
    #[serde(default)]
    caps: Option<Vec<String>>,
    #[serde(default)]
    min_kernel: Option<String>,
}

fn docker_arch() -> ContainerResult<(&'static str, Arch)> {
    let mapped = match std::env::consts::ARCH {
        "x86_64" => ("amd64", Arch::ScmpArchX86_64),
        "x86" => ("x86", Arch::ScmpArchX86),
        "aarch64" => ("arm64", Arch::ScmpArchAarch64),
        "arm" => ("arm", Arch::ScmpArchArm),
        "loongarch64" => ("loongarch64", Arch::ScmpArchLoongarch64),
        "riscv64" => ("riscv64", Arch::ScmpArchRiscv64),
        "s390x" => ("s390x", Arch::ScmpArchS390x),
        "powerpc64" if cfg!(target_endian = "little") => ("ppc64le", Arch::ScmpArchPpc64le),
        "powerpc64" => ("ppc64", Arch::ScmpArchPpc64),
        other => {
            return Err(ContainerError::Unsupported(format!(
                "unsupported seccomp architecture: {other}"
            )));
        }
    };
    Ok(mapped)
}

static PARSED_SECCOMP_PROFILE: OnceLock<Result<DockerSeccompProfile, String>> = OnceLock::new();

fn cached_seccomp_profile() -> ContainerResult<&'static DockerSeccompProfile> {
    PARSED_SECCOMP_PROFILE
        .get_or_init(|| {
            serde_json::from_str::<DockerSeccompProfile>(DEFAULT_SECCOMP_PROFILE)
                .map_err(|error| format!("invalid default seccomp profile: {error}"))
        })
        .as_ref()
        .map_err(|msg| ContainerError::Runtime(msg.clone()))
}

/// Build Docker's default seccomp profile filtered for this architecture and
/// the container's bounding capability set. The supported kernel baseline is
/// 6.12+, so every `minKernel` condition is already satisfied.
fn default_seccomp(bounding: &[String]) -> ContainerResult<LinuxSeccomp> {
    let profile = cached_seccomp_profile()?;
    let (arch_name, native_arch) = docker_arch()?;

    let mut architectures = vec![native_arch];
    if let Some(arch_entry) =
        profile.arch_map.iter().find(|entry| entry.architecture == native_arch)
    {
        architectures.extend(arch_entry.sub_architectures.iter().flatten().copied());
    }

    let mut syscalls = Vec::new();
    for call in &profile.syscalls {
        if let Some(excludes) = &call.excludes {
            let arch_match = excludes
                .arches
                .as_ref()
                .is_some_and(|arches| arches.iter().any(|arch| arch == arch_name));
            let cap_match = excludes.caps.as_ref().is_some_and(|caps| {
                caps.iter().any(|cap| bounding.iter().any(|bound| bound == cap))
            });
            if arch_match || cap_match || excludes.min_kernel.is_some() {
                continue;
            }
        }

        if let Some(includes) = &call.includes {
            if let Some(arches) = &includes.arches
                && !arches.iter().any(|arch| arch == arch_name)
            {
                continue;
            }
            if let Some(caps) = &includes.caps
                && !caps.iter().all(|cap| bounding.iter().any(|bound| bound == cap))
            {
                continue;
            }
        }

        let mut builder =
            LinuxSyscallBuilder::default().names(call.names.clone()).action(call.action);
        if let Some(errno) = call.errno_ret {
            builder = builder.errno_ret(errno);
        }
        if let Some(args) = &call.args {
            builder = builder.args(libcontainer_masked_eq_args(args.clone())?);
        }
        syscalls.push(builder.build().map_err(oci_err)?);
    }

    let mut builder = LinuxSeccompBuilder::default()
        .default_action(profile.default_action)
        .architectures(architectures)
        .syscalls(syscalls);
    if let Some(errno) = profile.default_errno_ret {
        builder = builder.default_errno_ret(errno);
    }
    builder.build().map_err(oci_err)
}

/// libcontainer/youki treats `valueTwo` as the mask for `SCMP_CMP_MASKED_EQ`,
/// while runc/Docker treat `value` as the mask. Bundles target libcontainer, so
/// swap the operands to preserve Docker's intended conditions (notably the
/// `clone` namespace-flag filter).
fn libcontainer_masked_eq_args(
    args: Vec<LinuxSeccompArg>,
) -> ContainerResult<Vec<LinuxSeccompArg>> {
    args.into_iter()
        .map(|arg| {
            if arg.op() != LinuxSeccompOperator::ScmpCmpMaskedEq {
                return Ok(arg);
            }
            let value = arg.value();
            let value_two = arg.value_two().unwrap_or(0);
            LinuxSeccompArgBuilder::default()
                .index(arg.index())
                .value(value_two)
                .value_two(value)
                .op(arg.op())
                .build()
                .map_err(oci_err)
        })
        .collect()
}

fn rootfs_file_mode() -> nix::sys::stat::Mode {
    nix::sys::stat::Mode::from_bits_truncate(0o644)
}

/// Write per-container `/etc/hosts`, `/etc/hostname` and `/etc/resolv.conf`
/// into the overlay upper layer.
fn write_container_files(
    rootfs: &Path,
    hostname: &str,
    dns_server: Option<&str>,
) -> ContainerResult<()> {
    let mut hosts = String::from(
        "127.0.0.1\tlocalhost\n\
         ::1\tlocalhost ip6-localhost ip6-loopback\n\
         fe00::0\tip6-localnet\n\
         ff00::0\tip6-mcastprefix\n\
         ff02::1\tip6-allnodes\n\
         ff02::2\tip6-allrouters\n",
    );
    hosts.push_str(&format!("127.0.1.1\t{hostname}\n"));
    crate::rootfs::write_file(
        rootfs,
        Path::new("etc/hosts"),
        hosts.as_bytes(),
        rootfs_file_mode(),
    )?;

    let hostname_file = format!("{hostname}\n");
    crate::rootfs::write_file(
        rootfs,
        Path::new("etc/hostname"),
        hostname_file.as_bytes(),
        rootfs_file_mode(),
    )?;

    if let Some(dns_server) = dns_server {
        write_resolv_conf(rootfs, dns_server)?;
    }
    Ok(())
}

/// Devices created inside the container's `/dev` tmpfs, matching the
/// Docker/containerd defaults.
fn default_devices() -> ContainerResult<Vec<LinuxDevice>> {
    [
        ("/dev/null", 1_i64, 3_i64),
        ("/dev/zero", 1, 5),
        ("/dev/full", 1, 7),
        ("/dev/tty", 5, 0),
        ("/dev/random", 1, 8),
        ("/dev/urandom", 1, 9),
    ]
    .into_iter()
    .map(|(path, major, minor)| {
        LinuxDeviceBuilder::default()
            .path(PathBuf::from(path))
            .typ(LinuxDeviceType::C)
            .major(major)
            .minor(minor)
            .file_mode(0o666_u32)
            .uid(0_u32)
            .gid(0_u32)
            .build()
            .map_err(oci_err)
    })
    .collect()
}

/// Mask kernel side-channel surfaces that containerd/Docker also mask.
fn default_masked_paths() -> Vec<String> {
    let mut paths = oci_spec::runtime::get_default_maskedpaths();
    for extra in ["/proc/interrupts", "/sys/devices/virtual/powercap"] {
        if !paths.iter().any(|path| path == extra) {
            paths.push(extra.to_string());
        }
    }
    paths
}

/// Deny all devices, then allow the default device nodes plus PTYs.
fn device_cgroup_rules(devices: &[LinuxDevice]) -> ContainerResult<Vec<LinuxDeviceCgroup>> {
    let mut rules = Vec::with_capacity(devices.len() + 3);
    rules.push(
        LinuxDeviceCgroupBuilder::default()
            .allow(false)
            .access("rwm".to_string())
            .build()
            .map_err(oci_err)?,
    );
    rules.extend(devices.iter().map(LinuxDeviceCgroup::from));
    rules.push(
        LinuxDeviceCgroupBuilder::default()
            .allow(true)
            .typ(LinuxDeviceType::C)
            .major(136_i64)
            .access("rwm".to_string())
            .build()
            .map_err(oci_err)?,
    );
    rules.push(
        // /dev/console
        LinuxDeviceCgroupBuilder::default()
            .allow(true)
            .typ(LinuxDeviceType::C)
            .major(5_i64)
            .minor(1_i64)
            .access("rwm".to_string())
            .build()
            .map_err(oci_err)?,
    );
    rules.push(
        // /dev/ptmx
        LinuxDeviceCgroupBuilder::default()
            .allow(true)
            .typ(LinuxDeviceType::C)
            .major(5_i64)
            .minor(2_i64)
            .access("rwm".to_string())
            .build()
            .map_err(oci_err)?,
    );
    Ok(rules)
}

fn default_caps() -> Vec<String> {
    [
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FSETID",
        "CAP_FOWNER",
        "CAP_MKNOD",
        "CAP_NET_RAW",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SETFCAP",
        "CAP_SETPCAP",
        "CAP_NET_BIND_SERVICE",
        "CAP_SYS_CHROOT",
        "CAP_KILL",
        "CAP_AUDIT_WRITE",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn normalize_cap(capability: &str) -> String {
    let capability = capability.trim().to_ascii_uppercase();
    if capability.starts_with("CAP_") { capability } else { format!("CAP_{capability}") }
}

fn push_cap(caps: &mut Vec<String>, capability: &str) {
    let capability = normalize_cap(capability);
    if !caps.contains(&capability) {
        caps.push(capability);
    }
}

fn remove_cap(caps: &mut Vec<String>, capability: &str) {
    let capability = normalize_cap(capability);
    caps.retain(|existing| existing != &capability);
}

fn validate_capability_name(normalized: &str) -> ContainerResult<Capability> {
    let bare = normalized.strip_prefix("CAP_").unwrap_or(normalized);
    bare.parse::<Capability>()
        .map_err(|_| ContainerError::Unsupported(format!("unknown capability {normalized:?}")))
}

fn parse_capabilities(caps: &[String]) -> ContainerResult<Capabilities> {
    caps.iter()
        .map(|capability| {
            // `oci-spec`'s `FromStr` only knows the bare names ("CHOWN"), while
            // its JSON form accepts the `CAP_` prefix; normalize both ways.
            let normalized = normalize_cap(capability);
            validate_capability_name(&normalized)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use landscape_common::system::container::{ContainerConfig, MountSpec};
    use serde_json::json;

    use super::{
        BundleOptions, HOSTNAME_MAX_BYTES, UnixLinkMount, build_spec, overlay_lowerdir,
        overlay_single_path, resolve_identity, validate_container_id, write_resolv_conf,
    };
    use crate::{
        image::{ImageConfig, PulledImage},
        user::UserIdentity,
    };

    fn identity() -> UserIdentity {
        UserIdentity::new(1000, 1000)
    }

    fn fake_image() -> PulledImage {
        PulledImage {
            reference: "docker.io/library/busybox:latest".to_string(),
            manifest_digest: "sha256:deadbeef".to_string(),
            config: ImageConfig::default(),
            layers: vec![PathBuf::from("/nonexistent/layer")],
        }
    }

    fn image_rootfs() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("etc")).unwrap();
        std::fs::write(
            root.path().join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\nnginx:x:101:102:nginx:/nonexistent:/sbin/nologin\n",
        )
        .unwrap();
        root
    }

    #[test]
    fn explicit_run_as_overrides_image_user() {
        let mut image = fake_image();
        image.config.user = Some("nginx".to_string());
        let rootfs = image_rootfs();
        let config = ContainerConfig::default();

        let options = BundleOptions {
            run_as: Some(UserIdentity::new(5000, 5000)),
            ..Default::default()
        };
        let resolved = resolve_identity(&image, &config, &options, rootfs.path()).unwrap();
        assert_eq!(resolved, UserIdentity::new(5000, 5000));
    }

    #[test]
    fn config_security_run_as_is_honoured() {
        let mut image = fake_image();
        image.config.user = Some("nginx".to_string());
        let rootfs = image_rootfs();
        let mut config = ContainerConfig::default();
        config.security.run_as = Some("2000:2001".to_string());

        let resolved =
            resolve_identity(&image, &config, &BundleOptions::default(), rootfs.path()).unwrap();
        assert_eq!(resolved, UserIdentity::new(2000, 2001));
    }

    #[test]
    fn image_user_name_is_resolved_from_rootfs() {
        let mut image = fake_image();
        image.config.user = Some("nginx".to_string());
        let rootfs = image_rootfs();

        let resolved = resolve_identity(
            &image,
            &ContainerConfig::default(),
            &BundleOptions::default(),
            rootfs.path(),
        )
        .unwrap();
        assert_eq!(resolved, UserIdentity::new(101, 102));
    }

    #[test]
    fn image_root_user_requires_opt_in() {
        let mut image = fake_image();
        image.config.user = Some("root".to_string());
        let rootfs = image_rootfs();

        assert!(
            resolve_identity(
                &image,
                &ContainerConfig::default(),
                &BundleOptions::default(),
                rootfs.path(),
            )
            .is_err()
        );

        let mut config = ContainerConfig::default();
        config.security.run_as_root = true;
        let resolved =
            resolve_identity(&image, &config, &BundleOptions::default(), rootfs.path()).unwrap();
        assert!(resolved.is_root());
    }

    #[test]
    fn config_json_joins_existing_netns_and_uses_args() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "proxy".to_string(),
            image: "busybox".to_string(),
            args: vec!["sleep".to_string(), "10".to_string()],
            ..Default::default()
        };
        let options = BundleOptions {
            netns_path: Some(PathBuf::from("/run/netns/ld-proxy")),
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &options, identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();

        assert_eq!(value["process"]["args"], json!(["sleep", "10"]));
        assert_eq!(value["root"]["path"], json!("rootfs"));
        assert_eq!(value["root"]["readonly"], json!(false));

        let namespaces = value["linux"]["namespaces"].as_array().unwrap();
        assert!(namespaces.iter().any(|namespace| {
            namespace["type"] == json!("network")
                && namespace["path"] == json!("/run/netns/ld-proxy")
        }));
    }

    #[test]
    fn config_json_keeps_image_entrypoint_and_applies_overrides() {
        let mut image = fake_image();
        image.config.entrypoint = vec!["/bin/sh".to_string()];
        let config = ContainerConfig {
            name: "shell".to_string(),
            image: "busybox".to_string(),
            args: vec!["-c".to_string(), "echo hi".to_string()],
            env: [("FOO".to_string(), "bar".to_string())].into_iter().collect(),
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &BundleOptions::default(), identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        assert_eq!(value["process"]["args"], json!(["/bin/sh", "-c", "echo hi"]));
        assert!(value["process"]["env"].as_array().unwrap().contains(&json!("FOO=bar")));
    }

    #[test]
    fn config_json_rejects_empty_command() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "empty".to_string(),
            image: "busybox".to_string(),
            ..Default::default()
        };
        assert!(build_spec(&image, &config, &BundleOptions::default(), identity()).is_err());
    }

    #[test]
    fn mixed_mounts_are_ordered_and_unique() {
        for (bind, tmpfs) in
            [("/data", "/data/cache"), ("/data/sub", "/data"), ("/data/./", "/data")]
        {
            let config = ContainerConfig {
                name: "app".into(),
                image: "app".into(),
                args: vec!["true".into()],
                mounts: vec![MountSpec {
                    source: "/host".into(),
                    target: bind.into(),
                    readonly: false,
                    create_source: false,
                }],
                tmpfs: vec![landscape_common::system::container::TmpfsMountSpec {
                    target: tmpfs.into(),
                    size_bytes: None,
                    mode: None,
                    noexec: false,
                }],
                ..Default::default()
            };
            let spec = build_spec(&fake_image(), &config, &BundleOptions::default(), identity());
            if bind.ends_with('/') {
                assert!(spec.is_err());
                continue;
            }
            let spec = spec.unwrap();
            let paths: Vec<_> = spec
                .mounts()
                .as_ref()
                .unwrap()
                .iter()
                .filter(|m| m.destination().starts_with("/data"))
                .collect();
            assert_eq!(paths.len(), 2);
            assert_eq!(paths[0].destination(), &PathBuf::from("/data"));
        }
    }

    #[test]
    fn config_json_adds_bind_mounts_and_unix_link() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "mount".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            mounts: vec![MountSpec {
                source: "/host/data".to_string(),
                target: "/data".to_string(),
                readonly: true,
                create_source: false,
            }],
            ..Default::default()
        };
        let options = BundleOptions {
            unix_link: Some(UnixLinkMount {
                source: PathBuf::from("/run/landscape.sock"),
                target: "/ld_unix_link".to_string(),
            }),
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &options, identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        let mounts = value["mounts"].as_array().unwrap();
        assert!(
            mounts
                .iter()
                .any(|mount| mount["destination"] == json!("/data")
                    && mount["type"] == json!("bind"))
        );
        assert!(mounts.iter().any(|mount| mount["destination"] == json!("/ld_unix_link")));
    }

    #[test]
    fn config_json_creates_default_devices_and_cgroup_rules() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "devices".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &BundleOptions::default(), identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();

        let devices = value["linux"]["devices"].as_array().unwrap();
        assert!(devices.iter().any(|device| {
            device["path"] == json!("/dev/null")
                && device["type"] == json!("c")
                && device["major"] == json!(1)
                && device["minor"] == json!(3)
        }));

        let rules = value["linux"]["resources"]["devices"].as_array().unwrap();
        assert_eq!(rules[0]["allow"], json!(false));
        assert!(rules.iter().any(|rule| {
            rule["allow"] == json!(true) && rule["major"] == json!(1) && rule["minor"] == json!(3)
        }));
        assert!(
            rules.iter().any(|rule| rule["allow"] == json!(true) && rule["major"] == json!(136))
        );

        let masked = value["linux"]["maskedPaths"].as_array().unwrap();
        assert!(masked.contains(&json!("/proc/kcore")));
        assert!(masked.contains(&json!("/proc/interrupts")));
        assert!(masked.contains(&json!("/sys/devices/virtual/powercap")));
        let readonly = value["linux"]["readonlyPaths"].as_array().unwrap();
        assert!(readonly.contains(&json!("/proc/sys")));
    }

    #[test]
    fn config_json_applies_default_seccomp_profile() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "seccomp".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &BundleOptions::default(), identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        let seccomp = &value["linux"]["seccomp"];

        assert_eq!(seccomp["defaultAction"], json!("SCMP_ACT_ERRNO"));
        assert_eq!(seccomp["defaultErrnoRet"], json!(1));
        assert!(!seccomp["architectures"].as_array().unwrap().is_empty());

        let syscalls = seccomp["syscalls"].as_array().unwrap();
        assert!(syscalls.iter().any(|call| {
            call["action"] == json!("SCMP_ACT_ALLOW")
                && call["names"].as_array().unwrap().iter().any(|name| name == "read")
        }));
        assert!(syscalls.iter().any(|call| {
            call["action"] == json!("SCMP_ACT_ERRNO")
                && call["errnoRet"] == json!(38)
                && call["names"].as_array().unwrap().iter().any(|name| name == "clone3")
        }));
        // `clone` must stay allowed for threads, with namespace flags masked.
        assert!(syscalls.iter().any(|call| {
            call["action"] == json!("SCMP_ACT_ALLOW")
                && call["names"].as_array().unwrap().iter().any(|name| name == "clone")
                && call["args"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|arg| arg["op"] == json!("SCMP_CMP_MASKED_EQ"))
        }));
        // `mount` is only allowed when CAP_SYS_ADMIN is in the bounding set.
        assert!(
            !syscalls.iter().any(|call| {
                call["names"].as_array().unwrap().iter().any(|name| name == "mount")
            })
        );
    }

    #[test]
    fn config_json_allows_admin_syscalls_with_cap_sys_admin() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "seccomp-admin".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            security: landscape_common::system::container::ContainerSecurity {
                cap_add: vec!["CAP_SYS_ADMIN".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &BundleOptions::default(), identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        let syscalls = value["linux"]["seccomp"]["syscalls"].as_array().unwrap();
        assert!(syscalls.iter().any(|call| {
            call["action"] == json!("SCMP_ACT_ALLOW")
                && call["names"].as_array().unwrap().iter().any(|name| name == "mount")
        }));
    }

    #[test]
    fn config_json_rejects_invalid_hostnames() {
        let image = fake_image();
        for name in ["", "bad host", "bad\nhost"] {
            let config = ContainerConfig {
                name: name.to_string(),
                image: "busybox".to_string(),
                args: vec!["true".to_string()],
                ..Default::default()
            };
            assert!(build_spec(&image, &config, &BundleOptions::default(), identity()).is_err());
        }
    }

    #[test]
    fn config_json_rejects_oversized_hostname() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "x".repeat(HOSTNAME_MAX_BYTES + 1),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };
        assert!(build_spec(&image, &config, &BundleOptions::default(), identity()).is_err());
    }

    #[test]
    fn config_json_rejects_unknown_capability() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "caps".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };
        let options = BundleOptions {
            extra_caps: vec!["NOT_A_REAL_CAP".to_string()],
            ..Default::default()
        };
        assert!(build_spec(&image, &config, &options, identity()).is_err());
    }

    #[test]
    fn overlay_lowerdir_is_top_first() {
        let layers = vec![PathBuf::from("/store/layers/base"), PathBuf::from("/store/layers/top")];
        assert_eq!(overlay_lowerdir(&layers).unwrap(), "/store/layers/top:/store/layers/base");
    }

    #[test]
    fn overlay_single_path_keeps_colons_literal() {
        assert_eq!(overlay_single_path(Path::new("/store/a:b"), "upper").unwrap(), "/store/a:b");
        assert!(overlay_single_path(Path::new("/store/a,b"), "upper").is_err());
    }

    #[test]
    fn overlay_lowerdir_escapes_colons() {
        let layers = vec![PathBuf::from("/store/a:b")];
        assert_eq!(overlay_lowerdir(&layers).unwrap(), "/store/a\\:b");
    }

    #[test]
    fn mounts_multi_layer_overlay_and_honours_whiteouts() {
        use std::ffi::OsStr;

        let root = tempfile::tempdir().unwrap();
        let layers = root.path().join("layers");
        let base_dir = layers.join("base");
        let top_dir = layers.join("top");
        let base = base_dir.join("diff");
        let top = top_dir.join("diff");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&top).unwrap();

        std::fs::write(base.join("base.txt"), b"base").unwrap();
        std::fs::write(base.join("gone.txt"), b"gone").unwrap();
        std::fs::write(base.join("override.txt"), b"base").unwrap();
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::write(base.join("etc/passwd"), b"app:x:1234:1234::/:/bin/sh\n").unwrap();
        std::fs::write(top.join("top.txt"), b"top").unwrap();
        std::fs::write(top.join("override.txt"), b"top").unwrap();
        std::fs::write(base_dir.join(".ready"), b"").unwrap();
        std::fs::write(top_dir.join(".ready"), b"").unwrap();

        // Encode `rm gone.txt` as an overlayfs xattr whiteout in the top layer.
        let whiteout = top.join("gone.txt");
        std::fs::File::create(&whiteout).unwrap();
        xattr::set(&whiteout, OsStr::new("trusted.overlay.whiteout"), b"y").unwrap();
        xattr::set(&top, OsStr::new("trusted.overlay.opaque"), b"x").unwrap();

        let image_config = ImageConfig {
            user: Some("app".to_string()),
            ..Default::default()
        };
        let image = PulledImage {
            reference: "docker.io/library/test:latest".to_string(),
            manifest_digest: "sha256:deadbeef".to_string(),
            config: image_config,
            layers: vec![base, top],
        };
        let config = ContainerConfig {
            name: "overlay-test".to_string(),
            image: "test".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };

        let bundles = root.path().join("bundles");
        let options = BundleOptions {
            dns_server: Some("10.10.0.1".to_string()),
            ..Default::default()
        };
        let bundle = match super::build_bundle(&bundles, "overlay-test", &image, &config, &options)
        {
            Ok(bundle) => bundle,
            Err(error) => {
                // Overlayfs needs CAP_SYS_ADMIN and a supported backing fs.
                eprintln!("skipping overlay integration assertions: {error}");
                return;
            }
        };

        assert_eq!(std::fs::read_to_string(bundle.rootfs.join("base.txt")).unwrap(), "base");
        assert_eq!(std::fs::read_to_string(bundle.rootfs.join("top.txt")).unwrap(), "top");
        assert_eq!(std::fs::read_to_string(bundle.rootfs.join("override.txt")).unwrap(), "top");
        assert!(
            !bundle.rootfs.join("gone.txt").exists(),
            "whiteout from the top layer should hide the base file"
        );

        // The image `User` is resolved from the mounted rootfs and resolv.conf
        // is written through the overlay, without escaping to the host.
        assert_eq!(
            std::fs::read_to_string(bundle.rootfs.join("etc/resolv.conf")).unwrap(),
            "nameserver 10.10.0.1\n"
        );
        assert_eq!(
            std::fs::read_to_string(bundle.rootfs.join("etc/hostname")).unwrap(),
            "overlay-test\n"
        );
        let hosts = std::fs::read_to_string(bundle.rootfs.join("etc/hosts")).unwrap();
        assert!(hosts.contains("127.0.1.1\toverlay-test"));
        let spec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(bundle.dir.join("config.json")).unwrap())
                .unwrap();
        assert_eq!(spec["process"]["user"]["uid"], json!(1234));
        assert_eq!(spec["process"]["user"]["gid"], json!(1234));

        // `.ready` must not leak into container `/`.
        assert!(!bundle.rootfs.join(".ready").exists());

        // Writes land in the per-container upper layer, never in the shared
        // image layers.
        std::fs::write(bundle.rootfs.join("new.txt"), b"new").unwrap();
        assert!(bundles.join("overlay-test/upper/new.txt").exists());
        assert!(!layers.join("top/diff/new.txt").exists());

        // Teardown (stop) unmounts rootfs but preserves `upper/`.
        bundle.teardown().unwrap();
        assert!(bundles.join("overlay-test/upper/new.txt").exists());
        assert!(!bundles.join("overlay-test/config.json").exists());

        // Destroy (delete) removes everything including `upper/`.
        super::remove_container_dir(&bundles.join("overlay-test")).unwrap();
        assert!(!bundles.join("overlay-test").exists());
    }

    #[test]
    fn cap_drop_all_then_cap_add_works_and_resources_are_emitted() {
        let mut image = fake_image();
        image.config.cmd = vec!["old-cmd".to_string()];
        let config = ContainerConfig {
            name: "res-test".to_string(),
            image: "busybox".to_string(),
            entrypoint: Some(vec!["/bin/sh".to_string(), "-c".to_string()]),
            args: vec!["echo ok".to_string()],
            security: landscape_common::system::container::ContainerSecurity {
                run_as_root: true,
                cap_drop: vec!["ALL".to_string()],
                cap_add: vec!["NET_BIND_SERVICE".to_string()],
                ..Default::default()
            },
            resources: landscape_common::system::container::ContainerResources {
                memory_limit_bytes: Some(256 * 1024 * 1024),
                memory_swap_bytes: Some(512 * 1024 * 1024),
                cpu_quota_millicores: Some(500),
                pids_limit: Some(128),
            },
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &BundleOptions::default(), UserIdentity::new(0, 0))
            .unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        assert_eq!(value["process"]["args"], json!(["/bin/sh", "-c", "echo ok"]));
        assert_eq!(value["process"]["capabilities"]["bounding"], json!(["CAP_NET_BIND_SERVICE"]));
        assert_eq!(value["linux"]["resources"]["memory"]["limit"], json!(256 * 1024 * 1024));
        assert_eq!(value["linux"]["resources"]["memory"]["swap"], json!(512 * 1024 * 1024));
        assert_eq!(value["linux"]["resources"]["cpu"]["quota"], json!(50_000));
        assert_eq!(value["linux"]["resources"]["cpu"]["period"], json!(100_000));
        assert_eq!(value["linux"]["resources"]["pids"]["limit"], json!(128));
    }

    #[test]
    fn entrypoint_override_clears_image_cmd() {
        let mut image = fake_image();
        image.config.cmd = vec!["default-arg".to_string()];
        let config = ContainerConfig {
            name: "ep-test".to_string(),
            image: "busybox".to_string(),
            entrypoint: Some(vec!["/usr/bin/env".to_string()]),
            ..Default::default()
        };
        let spec = build_spec(&image, &config, &BundleOptions::default(), identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        assert_eq!(value["process"]["args"], json!(["/usr/bin/env"]));
    }

    #[test]
    fn prepared_bind_mounts_use_host_paths_not_procfs_fds() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let config = ContainerConfig {
            mounts: vec![MountSpec {
                source: data.display().to_string(),
                target: "/data".into(),
                readonly: false,
                create_source: true,
            }],
            sync_timezone: true,
            ..Default::default()
        };
        let (pinned, sources) = super::prepare_bind_mounts(&config).unwrap();
        assert!(!pinned.sync_timezone);
        assert!(data.is_dir());
        let data_mount = pinned.mounts.iter().find(|m| m.target == "/data").unwrap();
        assert_eq!(data_mount.source, data.display().to_string());
        assert!(!data_mount.source.starts_with("/proc/"));
        assert!(sources.contains_key(Path::new("/data")));

        if Path::new("/etc/localtime").exists() {
            let tz_mount = pinned.mounts.iter().find(|m| m.target == "/etc/localtime").unwrap();
            assert!(!tz_mount.source.starts_with("/proc/"));
            assert_eq!(
                Path::new(&tz_mount.source),
                Path::new("/etc/localtime").canonicalize().unwrap()
            );
            assert!(sources.contains_key(Path::new("/etc/localtime")));
        }
    }

    #[test]
    fn legacy_mount_reports_real_path_without_following_it_at_startup() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("run");
        let alias = root.path().join("alias");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let config = ContainerConfig {
            mounts: vec![MountSpec {
                source: alias.join("app").display().to_string(),
                target: "/data".into(),
                readonly: false,
                create_source: true,
            }],
            ..Default::default()
        };
        let result = super::build_bundle(
            root.path(),
            "demo",
            &fake_image(),
            &config,
            &BundleOptions::default(),
        );
        let Err(crate::ContainerError::MountSourceSymlink { hint, .. }) = result else {
            panic!("expected an actionable mount error before overlay setup");
        };
        assert!(hint.contains(&real.join("app").display().to_string()));
        assert!(!real.join("app").exists());
    }

    #[test]
    fn bind_mount_rejects_traversal_and_protected_targets() {
        let image = fake_image();
        for (src, dst) in [
            ("relative/src", "/data"),
            ("/host/../etc", "/data"),
            ("/host/data", "relative/dst"),
            ("/host/data", "/"),
            ("/host/data", "/."),
            ("/host/data", "/proc"),
            ("/host/data", "/proc/."),
            ("/host/data", "//proc"),
            ("/host/data", "/sys"),
            ("/host/data", "/sys/./fs/cgroup"),
            ("/host/data", "/dev//pts"),
        ] {
            let config = ContainerConfig {
                name: "bad-mount".to_string(),
                image: "busybox".to_string(),
                args: vec!["true".to_string()],
                mounts: vec![MountSpec {
                    source: src.to_string(),
                    target: dst.to_string(),
                    readonly: true,
                    create_source: false,
                }],
                ..Default::default()
            };
            assert!(
                build_spec(&image, &config, &BundleOptions::default(), identity()).is_err(),
                "expected ({src}, {dst}) to be rejected"
            );
        }
    }

    #[test]
    fn writes_resolv_conf_nameserver() {
        let root = std::env::temp_dir().join(format!("ld-resolv-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::os::unix::fs::symlink(
            "/run/systemd/resolve/stub-resolv.conf",
            root.join("etc/resolv.conf"),
        )
        .unwrap();

        write_resolv_conf(&root, "10.10.0.1").unwrap();

        let path = root.join("etc/resolv.conf");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "nameserver 10.10.0.1\n");
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_file());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn write_resolv_conf_rejects_injected_lines() {
        let root = std::env::temp_dir().join(format!("ld-resolv-inject-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();

        assert!(write_resolv_conf(&root, "10.10.0.1\nsearch evil").is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn container_id_rejects_path_and_option_injection() {
        for valid in ["abc", "overlay-test", "a.b_c-1", "0123456789abcdef"] {
            assert!(validate_container_id(valid).is_ok(), "{valid} should be valid");
        }
        for invalid in ["", ".", "..", "../etc", "/etc", "a/b", "a,b", "a:b", "a\\b"] {
            assert!(validate_container_id(invalid).is_err(), "{invalid} should be rejected");
        }
    }

    #[test]
    fn config_json_applies_hostname_working_dir_shm_tmpfs_and_timezone() {
        use landscape_common::system::container::TmpfsMountSpec;

        let image = fake_image();
        let config = ContainerConfig {
            name: "app".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            hostname: Some("custom-host".to_string()),
            working_dir: Some("/srv/app".to_string()),
            shm_size_bytes: Some(128 * 1024 * 1024),
            sync_timezone: true,
            tmpfs: vec![TmpfsMountSpec {
                target: "/tmp".to_string(),
                size_bytes: Some(16 * 1024 * 1024),
                mode: Some("1777".to_string()),
                noexec: true,
            }],
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &BundleOptions::default(), identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        assert_eq!(value["hostname"], json!("custom-host"));
        assert_eq!(value["process"]["cwd"], json!("/srv/app"));

        let mounts = value["mounts"].as_array().unwrap();
        let shm = mounts.iter().find(|m| m["destination"] == json!("/dev/shm")).unwrap();
        assert!(shm["options"].as_array().unwrap().contains(&json!("size=134217728")));

        let tmp = mounts.iter().find(|m| m["destination"] == json!("/tmp")).unwrap();
        assert_eq!(tmp["type"], json!("tmpfs"));
        let tmp_opts = tmp["options"].as_array().unwrap();
        assert!(tmp_opts.contains(&json!("noexec")));
        assert!(tmp_opts.contains(&json!("size=16777216")));
        assert!(tmp_opts.contains(&json!("mode=1777")));

        if std::path::Path::new("/etc/localtime").exists() {
            assert!(mounts.iter().any(|m| {
                m["destination"] == json!("/etc/localtime") && m["type"] == json!("bind")
            }));
        }
    }

    #[test]
    fn rejects_invalid_working_dir_shm_and_tmpfs_options() {
        use landscape_common::system::container::TmpfsMountSpec;

        let image = fake_image();
        let base = ContainerConfig {
            name: "app".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };

        // Relative working_dir
        let mut bad = base.clone();
        bad.working_dir = Some("relative/dir".to_string());
        assert!(build_spec(&image, &bad, &BundleOptions::default(), identity()).is_err());

        // Tiny shm_size_bytes
        let mut bad = base.clone();
        bad.shm_size_bytes = Some(1024);
        assert!(build_spec(&image, &bad, &BundleOptions::default(), identity()).is_err());

        // Protected tmpfs target
        let mut bad = base.clone();
        bad.tmpfs = vec![TmpfsMountSpec {
            target: "/proc".to_string(),
            size_bytes: None,
            mode: None,
            noexec: false,
        }];
        assert!(build_spec(&image, &bad, &BundleOptions::default(), identity()).is_err());

        // Invalid octal mode
        let mut bad = base.clone();
        bad.tmpfs = vec![TmpfsMountSpec {
            target: "/run".to_string(),
            size_bytes: None,
            mode: Some("9999".to_string()),
            noexec: false,
        }];
        assert!(build_spec(&image, &bad, &BundleOptions::default(), identity()).is_err());
    }

    #[test]
    fn reset_writable_layer_and_disk_usage_work() {
        let dir = tempfile::tempdir().unwrap();
        let upper = dir.path().join("upper");
        let work = dir.path().join("work");
        std::fs::create_dir_all(upper.join("etc")).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(upper.join("etc/test.conf"), b"hello world").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", upper.join("sym")).unwrap();

        assert_eq!(super::dir_disk_usage_bytes(&upper), Some(11));
        super::reset_writable_layer(dir.path()).unwrap();
        assert!(!upper.exists());
        assert!(!work.exists());
        assert_eq!(super::dir_disk_usage_bytes(&upper), None);
    }
}
