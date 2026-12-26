//! Read-only, symlink-safe container filesystem browser and file previewer.
//!
//! Reads a container's effective filesystem directly from its per-layer stack
//! (`bind mounts` -> `upper/` -> `image layers` top-to-base), honoring Linux
//! overlayfs whiteouts (both `0:0` character devices created by a running
//! container and `trusted.overlay.whiteout` xattrs from unpacked image layers)
//! and opaque directories (`trusted.overlay.opaque="y"`).
//!
//! Because it operates on the stacked directories without mounting overlayfs:
//! - Both **running** and **stopped** containers can be browsed identically.
//! - Each entry reports its exact [`ContainerFileOrigin`] (`upper`, `image`,
//!   `mount`, or `whiteout`), enabling a `changes_only` diff view.
//! - Symlinks inside container layers are resolved strictly against the
//!   container's virtual root (never host `/`), and every regular-file open
//!   uses `openat2(2)` with `RESOLVE_BENEATH` +
//!   `RESOLVE_NO_MAGICLINKS` + `O_NONBLOCK` to prevent TOCTOU escapes and
//!   FIFO/device blocking.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, OsStr, OsString};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use chrono::{DateTime, Utc};
use landscape_common::system::container::{
    ContainerFileEntry, ContainerFileKind, ContainerFileListResp, ContainerFileOrigin,
    ContainerFilePreviewKind, ContainerFilePreviewResp,
};
use nix::errno::Errno;
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2};
use nix::sys::stat::{FileStat, Mode, SFlag, fstat};

use crate::error::{ContainerError, ContainerResult};

const OVERLAY_WHITEOUT_C: &CStr = c"trusted.overlay.whiteout";
const OVERLAY_OPAQUE_C: &CStr = c"trusted.overlay.opaque";
#[cfg(test)]
const OVERLAY_WHITEOUT: &str = "trusted.overlay.whiteout";
#[cfg(test)]
const OVERLAY_OPAQUE: &str = "trusted.overlay.opaque";

/// Maximum entries returned in a single directory listing.
const MAX_LIST_ENTRIES: usize = 2_000;
const MAX_SCAN: usize = MAX_LIST_ENTRIES * 4;
/// Maximum symlink hops resolved inside the container virtual root.
const MAX_SYMLINK_DEPTH: usize = 16;
/// Maximum bytes read for inline text preview (256 KiB).
pub const MAX_TEXT_PREVIEW_BYTES: usize = 256 * 1024;
/// Maximum bytes read for inline raster image preview (2 MiB).
pub const MAX_IMAGE_PREVIEW_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum file size permitted for HTTP download (64 MiB).
pub const MAX_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// How a bind-mount root is verified before browsing its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountRootPolicy {
    /// Running container: mount root must match the `(st_dev, st_ino)` captured
    /// when the container started.
    Pinned { dev: u64, ino: u64 },
    /// Running container whose host mount identity could not be captured:
    /// fail closed rather than allowing unverified access.
    UnverifiedFailClosed,
    /// Stopped container user bind mount: refuse symlinks on the mount root.
    StoppedNoFollow,
    /// Stopped container implicit `sync_timezone` (`/etc/localtime`) mount.
    StoppedSystemTimezone,
}

/// A validated host-to-container bind mount.
#[derive(Debug, Clone)]
pub struct ContainerMountPoint {
    pub source: PathBuf,
    pub target: PathBuf,
    pub policy: MountRootPolicy,
}

/// Stacked read-only view of a container's filesystem.
#[derive(Debug, Clone)]
pub struct ContainerFsView {
    pub upper_dir: PathBuf,
    /// Extracted image layer `diff/` directories ordered **base -> top**.
    pub image_layers: Vec<PathBuf>,
    /// Configured host bind mounts.
    pub mounts: Vec<ContainerMountPoint>,
}

/// An opened regular file ready to stream for HTTP download.
#[derive(Debug)]
pub struct OpenedContainerFile {
    pub file: File,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub origin: ContainerFileOrigin,
}

/// Normalize a user-supplied container path to canonical absolute form
/// (`/` or `/a/b`), clamping `..` at container root `/` and rejecting NULs.
pub fn normalize_container_path(raw: &str) -> ContainerResult<PathBuf> {
    if raw.contains('\0') {
        return Err(ContainerError::Runtime("invalid container path containing NUL".to_string()));
    }
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => stack.push(part.to_os_string()),
            Component::ParentDir => {
                stack.pop();
            }
            Component::Prefix(_) => {
                return Err(ContainerError::Runtime(format!("invalid container path: {raw:?}")));
            }
        }
    }
    let mut out = PathBuf::from("/");
    for part in stack {
        out.push(part);
    }
    Ok(out)
}

fn path_to_display(path: &Path) -> String {
    let s = path.to_string_lossy();
    if s.is_empty() { "/".to_string() } else { s.into_owned() }
}

fn relative_from_root(abs_container_path: &Path) -> PathBuf {
    abs_container_path.strip_prefix("/").unwrap_or(abs_container_path).to_path_buf()
}

fn fgetxattr_small(fd: &OwnedFd, name: &CStr) -> Option<Vec<u8>> {
    let mut buf = [0u8; 64];
    // SAFETY: `fd` is an open file descriptor and `name` is a valid NUL-terminated C string.
    let rc = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
        )
    };
    if rc >= 0 { Some(buf[..rc as usize].to_vec()) } else { None }
}

fn readlink_opath_fd(path_fd: &OwnedFd) -> std::io::Result<PathBuf> {
    let mut buf = vec![0u8; 4096];
    let empty = c"";
    // SAFETY: On Linux (>= 2.6.39), `readlinkat(o_path_fd, "", ...)` reads the
    // exact symlink pinned by `path_fd` without any path-based TOCTOU race.
    let rc = unsafe {
        libc::readlinkat(
            path_fd.as_raw_fd(),
            empty.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    buf.truncate(rc as usize);
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

fn open_beneath_opath(dir_fd: &OwnedFd, rel: &OsStr) -> Result<OwnedFd, Errno> {
    let how = OpenHow::new()
        .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
        .mode(Mode::empty())
        .resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_MAGICLINKS,
        );
    openat2(dir_fd, rel, how)
}

fn open_beneath_dir(dir_fd: &OwnedFd, rel: &OsStr) -> Result<OwnedFd, Errno> {
    let how = OpenHow::new()
        .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
        .mode(Mode::empty())
        .resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_MAGICLINKS,
        );
    openat2(dir_fd, rel, how)
}

fn open_beneath_reg_ro(dir_fd: &OwnedFd, rel: &OsStr) -> Result<OwnedFd, Errno> {
    let how = OpenHow::new()
        .flags(OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
        .mode(Mode::empty())
        .resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_MAGICLINKS,
        );
    openat2(dir_fd, rel, how)
}

fn stat_is_dir(stat: &FileStat) -> bool {
    stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFDIR.bits()
}

fn stat_is_reg(stat: &FileStat) -> bool {
    stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFREG.bits()
}

fn stat_is_symlink(stat: &FileStat) -> bool {
    stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFLNK.bits()
}

fn stat_is_char_whiteout(stat: &FileStat) -> bool {
    stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFCHR.bits() && stat.st_rdev == 0
}

fn is_whiteout_entry(dir_fd: &OwnedFd, name: &OsStr, stat: &FileStat) -> bool {
    // Kernel overlayfs represents whiteouts in `upper/` as 0:0 char devices.
    if stat_is_char_whiteout(stat) {
        return true;
    }
    // Lower image layers encode whiteouts as zero-byte regular files with
    // `trusted.overlay.whiteout`. Open pinned via `openat2` and use `fgetxattr`.
    if stat_is_reg(stat)
        && stat.st_size == 0
        && let Ok(reg_fd) = open_beneath_reg_ro(dir_fd, name)
        && fgetxattr_small(&reg_fd, OVERLAY_WHITEOUT_C).is_some()
    {
        return true;
    }
    false
}

fn is_opaque_dir_fd(dir_fd: &OwnedFd) -> bool {
    fgetxattr_small(dir_fd, OVERLAY_OPAQUE_C).is_some_and(|val| val.as_slice() == b"y".as_slice())
}

fn format_mtime_stat(stat: &FileStat) -> Option<String> {
    let dt = DateTime::<Utc>::from_timestamp(stat.st_mtime, stat.st_mtime_nsec as u32)?;
    Some(dt.to_rfc3339())
}

fn stat_to_kind(stat: &FileStat) -> ContainerFileKind {
    if stat_is_dir(stat) {
        ContainerFileKind::Directory
    } else if stat_is_reg(stat) {
        ContainerFileKind::File
    } else if stat_is_symlink(stat) {
        ContainerFileKind::Symlink
    } else {
        ContainerFileKind::Other
    }
}

fn make_entry_from_stat(
    name: String,
    container_path: &Path,
    path_fd: &OwnedFd,
    stat: &FileStat,
    origin: ContainerFileOrigin,
) -> ContainerFileEntry {
    let kind = stat_to_kind(stat);
    let symlink_target = if kind == ContainerFileKind::Symlink {
        readlink_opath_fd(path_fd).ok().map(|p| p.to_string_lossy().into_owned())
    } else {
        None
    };
    ContainerFileEntry {
        name,
        path: path_to_display(container_path),
        kind,
        origin,
        size: if kind == ContainerFileKind::File {
            u64::try_from(stat.st_size).unwrap_or(0)
        } else {
            0
        },
        mode: stat.st_mode & 0o7777,
        modified_at: format_mtime_stat(stat),
        symlink_target,
    }
}

fn make_mount_root_entry_from_stat(
    name: String,
    container_path: &Path,
    stat: &FileStat,
) -> ContainerFileEntry {
    let kind = stat_to_kind(stat);
    ContainerFileEntry {
        name,
        path: path_to_display(container_path),
        kind,
        origin: ContainerFileOrigin::Mount,
        size: if kind == ContainerFileKind::File {
            u64::try_from(stat.st_size).unwrap_or(0)
        } else {
            0
        },
        mode: stat.st_mode & 0o7777,
        modified_at: format_mtime_stat(stat),
        symlink_target: None,
    }
}

fn io_errno(error: Errno) -> ContainerError {
    if error == Errno::ENOSYS {
        return ContainerError::Unsupported(
            "openat2 is required for safe container file access".to_string(),
        );
    }
    ContainerError::Io(std::io::Error::from(error))
}

fn open_dir_fd(path: &Path) -> ContainerResult<OwnedFd> {
    open(path, OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC, Mode::empty())
        .map_err(io_errno)
}

fn open_mount_root(mount: &ContainerMountPoint, as_dir: bool) -> ContainerResult<OwnedFd> {
    let base_flags = if as_dir {
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC
    } else {
        OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC
    };
    verified_mount_fd(mount, base_flags)
}
fn verified_mount_fd(mount: &ContainerMountPoint, base_flags: OFlag) -> ContainerResult<OwnedFd> {
    match mount.policy {
        MountRootPolicy::UnverifiedFailClosed => Err(ContainerError::Unsupported(
            "host mount source identity could not be verified".to_string(),
        )),
        MountRootPolicy::Pinned { dev, ino } => {
            let fd = crate::bundle::open_bind_source(&mount.source, false, base_flags)?;
            let stat = fstat(&fd).map_err(io_errno)?;
            if stat.st_dev != dev || stat.st_ino != ino {
                return Err(ContainerError::Unsupported(
                    "host mount source identity changed since container launch".to_string(),
                ));
            }
            Ok(fd)
        }
        MountRootPolicy::StoppedNoFollow => {
            crate::bundle::open_bind_source(&mount.source, false, base_flags)
        }
        MountRootPolicy::StoppedSystemTimezone => {
            open(&mount.source, base_flags, Mode::empty()).map_err(io_errno)
        }
    }
}

/// Stat a bind-mount root while strictly enforcing [`MountRootPolicy`] (never
/// leaking host metadata for unverified, identity-mismatched, or symlink-swapped
/// mount roots).
fn stat_mount_root(mount: &ContainerMountPoint) -> Option<FileStat> {
    fstat(verified_mount_fd(mount, OFlag::O_PATH).ok()?).ok()
}

/// Safely open a regular file relative to `layer_root` without following any
/// symlinks (preventing TOCTOU symlink swaps to host paths).
fn open_layer_regular_file(layer_root: &Path, rel: &Path) -> ContainerResult<(File, u64)> {
    let root_fd = open_dir_fd(layer_root)?;
    let how = OpenHow::new()
        .flags(OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
        .mode(Mode::empty())
        .resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_MAGICLINKS,
        );
    let fd = openat2(&root_fd, rel, how).map_err(io_errno)?;
    verify_regular_fd(fd)
}

/// Expand just the first symlink, so the caller can reselect the most
/// specific mount before looking up the rest of the path.
fn expand_mount_link(mount: &ContainerMountPoint, rel: &Path) -> ContainerResult<Option<PathBuf>> {
    if rel.as_os_str().is_empty() {
        return Ok(None);
    }
    let mut dir = verified_mount_fd(mount, OFlag::O_PATH | OFlag::O_DIRECTORY)?;
    let mut parent = mount.target.clone();
    let mut parts = rel.components();
    while let Some(part) = parts.next() {
        let fd = match open_beneath_opath(&dir, part.as_os_str()) {
            Ok(fd) => fd,
            // A missing directory may still have synthetic mount children.
            Err(Errno::ENOENT) => return Ok(None),
            Err(e) => return Err(io_errno(e)),
        };
        if stat_is_symlink(&fstat(&fd).map_err(io_errno)?) {
            let link = readlink_opath_fd(&fd)?;
            let combined = parent.join(link).join(parts.as_path());
            let target =
                normalize_container_path(combined.to_str().ok_or_else(|| {
                    ContainerError::Unsupported("non-UTF-8 mount symlink".into())
                })?)?;
            if !target.starts_with(&mount.target) {
                return Err(ContainerError::Unsupported("symlink leaves bind mount".into()));
            }
            return Ok(Some(target));
        }
        parent.push(part);
        dir = fd;
    }
    Ok(None)
}

/// Links have already been resolved against the virtual mount tree.
/// Reject any new symlinks encountered between resolution and open.
fn open_mount_regular_file(
    mount: &ContainerMountPoint,
    rel: &Path,
) -> ContainerResult<(File, u64)> {
    if rel.as_os_str().is_empty() {
        // Single-file bind mount (`mount.source` itself is the file).
        let fd = open_mount_root(mount, false)?;
        return verify_regular_fd(fd);
    }
    let root_fd = open_mount_root(mount, true)?;
    let fd = open_beneath_reg_ro(&root_fd, rel.as_os_str()).map_err(io_errno)?;
    verify_regular_fd(fd)
}

fn verify_regular_fd(fd: OwnedFd) -> ContainerResult<(File, u64)> {
    let stat = fstat(&fd).map_err(io_errno)?;
    if stat.st_mode & SFlag::S_IFMT.bits() != SFlag::S_IFREG.bits() {
        return Err(ContainerError::Unsupported(
            "only regular files can be previewed or downloaded".to_string(),
        ));
    }
    let size = u64::try_from(stat.st_size).unwrap_or(0);
    Ok((File::from(fd), size))
}

enum LayerProbe {
    FoundDir {
        dir_fd: OwnedFd,
        opaque: bool,
    },
    FoundSymlink {
        target: PathBuf,
    },
    FoundNonDir {
        is_regular: bool,
    },
    Whiteout,
    /// A parent directory in this layer is opaque (or an intermediate component
    /// is a non-directory shadowing lower layers) and hides lower layers.
    OpaqueMissing,
    Missing,
}

/// Probe `rel` inside a single layer strictly through `openat2(RESOLVE_BENEATH |
/// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` file descriptors so a running
/// container cannot race-swap an `upper/` directory with a host symlink.
fn probe_layer_nofollow(layer_root: &Path, rel: &Path) -> LayerProbe {
    let Ok(mut cur_dir_fd) = open_dir_fd(layer_root) else {
        return LayerProbe::Missing;
    };
    if rel.as_os_str().is_empty() {
        let opaque = is_opaque_dir_fd(&cur_dir_fd);
        return LayerProbe::FoundDir { dir_fd: cur_dir_fd, opaque };
    }

    let mut saw_opaque_ancestor = is_opaque_dir_fd(&cur_dir_fd);
    let components: Vec<&OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p),
            _ => None,
        })
        .collect();

    for (idx, part) in components.iter().enumerate() {
        let is_last = idx + 1 == components.len();
        let Ok(path_fd) = open_beneath_opath(&cur_dir_fd, part) else {
            return if saw_opaque_ancestor {
                LayerProbe::OpaqueMissing
            } else {
                LayerProbe::Missing
            };
        };
        let Ok(stat) = fstat(&path_fd) else {
            return if saw_opaque_ancestor {
                LayerProbe::OpaqueMissing
            } else {
                LayerProbe::Missing
            };
        };
        if is_whiteout_entry(&cur_dir_fd, part, &stat) {
            return LayerProbe::Whiteout;
        }
        if stat_is_dir(&stat) {
            let Ok(next_dir_fd) = open_beneath_dir(&cur_dir_fd, part) else {
                return if saw_opaque_ancestor {
                    LayerProbe::OpaqueMissing
                } else {
                    LayerProbe::Missing
                };
            };
            let opaque = is_opaque_dir_fd(&next_dir_fd);
            if is_last {
                return LayerProbe::FoundDir {
                    dir_fd: next_dir_fd,
                    opaque: saw_opaque_ancestor || opaque,
                };
            }
            if opaque {
                saw_opaque_ancestor = true;
            }
            cur_dir_fd = next_dir_fd;
            continue;
        }
        if is_last {
            if stat_is_symlink(&stat) {
                return match readlink_opath_fd(&path_fd) {
                    Ok(target) => LayerProbe::FoundSymlink { target },
                    Err(_) => LayerProbe::Missing,
                };
            }
            return LayerProbe::FoundNonDir { is_regular: stat_is_reg(&stat) };
        }
        // Intermediate component exists in this layer as a non-directory (file,
        // symlink, fifo, etc.), which shadows any lower-layer directory at this path.
        return LayerProbe::OpaqueMissing;
    }

    LayerProbe::Missing
}

impl ContainerFsView {
    /// Ordered layers from highest priority to lowest (`upper` first, then top -> base).
    fn layers_top_down(&self) -> Vec<(&Path, ContainerFileOrigin)> {
        let mut layers: Vec<(&Path, ContainerFileOrigin)> =
            Vec::with_capacity(self.image_layers.len() + 1);
        if self.upper_dir.is_dir() {
            layers.push((self.upper_dir.as_path(), ContainerFileOrigin::Upper));
        }
        for layer in self.image_layers.iter().rev() {
            layers.push((layer.as_path(), ContainerFileOrigin::Image));
        }
        layers
    }

    /// Find the most specific bind mount covering `container_path`.
    fn matching_mount(&self, container_path: &Path) -> Option<(&ContainerMountPoint, PathBuf)> {
        let mut best: Option<(&ContainerMountPoint, usize, PathBuf)> = None;
        for m in &self.mounts {
            if let Ok(rel) = container_path.strip_prefix(&m.target) {
                let depth = m.target.components().count();
                if best.as_ref().is_none_or(|(_, best_depth, _)| depth > *best_depth) {
                    best = Some((m, depth, rel.to_path_buf()));
                }
            }
        }
        best.map(|(m, _, rel)| (m, rel))
    }

    /// Resolve a container path against the virtual stacked root, expanding
    /// container-internal symlinks safely without ever escaping to the host.
    fn resolve_virtual_path(&self, raw_path: &str) -> ContainerResult<PathBuf> {
        let mut target = normalize_container_path(raw_path)?;
        let mut hops = 0usize;

        'restart: loop {
            if hops > MAX_SYMLINK_DEPTH {
                return Err(ContainerError::Runtime(format!(
                    "too many levels of symbolic links resolving '{}'",
                    raw_path
                )));
            }
            if let Some((mount, rel)) = self.matching_mount(&target) {
                if let Some(expanded) = expand_mount_link(mount, &rel)? {
                    target = expanded;
                    hops += 1;
                    continue;
                }
                return Ok(target);
            }

            let comps: Vec<std::ffi::OsString> = target
                .components()
                .filter_map(|c| match c {
                    Component::Normal(p) => Some(p.to_os_string()),
                    _ => None,
                })
                .collect();

            let mut prefix = PathBuf::from("/");
            for (idx, comp) in comps.iter().enumerate() {
                prefix.push(comp);

                let rel = relative_from_root(&prefix);
                for (layer_root, _) in self.layers_top_down() {
                    match probe_layer_nofollow(layer_root, &rel) {
                        LayerProbe::FoundSymlink { target: link } => {
                            let base = prefix.parent().unwrap_or_else(|| Path::new("/"));
                            let mut combined =
                                if link.is_absolute() { link } else { base.join(&link) };
                            for rem in &comps[idx + 1..] {
                                combined.push(rem);
                            }
                            target = normalize_container_path(&combined.to_string_lossy())?;
                            hops += 1;
                            continue 'restart;
                        }
                        LayerProbe::FoundDir { .. }
                        | LayerProbe::FoundNonDir { .. }
                        | LayerProbe::Whiteout
                        | LayerProbe::OpaqueMissing => break,
                        LayerProbe::Missing => continue,
                    }
                }
            }

            return Ok(target);
        }
    }

    /// List entries inside container directory `raw_path`.
    ///
    /// When `changes_only` is `true`, only entries present in the writable
    /// overlay (`upper/`) — including whiteout deletions — are returned.
    pub fn list_dir(
        &self,
        raw_path: &str,
        changes_only: bool,
    ) -> ContainerResult<ContainerFileListResp> {
        let dir_path = self.resolve_virtual_path(raw_path)?;
        let rel = relative_from_root(&dir_path);

        if changes_only {
            return self.list_upper_changes(&dir_path, &rel);
        }

        let mut seen: HashMap<String, ContainerFileEntry> = HashMap::new();
        let mut scanned = 0;
        if let Some((mount, mount_rel)) = self.matching_mount(&dir_path) {
            let listing = match self.list_mount_dir(&dir_path, mount, &mount_rel) {
                Ok(listing) => listing,
                Err(ContainerError::Io(e))
                    if e.kind() == std::io::ErrorKind::NotFound
                        && !mount_rel.as_os_str().is_empty() =>
                {
                    return self.finish_listing(&dir_path, seen, false, false);
                }
                Err(err) => return Err(err),
            };
            for entry in listing.entries {
                seen.insert(entry.name.clone(), entry);
            }
            return self.finish_listing(&dir_path, seen, true, listing.truncated);
        }

        let mut hidden: HashSet<String> = HashSet::new();
        let mut dir_exists = dir_path == Path::new("/");
        let mut truncated = false;

        'layers: for (layer_root, origin) in self.layers_top_down() {
            match probe_layer_nofollow(layer_root, &rel) {
                LayerProbe::FoundDir { dir_fd, opaque } => {
                    dir_exists = true;
                    let proc_dir = PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()));
                    if let Ok(entries) = std::fs::read_dir(&proc_dir) {
                        for item in entries {
                            scanned += 1;
                            if scanned > MAX_SCAN || seen.len() >= MAX_LIST_ENTRIES {
                                truncated = true;
                                break 'layers;
                            }
                            let Ok(item) = item else { continue };
                            let raw_name = item.file_name();
                            let name = raw_name.to_string_lossy().into_owned();
                            if seen.contains_key(&name) || hidden.contains(&name) {
                                continue;
                            }
                            let Ok(child_fd) = open_beneath_opath(&dir_fd, &raw_name) else {
                                continue;
                            };
                            let Ok(child_stat) = fstat(&child_fd) else {
                                continue;
                            };
                            if is_whiteout_entry(&dir_fd, &raw_name, &child_stat) {
                                hidden.insert(name);
                                continue;
                            }
                            let child_container = dir_path.join(&name);
                            seen.insert(
                                name.clone(),
                                make_entry_from_stat(
                                    name,
                                    &child_container,
                                    &child_fd,
                                    &child_stat,
                                    origin,
                                ),
                            );
                        }
                    }
                    drop(dir_fd);
                    if opaque {
                        break;
                    }
                }
                LayerProbe::FoundNonDir { .. } | LayerProbe::FoundSymlink { .. } => {
                    if !dir_exists {
                        return Err(ContainerError::Runtime(format!(
                            "'{}' is not a directory",
                            dir_path.display()
                        )));
                    }
                    break;
                }
                LayerProbe::Whiteout | LayerProbe::OpaqueMissing => break,
                LayerProbe::Missing => continue,
            }
        }

        self.finish_listing(&dir_path, seen, dir_exists, truncated)
    }

    fn finish_listing(
        &self,
        dir_path: &Path,
        mut seen: HashMap<String, ContainerFileEntry>,
        mut dir_exists: bool,
        mut truncated: bool,
    ) -> ContainerResult<ContainerFileListResp> {
        // Surface bind mounts whose direct parent is `dir_path` (or whose ancestors
        // include `dir_path` so intermediate synthetic mount parent directories exist).
        for (idx, m) in self.mounts.iter().enumerate() {
            if idx >= MAX_SCAN {
                truncated = true;
                break;
            }
            if let Ok(rem) = m.target.strip_prefix(dir_path) {
                let mut comps = rem.components();
                let Some(Component::Normal(first)) = comps.next() else {
                    continue;
                };
                dir_exists = true;
                let name = first.to_string_lossy().into_owned();
                let child_path = dir_path.join(&name);
                if seen.len() >= MAX_LIST_ENTRIES && !seen.contains_key(&name) {
                    truncated = true;
                    continue;
                }
                if comps.next().is_none() {
                    // Direct child is the mount point itself; inspect metadata
                    // strictly under `m.policy` without bypassing verification.
                    if let Some(stat) = stat_mount_root(m) {
                        seen.insert(
                            name.clone(),
                            make_mount_root_entry_from_stat(name, &child_path, &stat),
                        );
                    } else {
                        seen.insert(
                            name.clone(),
                            ContainerFileEntry {
                                name,
                                path: path_to_display(&child_path),
                                kind: ContainerFileKind::Directory,
                                origin: ContainerFileOrigin::Mount,
                                size: 0,
                                mode: 0o755,
                                modified_at: None,
                                symlink_target: None,
                            },
                        );
                    }
                } else {
                    seen.entry(name.clone()).or_insert_with(|| ContainerFileEntry {
                        name,
                        path: path_to_display(&child_path),
                        kind: ContainerFileKind::Directory,
                        origin: ContainerFileOrigin::Mount,
                        size: 0,
                        mode: 0o755,
                        modified_at: None,
                        symlink_target: None,
                    });
                }
            }
        }

        if !dir_exists {
            return Err(ContainerError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("directory '{}' not found", dir_path.display()),
            )));
        }

        let mut entries: Vec<ContainerFileEntry> = seen.into_values().collect();
        sort_entries(&mut entries);
        truncated |= entries.len() >= MAX_LIST_ENTRIES;
        Ok(ContainerFileListResp {
            path: path_to_display(dir_path),
            truncated,
            entries,
        })
    }

    fn list_upper_changes(
        &self,
        dir_path: &Path,
        rel: &Path,
    ) -> ContainerResult<ContainerFileListResp> {
        let mut entries = Vec::new();
        let mut truncated = false;
        if self.matching_mount(dir_path).is_none()
            && let LayerProbe::FoundDir { dir_fd, .. } = probe_layer_nofollow(&self.upper_dir, rel)
        {
            let proc_dir = PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()));
            if let Ok(read_dir) = std::fs::read_dir(&proc_dir) {
                for (idx, item) in read_dir.enumerate() {
                    if idx >= MAX_SCAN {
                        truncated = true;
                        break;
                    }
                    let Ok(item) = item else { continue };
                    if entries.len() >= MAX_LIST_ENTRIES {
                        truncated = true;
                        break;
                    }
                    let raw_name = item.file_name();
                    let name = raw_name.to_string_lossy().into_owned();
                    let Ok(child_fd) = open_beneath_opath(&dir_fd, &raw_name) else {
                        continue;
                    };
                    let Ok(child_stat) = fstat(&child_fd) else {
                        continue;
                    };
                    let child_container = dir_path.join(&name);
                    if self.matching_mount(&child_container).is_some() {
                        continue;
                    }
                    if is_whiteout_entry(&dir_fd, &raw_name, &child_stat) {
                        entries.push(ContainerFileEntry {
                            name,
                            path: path_to_display(&child_container),
                            kind: ContainerFileKind::Other,
                            origin: ContainerFileOrigin::Whiteout,
                            size: 0,
                            mode: 0,
                            modified_at: format_mtime_stat(&child_stat),
                            symlink_target: None,
                        });
                    } else {
                        entries.push(make_entry_from_stat(
                            name,
                            &child_container,
                            &child_fd,
                            &child_stat,
                            ContainerFileOrigin::Upper,
                        ));
                    }
                }
            }
            drop(dir_fd);
        }
        sort_entries(&mut entries);
        truncated |= entries.len() >= MAX_LIST_ENTRIES;
        Ok(ContainerFileListResp {
            path: path_to_display(dir_path),
            truncated,
            entries,
        })
    }

    fn list_mount_dir(
        &self,
        dir_path: &Path,
        mount: &ContainerMountPoint,
        mount_rel: &Path,
    ) -> ContainerResult<ContainerFileListResp> {
        let root_fd = open_mount_root(mount, true)?;
        let dir_fd = if mount_rel.as_os_str().is_empty() {
            root_fd
        } else {
            open_beneath_dir(&root_fd, mount_rel.as_os_str()).map_err(io_errno)?
        };
        let proc_dir = PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()));
        let mut entries = Vec::new();
        let mut truncated = false;
        for (idx, item) in std::fs::read_dir(&proc_dir)?.enumerate() {
            if idx >= MAX_SCAN {
                truncated = true;
                break;
            }
            let Ok(item) = item else { continue };
            if entries.len() >= MAX_LIST_ENTRIES {
                truncated = true;
                break;
            }
            let raw_name = item.file_name();
            let name = raw_name.to_string_lossy().into_owned();
            let Ok(child_fd) = open_beneath_opath(&dir_fd, &raw_name) else {
                continue;
            };
            let Ok(child_stat) = fstat(&child_fd) else {
                continue;
            };
            let child_container = dir_path.join(&name);
            entries.push(make_entry_from_stat(
                name,
                &child_container,
                &child_fd,
                &child_stat,
                ContainerFileOrigin::Mount,
            ));
        }
        drop(dir_fd);
        sort_entries(&mut entries);
        truncated |= entries.len() >= MAX_LIST_ENTRIES;
        Ok(ContainerFileListResp {
            path: path_to_display(dir_path),
            truncated,
            entries,
        })
    }

    /// Open a regular file inside the container safely for streaming download.
    pub fn open_file(&self, raw_path: &str) -> ContainerResult<OpenedContainerFile> {
        let (file_path, file, size, origin) = self.open_resolved_regular_file(raw_path)?;
        if size > MAX_DOWNLOAD_BYTES {
            return Err(ContainerError::Unsupported(format!(
                "file exceeds maximum download size ({MAX_DOWNLOAD_BYTES} bytes)"
            )));
        }
        let name = file_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_string());
        let mime = guess_mime(&name).to_string();
        Ok(OpenedContainerFile { file, name, mime, size, origin })
    }

    /// Generate a read-only preview (UTF-8 text, base64 image, or binary marker)
    /// for a regular file inside the container.
    pub fn preview_file(&self, raw_path: &str) -> ContainerResult<ContainerFilePreviewResp> {
        let (file_path, file, size, origin) = self.open_resolved_regular_file(raw_path)?;
        let name = file_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_string());
        let mime = guess_mime(&name).to_string();

        if is_previewable_raster_image(&mime) && size <= MAX_IMAGE_PREVIEW_BYTES {
            let mut buf = Vec::with_capacity(size.min(MAX_IMAGE_PREVIEW_BYTES) as usize);
            let mut limited = file.take(MAX_IMAGE_PREVIEW_BYTES);
            limited.read_to_end(&mut buf)?;
            let encoded = base64::engine::general_purpose::STANDARD.encode(&buf);
            return Ok(ContainerFilePreviewResp {
                path: path_to_display(&file_path),
                name,
                origin,
                size,
                mime,
                preview_kind: ContainerFilePreviewKind::Image,
                truncated: false,
                text: None,
                base64: Some(encoded),
            });
        }

        let mut buf = Vec::new();
        let mut limited = file.take(MAX_TEXT_PREVIEW_BYTES as u64 + 1);
        limited.read_to_end(&mut buf)?;
        let truncated = buf.len() > MAX_TEXT_PREVIEW_BYTES || size > MAX_TEXT_PREVIEW_BYTES as u64;
        if buf.len() > MAX_TEXT_PREVIEW_BYTES {
            buf.truncate(MAX_TEXT_PREVIEW_BYTES);
        }

        // Binary detection: NUL byte anywhere in preview slice.
        if buf.contains(&0) {
            return Ok(ContainerFilePreviewResp {
                path: path_to_display(&file_path),
                name,
                origin,
                size,
                mime,
                preview_kind: ContainerFilePreviewKind::Binary,
                truncated: false,
                text: None,
                base64: None,
            });
        }

        // When truncated at the byte cap, trim up to 3 trailing bytes in case we
        // sliced through the middle of a multi-byte UTF-8 sequence.
        let text = match String::from_utf8(buf) {
            Ok(s) => Some(s),
            Err(err) if truncated => {
                let valid_up_to = err.utf8_error().valid_up_to();
                let bytes = err.into_bytes();
                if bytes.len().saturating_sub(valid_up_to) <= 3 {
                    String::from_utf8(bytes[..valid_up_to].to_vec()).ok()
                } else {
                    None
                }
            }
            Err(_) => None,
        };

        match text {
            Some(text) => Ok(ContainerFilePreviewResp {
                path: path_to_display(&file_path),
                name,
                origin,
                size,
                mime: if mime == "application/octet-stream" {
                    "text/plain; charset=utf-8".to_string()
                } else {
                    mime
                },
                preview_kind: ContainerFilePreviewKind::Text,
                truncated,
                text: Some(text),
                base64: None,
            }),
            None => Ok(ContainerFilePreviewResp {
                path: path_to_display(&file_path),
                name,
                origin,
                size,
                mime,
                preview_kind: ContainerFilePreviewKind::Binary,
                truncated: false,
                text: None,
                base64: None,
            }),
        }
    }

    fn open_resolved_regular_file(
        &self,
        raw_path: &str,
    ) -> ContainerResult<(PathBuf, File, u64, ContainerFileOrigin)> {
        let file_path = self.resolve_virtual_path(raw_path)?;
        if let Some((mount, mount_rel)) = self.matching_mount(&file_path) {
            let (file, size) = open_mount_regular_file(mount, &mount_rel)?;
            return Ok((file_path, file, size, ContainerFileOrigin::Mount));
        }

        let rel = relative_from_root(&file_path);
        if rel.as_os_str().is_empty() {
            return Err(ContainerError::Unsupported("cannot preview root directory".to_string()));
        }

        for (layer_root, origin) in self.layers_top_down() {
            match probe_layer_nofollow(layer_root, &rel) {
                LayerProbe::FoundNonDir { is_regular: true } => {
                    let (file, size) = open_layer_regular_file(layer_root, &rel)?;
                    return Ok((file_path, file, size, origin));
                }
                LayerProbe::FoundDir { .. }
                | LayerProbe::FoundSymlink { .. }
                | LayerProbe::FoundNonDir { is_regular: false } => {
                    return Err(ContainerError::Unsupported(format!(
                        "'{}' is not a regular file",
                        file_path.display()
                    )));
                }
                LayerProbe::Whiteout | LayerProbe::OpaqueMissing => break,
                LayerProbe::Missing => continue,
            }
        }

        Err(ContainerError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("file '{}' not found", file_path.display()),
        )))
    }
}

fn sort_entries(entries: &mut [ContainerFileEntry]) {
    entries.sort_by(|a, b| {
        let a_dir = a.kind == ContainerFileKind::Directory;
        let b_dir = b.kind == ContainerFileKind::Directory;
        b_dir.cmp(&a_dir).then_with(|| a.name.cmp(&b.name))
    });
}

fn is_previewable_raster_image(mime: &str) -> bool {
    matches!(mime, "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/x-icon")
}

fn guess_mime(filename: &str) -> &'static str {
    let ext = Path::new(filename).extension().and_then(OsStr::to_str).map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("svg") => "image/svg+xml",
        Some("json") => "application/json",
        Some("yaml" | "yml") => "text/yaml",
        Some("toml") => "application/toml",
        Some("xml") => "application/xml",
        Some("html" | "htm") => "text/html",
        Some("css") => "text/css",
        Some("js" | "mjs" | "cjs") => "text/javascript",
        Some("ts") => "text/typescript",
        Some("sh" | "bash" | "zsh") => "text/x-shellscript",
        Some("md" | "markdown") => "text/markdown",
        Some("txt" | "log" | "conf" | "cfg" | "ini" | "env" | "csv" | "list") => {
            "text/plain; charset=utf-8"
        }
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use landscape_common::system::container::{
        ContainerFileKind, ContainerFileOrigin, ContainerFilePreviewKind,
    };

    use super::{
        ContainerFsView, ContainerMountPoint, MountRootPolicy, OVERLAY_OPAQUE, OVERLAY_WHITEOUT,
        normalize_container_path,
    };

    #[test]
    fn normalizes_paths_and_clamps_parent_traversal() {
        assert_eq!(normalize_container_path("").unwrap(), PathBuf::from("/"));
        assert_eq!(normalize_container_path("/").unwrap(), PathBuf::from("/"));
        assert_eq!(
            normalize_container_path("/etc/../var/./log/").unwrap(),
            PathBuf::from("/var/log")
        );
        assert_eq!(
            normalize_container_path("/../../../../etc/passwd").unwrap(),
            PathBuf::from("/etc/passwd")
        );
        assert!(normalize_container_path("/etc/\0bad").is_err());
    }

    #[test]
    fn stacks_layers_honors_whiteouts_opaque_dirs_and_changes_only() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("layer-base");
        let top = root.path().join("layer-top");
        let upper = root.path().join("upper");

        fs::create_dir_all(base.join("etc/conf.d")).unwrap();
        fs::write(base.join("etc/hosts"), "127.0.0.1 base\n").unwrap();
        fs::write(base.join("etc/old.conf"), "delete-me\n").unwrap();
        fs::write(base.join("etc/conf.d/a.conf"), "from-base\n").unwrap();

        fs::create_dir_all(top.join("etc/conf.d")).unwrap();
        fs::write(top.join("etc/conf.d/b.conf"), "from-top\n").unwrap();
        // Mark `top/etc/conf.d` opaque so `a.conf` from base is hidden.
        xattr::set(top.join("etc/conf.d"), OsStr::new(OVERLAY_OPAQUE), b"y").unwrap();

        fs::create_dir_all(upper.join("etc")).unwrap();
        fs::write(upper.join("etc/hosts"), "127.0.0.1 upper\n").unwrap();
        // Whiteout `etc/old.conf` in upper.
        fs::write(upper.join("etc/old.conf"), b"").unwrap();
        xattr::set(upper.join("etc/old.conf"), OsStr::new(OVERLAY_WHITEOUT), b"y").unwrap();

        let view = ContainerFsView {
            upper_dir: upper,
            image_layers: vec![base, top],
            mounts: vec![],
        };

        let etc = view.list_dir("/etc", false).unwrap();
        let names: Vec<&str> = etc.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["conf.d", "hosts"]);
        assert_eq!(etc.entries[1].origin, ContainerFileOrigin::Upper);

        let preview = view.preview_file("/etc/hosts").unwrap();
        assert_eq!(preview.origin, ContainerFileOrigin::Upper);
        assert_eq!(preview.preview_kind, ContainerFilePreviewKind::Text);
        assert_eq!(preview.text.as_deref(), Some("127.0.0.1 upper\n"));

        // Whiteout file must not be accessible.
        assert!(view.preview_file("/etc/old.conf").is_err());

        // Opaque dir hides `a.conf` from base layer.
        let conf_d = view.list_dir("/etc/conf.d", false).unwrap();
        let conf_names: Vec<&str> = conf_d.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(conf_names, vec!["b.conf"]);

        // Changes-only view shows upper file AND whiteout entry.
        let diff = view.list_dir("/etc", true).unwrap();
        assert_eq!(diff.entries.len(), 2);
        assert!(
            diff.entries
                .iter()
                .any(|e| e.name == "hosts" && e.origin == ContainerFileOrigin::Upper)
        );
        assert!(
            diff.entries
                .iter()
                .any(|e| e.name == "old.conf" && e.origin == ContainerFileOrigin::Whiteout)
        );
    }

    #[test]
    fn symlinks_stay_confined_inside_container_and_bind_mounts() {
        let root = tempfile::tempdir().unwrap();
        let layer = root.path().join("layer");
        let mount_src = root.path().join("host-mount");
        let host_secret = root.path().join("secret.txt");
        fs::create_dir_all(layer.join("etc")).unwrap();
        fs::create_dir_all(&mount_src).unwrap();
        fs::write(&host_secret, "HOST_SECRET_MUST_NOT_LEAK").unwrap();
        fs::write(layer.join("etc/inside.txt"), "safe-inside").unwrap();
        fs::write(mount_src.join("app.yaml"), "port: 8080\n").unwrap();

        // Absolute symlink pointing to `/etc/inside.txt` resolves INSIDE the container.
        symlink("/etc/inside.txt", layer.join("good-link")).unwrap();
        // Absolute symlink pointing to a host path outside container must NOT leak host file.
        symlink(&host_secret, layer.join("escape-link")).unwrap();
        // Relative symlink inside bind mount escaping mount_src must fail.
        symlink("../secret.txt", mount_src.join("mount-escape")).unwrap();

        let view = ContainerFsView {
            upper_dir: root.path().join("upper"),
            image_layers: vec![layer],
            mounts: vec![ContainerMountPoint {
                source: mount_src,
                target: PathBuf::from("/data"),
                policy: MountRootPolicy::StoppedNoFollow,
            }],
        };

        let good = view.preview_file("/good-link").unwrap();
        assert_eq!(good.text.as_deref(), Some("safe-inside"));

        // Host secret is unreachable through container symlink.
        assert!(view.preview_file("/escape-link").is_err());

        // Bind mount shows up under `/` and serves its regular files safely.
        let root_list = view.list_dir("/", false).unwrap();
        assert!(root_list.entries.iter().any(|e| {
            e.name == "data"
                && e.kind == ContainerFileKind::Directory
                && e.origin == ContainerFileOrigin::Mount
        }));
        let mount_file = view.preview_file("/data/app.yaml").unwrap();
        assert_eq!(mount_file.origin, ContainerFileOrigin::Mount);
        assert_eq!(mount_file.text.as_deref(), Some("port: 8080\n"));

        // Escaping the bind mount via symlink must be blocked.
        assert!(view.preview_file("/data/mount-escape").is_err());
    }

    #[test]
    fn previews_binary_and_raster_images_properly() {
        let root = tempfile::tempdir().unwrap();
        let layer = root.path().join("layer");
        fs::create_dir_all(&layer).unwrap();
        fs::write(layer.join("bin.dat"), b"\x7fELF\x00\x01\x02").unwrap();
        // Tiny PNG header bytes
        fs::write(layer.join("logo.png"), b"\x89PNG\r\n\x1a\n").unwrap();

        let view = ContainerFsView {
            upper_dir: root.path().join("upper"),
            image_layers: vec![layer],
            mounts: vec![],
        };

        let bin = view.preview_file("/bin.dat").unwrap();
        assert_eq!(bin.preview_kind, ContainerFilePreviewKind::Binary);
        assert!(bin.text.is_none());

        let img = view.preview_file("/logo.png").unwrap();
        assert_eq!(img.preview_kind, ContainerFilePreviewKind::Image);
        assert_eq!(img.mime, "image/png");
        assert!(img.base64.is_some());
    }

    #[test]
    fn upper_file_shadows_lower_directory() {
        let root = tempfile::tempdir().unwrap();
        let lower = root.path().join("lower");
        let upper = root.path().join("upper");
        fs::create_dir_all(lower.join("app/sub")).unwrap();
        fs::write(lower.join("app/sub/secret.txt"), "lower-only").unwrap();
        fs::create_dir_all(&upper).unwrap();
        // Upper layer replaces `/app` directory with a regular file.
        fs::write(upper.join("app"), "now-a-file").unwrap();

        let view = ContainerFsView {
            upper_dir: upper,
            image_layers: vec![lower],
            mounts: vec![],
        };

        assert_eq!(view.preview_file("/app").unwrap().text.as_deref(), Some("now-a-file"));
        assert!(view.list_dir("/app/sub", false).is_err());
        assert!(view.preview_file("/app/sub/secret.txt").is_err());
    }

    #[test]
    fn nested_dir_under_opaque_upper_hides_lower_entries() {
        let root = tempfile::tempdir().unwrap();
        let lower = root.path().join("lower");
        let upper = root.path().join("upper");
        fs::create_dir_all(lower.join("cfg/sub")).unwrap();
        fs::write(lower.join("cfg/sub/old.txt"), "stale-lower").unwrap();
        fs::create_dir_all(upper.join("cfg/sub")).unwrap();
        fs::write(upper.join("cfg/sub/new.txt"), "fresh-upper").unwrap();
        // Only parent `/cfg` is opaque; `/cfg/sub` itself has no opaque xattr.
        if xattr::set(upper.join("cfg"), OVERLAY_OPAQUE, b"y").is_err() {
            return;
        }

        let view = ContainerFsView {
            upper_dir: upper,
            image_layers: vec![lower],
            mounts: vec![],
        };

        let listed = view.list_dir("/cfg/sub", false).unwrap();
        let names: Vec<&str> = listed.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["new.txt"]);
    }

    #[test]
    fn mount_symlinks_respect_nested_mounts_for_listing_preview_and_download() {
        use std::io::Read;
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("parent");
        let child = root.path().join("child");
        fs::create_dir_all(parent.join("cache")).unwrap();
        fs::create_dir_all(&child).unwrap();
        fs::write(parent.join("cache/file"), "parent").unwrap();
        fs::write(child.join("file"), "child").unwrap();
        symlink("cache", parent.join("link")).unwrap();
        symlink("link/file", parent.join("shortcut")).unwrap();
        symlink("/data/cache/file", parent.join("absolute")).unwrap();
        symlink("loop", parent.join("loop")).unwrap();
        let mut view = ContainerFsView {
            upper_dir: root.path().join("upper"),
            image_layers: vec![],
            mounts: vec![
                ContainerMountPoint {
                    source: parent,
                    target: "/data".into(),
                    policy: MountRootPolicy::StoppedNoFollow,
                },
                ContainerMountPoint {
                    source: child,
                    target: "/data/cache".into(),
                    policy: MountRootPolicy::StoppedNoFollow,
                },
            ],
        };
        assert_eq!(view.preview_file("/data/link/file").unwrap().text.as_deref(), Some("child"));
        assert_eq!(view.preview_file("/data/absolute").unwrap().text.as_deref(), Some("child"));
        assert!(view.open_file("/data/loop").is_err());
        let listing = view.list_dir("/data/link", false).unwrap();
        assert_eq!(listing.entries[0].size, 5);
        let mut text = String::new();
        view.open_file("/data/shortcut").unwrap().file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "child");

        view.mounts[1].policy = MountRootPolicy::UnverifiedFailClosed;
        assert!(view.list_dir("/data/link", false).is_err());
        assert!(view.preview_file("/data/shortcut").is_err());
        assert!(view.open_file("/data/link/file").is_err());
    }

    #[test]
    fn bind_sources_reject_swapped_ancestors_and_mask_nested_mounts() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("parent/data");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("cache"), "secret").unwrap();
        let view = ContainerFsView {
            upper_dir: root.path().join("parent"),
            image_layers: vec![],
            mounts: vec![
                ContainerMountPoint {
                    source: src.clone(),
                    target: "/data".into(),
                    policy: MountRootPolicy::StoppedNoFollow,
                },
                ContainerMountPoint {
                    source: PathBuf::new(),
                    target: "/data/cache".into(),
                    policy: MountRootPolicy::UnverifiedFailClosed,
                },
            ],
        };
        assert!(view.list_dir("/", true).unwrap().entries.is_empty());
        assert!(view.open_file("/data/cache").is_err());
        assert_eq!(
            view.list_dir("/data", false).unwrap().entries[0].kind,
            super::ContainerFileKind::Directory
        );
        fs::rename(root.path().join("parent"), root.path().join("other")).unwrap();
        std::os::unix::fs::symlink("other", root.path().join("parent")).unwrap();
        assert!(view.list_dir("/data", false).is_err());
        assert!(
            crate::bundle::open_bind_source(&src.join("new"), true, nix::fcntl::OFlag::O_PATH)
                .is_err()
        );
        assert!(!src.join("new").exists());
    }

    #[test]
    fn synthetic_entries_are_bounded() {
        let view = ContainerFsView {
            upper_dir: PathBuf::new(),
            image_layers: vec![],
            mounts: (0..=super::MAX_LIST_ENTRIES)
                .map(|i| ContainerMountPoint {
                    source: PathBuf::new(),
                    target: format!("/m{i}").into(),
                    policy: MountRootPolicy::UnverifiedFailClosed,
                })
                .collect(),
        };
        let listing = view.list_dir("/", false).unwrap();
        assert!(listing.truncated);
        assert_eq!(listing.entries.len(), super::MAX_LIST_ENTRIES);
    }

    #[test]
    fn mount_root_identity_mismatch_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let mount_src = root.path().join("mnt");
        fs::create_dir_all(&mount_src).unwrap();
        fs::write(mount_src.join("a.txt"), "hello").unwrap();

        let view = ContainerFsView {
            upper_dir: root.path().join("upper"),
            image_layers: vec![],
            mounts: vec![ContainerMountPoint {
                source: mount_src.clone(),
                target: PathBuf::from("/data"),
                policy: MountRootPolicy::Pinned { dev: u64::MAX, ino: u64::MAX },
            }],
        };

        assert!(view.list_dir("/data", false).is_err());
        assert!(view.preview_file("/data/a.txt").is_err());

        // Missing identity on a running container fails closed.
        let unverified = ContainerFsView {
            upper_dir: root.path().join("upper"),
            image_layers: vec![],
            mounts: vec![ContainerMountPoint {
                source: mount_src,
                target: PathBuf::from("/data"),
                policy: MountRootPolicy::UnverifiedFailClosed,
            }],
        };
        assert!(unverified.list_dir("/data", false).is_err());
        assert!(unverified.preview_file("/data/a.txt").is_err());
    }
}
