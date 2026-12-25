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
//!   uses `openat2(2)` with `RESOLVE_BENEATH`/`RESOLVE_IN_ROOT` +
//!   `RESOLVE_NO_MAGICLINKS` + `O_NONBLOCK` to prevent TOCTOU escapes and
//!   FIFO/device blocking.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use landscape_common::system::container::{
    ContainerFileEntry, ContainerFileKind, ContainerFileListResp, ContainerFileOrigin,
    ContainerFilePreviewKind, ContainerFilePreviewResp,
};
use nix::errno::Errno;
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2};
use nix::sys::stat::{Mode, SFlag, fstat};

use crate::error::{ContainerError, ContainerResult};

const OVERLAY_WHITEOUT: &str = "trusted.overlay.whiteout";
const OVERLAY_OPAQUE: &str = "trusted.overlay.opaque";

/// Maximum entries returned in a single directory listing.
const MAX_LIST_ENTRIES: usize = 2_000;
/// Maximum symlink hops resolved inside the container virtual root.
const MAX_SYMLINK_DEPTH: usize = 16;
/// Maximum bytes read for inline text preview (256 KiB).
pub const MAX_TEXT_PREVIEW_BYTES: usize = 256 * 1024;
/// Maximum bytes read for inline raster image preview (2 MiB).
pub const MAX_IMAGE_PREVIEW_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum file size permitted for HTTP download (64 MiB).
pub const MAX_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// A validated host-to-container bind mount.
#[derive(Debug, Clone)]
pub struct ContainerMountPoint {
    pub source: PathBuf,
    pub target: PathBuf,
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

fn is_whiteout(path: &Path, meta: &std::fs::Metadata) -> bool {
    // Kernel overlayfs represents whiteouts in `upper/` as 0:0 char devices.
    if meta.file_type().is_char_device() && meta.rdev() == 0 {
        return true;
    }
    // Lower image layers encode whiteouts as zero-byte regular files with
    // `trusted.overlay.whiteout`.
    if meta.is_file()
        && meta.len() == 0
        && xattr::get(path, OsStr::new(OVERLAY_WHITEOUT)).ok().flatten().is_some()
    {
        return true;
    }
    false
}

fn is_opaque_dir(path: &Path) -> bool {
    xattr::get(path, OsStr::new(OVERLAY_OPAQUE))
        .ok()
        .flatten()
        .is_some_and(|val| val.as_slice() == b"y".as_slice())
}

fn format_mtime(meta: &std::fs::Metadata) -> Option<String> {
    let mtime = meta.modified().ok()?;
    let dur = mtime.duration_since(UNIX_EPOCH).ok()?;
    let dt = DateTime::<Utc>::from_timestamp(dur.as_secs() as i64, dur.subsec_nanos())?;
    Some(dt.to_rfc3339())
}

fn meta_to_kind(meta: &std::fs::Metadata) -> ContainerFileKind {
    let ft = meta.file_type();
    if ft.is_dir() {
        ContainerFileKind::Directory
    } else if ft.is_file() {
        ContainerFileKind::File
    } else if ft.is_symlink() {
        ContainerFileKind::Symlink
    } else {
        ContainerFileKind::Other
    }
}

fn make_entry(
    name: String,
    container_path: &Path,
    host_path: &Path,
    meta: &std::fs::Metadata,
    origin: ContainerFileOrigin,
) -> ContainerFileEntry {
    let kind = meta_to_kind(meta);
    let symlink_target = if kind == ContainerFileKind::Symlink {
        std::fs::read_link(host_path).ok().map(|p| p.to_string_lossy().into_owned())
    } else {
        None
    };
    ContainerFileEntry {
        name,
        path: path_to_display(container_path),
        kind,
        origin,
        size: if kind == ContainerFileKind::File { meta.len() } else { 0 },
        mode: meta.permissions().mode() & 0o7777,
        modified_at: format_mtime(meta),
        symlink_target,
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

/// Safely open a regular file inside a bind-mounted host directory, confining
/// symlink resolution strictly inside `mount_root`.
fn open_mount_regular_file(mount_root: &Path, rel: &Path) -> ContainerResult<(File, u64)> {
    if rel.as_os_str().is_empty() {
        // Single-file bind mount (`mount_root` itself is the file).
        let fd =
            open(mount_root, OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC, Mode::empty())
                .map_err(io_errno)?;
        return verify_regular_fd(fd);
    }
    let root_fd = open_dir_fd(mount_root)?;
    let how = OpenHow::new()
        .flags(OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC)
        .mode(Mode::empty())
        .resolve(ResolveFlag::RESOLVE_IN_ROOT | ResolveFlag::RESOLVE_NO_MAGICLINKS);
    let fd = openat2(&root_fd, rel, how).map_err(io_errno)?;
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
    Found {
        host_path: PathBuf,
        meta: std::fs::Metadata,
        opaque: bool,
    },
    Whiteout,
    /// A parent directory in this layer is opaque and does not contain the rest of the path.
    OpaqueMissing,
    Missing,
}

/// Probe `rel` inside a single layer without ever following symlinks.
fn probe_layer_nofollow(layer_root: &Path, rel: &Path) -> LayerProbe {
    if !layer_root.is_dir() {
        return LayerProbe::Missing;
    }
    if rel.as_os_str().is_empty() {
        return match std::fs::symlink_metadata(layer_root) {
            Ok(meta) if meta.is_dir() => LayerProbe::Found {
                host_path: layer_root.to_path_buf(),
                meta,
                opaque: is_opaque_dir(layer_root),
            },
            _ => LayerProbe::Missing,
        };
    }

    let mut current = layer_root.to_path_buf();
    let mut saw_opaque_ancestor = false;
    let components: Vec<&OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p),
            _ => None,
        })
        .collect();

    for (idx, part) in components.iter().enumerate() {
        let is_last = idx + 1 == components.len();
        current.push(part);
        let Ok(meta) = std::fs::symlink_metadata(&current) else {
            return if saw_opaque_ancestor {
                LayerProbe::OpaqueMissing
            } else {
                LayerProbe::Missing
            };
        };
        if is_whiteout(&current, &meta) {
            return LayerProbe::Whiteout;
        }
        if is_last {
            let opaque = meta.is_dir() && is_opaque_dir(&current);
            return LayerProbe::Found { host_path: current, meta, opaque };
        }
        if !meta.is_dir() {
            // Intermediate component is a file or symlink (never traverse host symlink).
            return if saw_opaque_ancestor {
                LayerProbe::OpaqueMissing
            } else {
                LayerProbe::Missing
            };
        }
        if is_opaque_dir(&current) {
            saw_opaque_ancestor = true;
        }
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
    fn resolve_virtual_path(&self, raw_path: &str, follow_final: bool) -> ContainerResult<PathBuf> {
        let mut target = normalize_container_path(raw_path)?;
        let mut hops = 0usize;

        'restart: loop {
            if hops > MAX_SYMLINK_DEPTH {
                return Err(ContainerError::Runtime(format!(
                    "too many levels of symbolic links resolving '{}'",
                    raw_path
                )));
            }
            if self.matching_mount(&target).is_some() {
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
                let is_last = idx + 1 == comps.len();
                prefix.push(comp);
                if self.matching_mount(&prefix).is_some() {
                    // Remaining components live inside this bind mount; mount-confined
                    // openat2 handles symlinks safely inside that mount root.
                    return Ok(target);
                }

                if is_last && !follow_final {
                    break;
                }

                let rel = relative_from_root(&prefix);
                for (layer_root, _) in self.layers_top_down() {
                    match probe_layer_nofollow(layer_root, &rel) {
                        LayerProbe::Found { host_path, meta, opaque } => {
                            if meta.file_type().is_symlink() {
                                let link = std::fs::read_link(&host_path)?;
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
                            if !meta.is_dir() || opaque {
                                break;
                            }
                            // Real directory in this layer: keep checking isn't needed for symlink
                            // resolution because this prefix is definitely a directory.
                            break;
                        }
                        LayerProbe::Whiteout | LayerProbe::OpaqueMissing => break,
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
        let dir_path = self.resolve_virtual_path(raw_path, true)?;
        let rel = relative_from_root(&dir_path);

        if changes_only {
            return self.list_upper_changes(&dir_path, &rel);
        }

        if let Some((mount, mount_rel)) = self.matching_mount(&dir_path) {
            return self.list_mount_dir(&dir_path, &mount.source, &mount_rel);
        }

        let mut seen: HashMap<String, ContainerFileEntry> = HashMap::new();
        let mut hidden: HashSet<String> = HashSet::new();
        let mut dir_exists = dir_path == Path::new("/");
        let mut truncated = false;

        for (layer_root, origin) in self.layers_top_down() {
            match probe_layer_nofollow(layer_root, &rel) {
                LayerProbe::Found { host_path, meta, opaque } => {
                    if !meta.is_dir() {
                        if !dir_exists {
                            return Err(ContainerError::Runtime(format!(
                                "'{}' is not a directory",
                                dir_path.display()
                            )));
                        }
                        break;
                    }
                    dir_exists = true;
                    if let Ok(entries) = std::fs::read_dir(&host_path) {
                        for item in entries.flatten() {
                            let name = item.file_name().to_string_lossy().into_owned();
                            if seen.contains_key(&name) || hidden.contains(&name) {
                                continue;
                            }
                            let child_host = item.path();
                            let Ok(child_meta) = std::fs::symlink_metadata(&child_host) else {
                                continue;
                            };
                            if is_whiteout(&child_host, &child_meta) {
                                hidden.insert(name);
                                continue;
                            }
                            if seen.len() >= MAX_LIST_ENTRIES {
                                truncated = true;
                                continue;
                            }
                            let child_container = dir_path.join(&name);
                            seen.insert(
                                name.clone(),
                                make_entry(
                                    name,
                                    &child_container,
                                    &child_host,
                                    &child_meta,
                                    origin,
                                ),
                            );
                        }
                    }
                    if opaque {
                        break;
                    }
                }
                LayerProbe::Whiteout | LayerProbe::OpaqueMissing => break,
                LayerProbe::Missing => continue,
            }
        }

        // Surface bind mounts whose direct parent is `dir_path` (or whose ancestors
        // include `dir_path` so intermediate synthetic mount parent directories exist).
        for m in &self.mounts {
            if let Ok(rem) = m.target.strip_prefix(&dir_path) {
                let mut comps = rem.components();
                let Some(Component::Normal(first)) = comps.next() else {
                    continue;
                };
                dir_exists = true;
                let name = first.to_string_lossy().into_owned();
                let child_path = dir_path.join(&name);
                if comps.next().is_none() {
                    // Direct child is the mount point itself.
                    if let Ok(meta) = std::fs::metadata(&m.source) {
                        seen.insert(
                            name.clone(),
                            make_entry(
                                name,
                                &child_path,
                                &m.source,
                                &meta,
                                ContainerFileOrigin::Mount,
                            ),
                        );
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
        Ok(ContainerFileListResp {
            path: path_to_display(&dir_path),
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
        if let LayerProbe::Found { host_path, meta, .. } =
            probe_layer_nofollow(&self.upper_dir, rel)
            && meta.is_dir()
            && let Ok(read_dir) = std::fs::read_dir(&host_path)
        {
            for item in read_dir.flatten() {
                if entries.len() >= MAX_LIST_ENTRIES {
                    truncated = true;
                    break;
                }
                let name = item.file_name().to_string_lossy().into_owned();
                let child_host = item.path();
                let Ok(child_meta) = std::fs::symlink_metadata(&child_host) else {
                    continue;
                };
                let child_container = dir_path.join(&name);
                if is_whiteout(&child_host, &child_meta) {
                    entries.push(ContainerFileEntry {
                        name,
                        path: path_to_display(&child_container),
                        kind: ContainerFileKind::Other,
                        origin: ContainerFileOrigin::Whiteout,
                        size: 0,
                        mode: 0,
                        modified_at: format_mtime(&child_meta),
                        symlink_target: None,
                    });
                } else {
                    entries.push(make_entry(
                        name,
                        &child_container,
                        &child_host,
                        &child_meta,
                        ContainerFileOrigin::Upper,
                    ));
                }
            }
        }
        sort_entries(&mut entries);
        Ok(ContainerFileListResp {
            path: path_to_display(dir_path),
            truncated,
            entries,
        })
    }

    fn list_mount_dir(
        &self,
        dir_path: &Path,
        mount_root: &Path,
        mount_rel: &Path,
    ) -> ContainerResult<ContainerFileListResp> {
        let root_fd = open_dir_fd(mount_root)?;
        let dir_fd = if mount_rel.as_os_str().is_empty() {
            root_fd
        } else {
            let how = OpenHow::new()
                .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
                .mode(Mode::empty())
                .resolve(ResolveFlag::RESOLVE_IN_ROOT | ResolveFlag::RESOLVE_NO_MAGICLINKS);
            openat2(&root_fd, mount_rel, how).map_err(io_errno)?
        };
        // Resolve the opened directory safely via /proc/self/fd/<fd> for listing.
        use std::os::fd::AsRawFd as _;
        let proc_dir = PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()));
        let mut entries = Vec::new();
        let mut truncated = false;
        for item in std::fs::read_dir(&proc_dir)? {
            let Ok(item) = item else { continue };
            if entries.len() >= MAX_LIST_ENTRIES {
                truncated = true;
                break;
            }
            let name = item.file_name().to_string_lossy().into_owned();
            let child_host = item.path();
            let Ok(meta) = std::fs::symlink_metadata(&child_host) else {
                continue;
            };
            let child_container = dir_path.join(&name);
            entries.push(make_entry(
                name,
                &child_container,
                &child_host,
                &meta,
                ContainerFileOrigin::Mount,
            ));
        }
        drop(dir_fd);
        sort_entries(&mut entries);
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
        let file_path = self.resolve_virtual_path(raw_path, true)?;
        if let Some((mount, mount_rel)) = self.matching_mount(&file_path) {
            let (file, size) = open_mount_regular_file(&mount.source, &mount_rel)?;
            return Ok((file_path, file, size, ContainerFileOrigin::Mount));
        }

        let rel = relative_from_root(&file_path);
        if rel.as_os_str().is_empty() {
            return Err(ContainerError::Unsupported("cannot preview root directory".to_string()));
        }

        for (layer_root, origin) in self.layers_top_down() {
            match probe_layer_nofollow(layer_root, &rel) {
                LayerProbe::Found { meta, .. } => {
                    if !meta.is_file() {
                        return Err(ContainerError::Unsupported(format!(
                            "'{}' is not a regular file",
                            file_path.display()
                        )));
                    }
                    let (file, size) = open_layer_regular_file(layer_root, &rel)?;
                    return Ok((file_path, file, size, origin));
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
        ContainerFsView, ContainerMountPoint, OVERLAY_OPAQUE, OVERLAY_WHITEOUT,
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
            mounts: vec![ContainerMountPoint { source: mount_src, target: PathBuf::from("/data") }],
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

        // Escaping bind mount via symlink must be blocked by RESOLVE_IN_ROOT.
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
}
