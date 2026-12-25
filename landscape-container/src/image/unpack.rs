//! Layer extraction: tar unpacking plus the path-safety and overlayfs
//! whiteout/opaque encoding used by the image store.

use std::ffi::OsStr;
use std::io::{BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest as _, Sha256};
use tokio_util::sync::CancellationToken;

use super::import::TarExtensionLimitReader;
use super::{Compression, OVERLAY_OPAQUE, OVERLAY_WHITEOUT};
use crate::error::{ContainerError, ContainerResult};

/// Maximum uncompressed bytes accepted from a single image layer (4 GiB).
const MAX_UNCOMPRESSED_LAYER_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum tar entries accepted from a single image layer.
const MAX_LAYER_ENTRIES: usize = 200_000;

/// Reader wrapper that hashes every decompressed byte with SHA-256 and aborts
/// if the uncompressed stream exceeds `limit` bytes (decompression-bomb guard)
/// or if `cancel` is triggered.
struct HashingLimitedReader<R> {
    inner: R,
    hasher: Sha256,
    read_bytes: u64,
    limit: u64,
    cancel: Option<CancellationToken>,
}

impl<R: Read> HashingLimitedReader<R> {
    fn new(inner: R, limit: u64, cancel: Option<CancellationToken>) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            read_bytes: 0,
            limit,
            cancel,
        }
    }

    fn finish_and_verify(mut self, expected_diff_id: Option<&str>) -> ContainerResult<u64> {
        // Drain any remaining tar trailing zero blocks so the digest covers
        // the complete uncompressed stream.
        let mut buf = [0u8; 8192];
        loop {
            if self.cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                return Err(ContainerError::Cancelled);
            }
            let n = self.read(&mut buf).map_err(|err| {
                if self.cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                    ContainerError::Cancelled
                } else {
                    ContainerError::Io(err)
                }
            })?;
            if n == 0 {
                break;
            }
        }

        if let Some(expected) = expected_diff_id {
            let Some(expected_hex) = expected.strip_prefix("sha256:") else {
                return Err(ContainerError::Unsupported(format!(
                    "unsupported layer diff_id algorithm: {expected}"
                )));
            };
            let actual = self.hasher.finalize();
            let mut actual_hex = String::with_capacity(actual.len() * 2);
            for byte in actual {
                use std::fmt::Write as _;
                let _ = write!(actual_hex, "{byte:02x}");
            }
            if !actual_hex.eq_ignore_ascii_case(expected_hex) {
                return Err(ContainerError::Runtime(format!(
                    "layer diff_id mismatch: expected sha256:{expected_hex}, got sha256:{actual_hex}"
                )));
            }
        }
        Ok(self.read_bytes)
    }
}

impl<R: Read> Read for HashingLimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            // Must NOT use `ErrorKind::Interrupted`: `std::io::copy` (used by
            // `tar::Entry::unpack_in`) retries `Interrupted` in a tight loop.
            return Err(std::io::Error::other("layer unpack cancelled"));
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.read_bytes = self.read_bytes.saturating_add(n as u64);
            if self.read_bytes > self.limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("uncompressed layer exceeds maximum size of {} bytes", self.limit),
                ));
            }
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

#[cfg(test)]
pub(super) fn unpack_layer(
    blob: &Path,
    compression: Compression,
    dest: &Path,
    expected_diff_id: Option<&str>,
) -> ContainerResult<()> {
    unpack_layer_cancellable(blob, compression, dest, expected_diff_id, None)
}

#[derive(Clone, Copy)]
pub(super) struct UnpackBudget {
    bytes: u64,
    entries: usize,
}
impl UnpackBudget {
    #[cfg(test)]
    pub(super) fn one_entry() -> Self {
        Self { entries: 1, ..Self::archive() }
    }

    pub(super) fn archive() -> Self {
        Self { bytes: 8 * 1024 * 1024 * 1024, entries: 400_000 }
    }
}

#[cfg(test)]
pub(super) fn unpack_layer_cancellable(
    blob: &Path,
    compression: Compression,
    dest: &Path,
    expected_diff_id: Option<&str>,
    cancel: Option<CancellationToken>,
) -> ContainerResult<()> {
    unpack_with_budget(
        blob,
        compression,
        dest,
        expected_diff_id,
        cancel,
        &mut UnpackBudget::archive(),
    )
}

fn layer_reader(
    blob: &Path,
    compression: Compression,
    cancel: Option<CancellationToken>,
    budget: &UnpackBudget,
) -> ContainerResult<HashingLimitedReader<Box<dyn Read>>> {
    let file = BufReader::new(std::fs::File::open(blob)?);
    let reader: Box<dyn Read> = match compression {
        Compression::None => Box::new(file),
        Compression::Gzip => Box::new(flate2::read::MultiGzDecoder::new(file)),
        Compression::Zstd => Box::new(zstd::stream::read::Decoder::new(file)?),
    };
    Ok(HashingLimitedReader::new(reader, MAX_UNCOMPRESSED_LAYER_BYTES.min(budget.bytes), cancel))
}

pub(super) fn verify_legacy_blob(
    blob: &Path,
    compression: Compression,
    expected: &str,
    cancel: Option<CancellationToken>,
    budget: &mut UnpackBudget,
) -> ContainerResult<()> {
    budget.bytes -=
        layer_reader(blob, compression, cancel, budget)?.finish_and_verify(Some(expected))?;
    Ok(())
}

pub(super) fn unpack_with_budget(
    blob: &Path,
    compression: Compression,
    dest: &Path,
    expected_diff_id: Option<&str>,
    cancel: Option<CancellationToken>,
    budget: &mut UnpackBudget,
) -> ContainerResult<()> {
    if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
        return Err(ContainerError::Cancelled);
    }
    std::fs::create_dir_all(dest)?;

    let reader = layer_reader(blob, compression, cancel.clone(), budget)?;
    let reader = TarExtensionLimitReader::new(reader);

    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(true);
    // Preserve ownership too: keeping setuid/setgid bits while rewriting every
    // file to root would turn a mode-4755 file owned by a normal user into a
    // setuid-root binary.
    archive.set_preserve_ownerships(true);
    archive.set_preserve_mtime(true);
    // Do not let the tar crate apply image-provided xattrs blindly; a layer
    // could otherwise forge overlayfs markers (`trusted.overlay.*`) or other
    // privileged attributes. We re-apply an allow-listed subset per entry.
    archive.set_unpack_xattrs(false);

    let mut entry_count: usize = 0;
    let entries = archive.entries().map_err(|err| {
        if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            ContainerError::Cancelled
        } else {
            ContainerError::Io(err)
        }
    })?;
    for entry in entries {
        if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            return Err(ContainerError::Cancelled);
        }
        budget.entries = budget.entries.checked_sub(1).ok_or_else(|| {
            ContainerError::Unsupported("aggregate archive entry limit exceeded".into())
        })?;
        entry_count += 1;
        if entry_count > MAX_LAYER_ENTRIES {
            return Err(ContainerError::Unsupported(format!(
                "image layer exceeds maximum entry count ({MAX_LAYER_ENTRIES})"
            )));
        }

        let mut entry = entry.map_err(|err| {
            if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                ContainerError::Cancelled
            } else {
                ContainerError::Io(err)
            }
        })?;
        let raw_rel = entry.path()?.into_owned();
        let rel = strip_leading_slashes(&raw_rel);
        let file_name_bytes = rel.file_name().map(OsStr::as_bytes).unwrap_or_default();

        // OCI whiteouts are encoded for overlayfs instead of being applied.
        // `opaque=y` marks a fully opaque directory; `opaque=x` only marks a
        // directory as containing xattr whiteouts (it does NOT hide the whole
        // directory), matching the encoding the kernel's overlayfs understands.
        if file_name_bytes == b".wh..wh..opq" {
            let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
            let parent = create_dir_all_nofollow(dest, parent_rel)?;
            set_opaque_value(&parent, b"y")?;
            continue;
        }
        // Ignore other AUFS internal metadata files (e.g. `.wh..wh.aufs`, `.wh..wh.plnk`).
        if file_name_bytes.starts_with(b".wh..wh.") {
            continue;
        }
        if let Some(real_name_bytes) = file_name_bytes.strip_prefix(b".wh.") {
            let target_name = validate_whiteout_target_name(OsStr::from_bytes(real_name_bytes))?;
            let target_rel = rel.parent().unwrap_or_else(|| Path::new("")).join(target_name);
            write_whiteout(dest, &target_rel)?;
            continue;
        }

        // Never materialise special files from an untrusted image.
        let entry_type = entry.header().entry_type();
        if matches!(entry_type, tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo)
        {
            return Err(ContainerError::Unsupported(format!(
                "refusing to extract special file from image layer: {}",
                rel.display()
            )));
        }

        // If a prior whiteout in the same layer created a regular file at this
        // path and a directory entry now replaces it, remove the whiteout first.
        // Use `resolve_nofollow` so an intermediate symlink (e.g. `escape -> /etc`)
        // can never be traversed to delete a host file.
        if matches!(entry_type, tar::EntryType::Directory)
            && let Ok(target) = resolve_nofollow(dest, &rel)
            && let Ok(meta) = std::fs::symlink_metadata(&target)
            && meta.file_type().is_file()
            && xattr::get(&target, OsStr::new(OVERLAY_WHITEOUT)).ok().flatten().is_some()
        {
            let _ = std::fs::remove_file(&target);
        }

        let xattrs = allowed_pax_xattrs(&mut entry).map_err(|err| {
            if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                ContainerError::Cancelled
            } else {
                err
            }
        })?;
        let unpacked = entry.unpack_in(dest).map_err(|err| {
            if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                ContainerError::Cancelled
            } else {
                ContainerError::Io(err)
            }
        })?;
        if !unpacked {
            return Err(ContainerError::Unsupported(format!(
                "refusing unsafe archive entry: {}",
                raw_rel.display()
            )));
        }

        // Only regular files and directories can safely carry xattrs; skip
        // symlinks/hardlinks so we never follow a link outside the layer, and
        // skip path resolution completely when the entry carries no xattrs so
        // valid intra-layer symlinks (e.g. `lib -> usr/lib`) are not rejected.
        if !xattrs.is_empty()
            && matches!(entry_type, tar::EntryType::Regular | tar::EntryType::Directory)
        {
            let target = resolve_nofollow(dest, &rel)?;
            for (name, value) in xattrs {
                xattr::set(&target, OsStr::new(&name), &value)
                    .map_err(|error| map_setxattr_error(&name, &target, error))?;
            }
        }
    }

    budget.bytes -= archive.into_inner().into_inner().finish_and_verify(expected_diff_id)?;
    Ok(())
}

/// Strip leading `/` / `.` components from a tar entry path while preserving
/// `..` so `safe_join` still rejects parent traversal.
fn strip_leading_slashes(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Read `SCHILY.xattr.*` PAX records, keeping only attributes an image is
/// allowed to set. Notably this drops `trusted.overlay.*` (whiteout/opaque
/// spoofing), `security.selinux`, and any other privileged namespace.
fn allowed_pax_xattrs<R: Read>(
    entry: &mut tar::Entry<'_, R>,
) -> ContainerResult<Vec<(String, Vec<u8>)>> {
    let mut allowed = Vec::new();
    let Some(extensions) = entry.pax_extensions()? else {
        return Ok(allowed);
    };
    for extension in extensions.flatten() {
        let Ok(full_key) = extension.key() else {
            continue;
        };
        let Some(name) = full_key.strip_prefix("SCHILY.xattr.") else {
            continue;
        };
        if xattr_allowed(name) {
            allowed.push((name.to_string(), extension.value_bytes().to_vec()));
        }
    }
    Ok(allowed)
}

fn xattr_allowed(name: &str) -> bool {
    name == "security.capability"
        || name.starts_with("user.")
        || matches!(name, "system.posix_acl_access" | "system.posix_acl_default")
}

/// Map a failed `setxattr` into a clear "unsupported" error when the cause is a
/// missing capability, otherwise preserve the underlying I/O error.
fn map_setxattr_error(name: &str, path: &Path, error: std::io::Error) -> ContainerError {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported => {
            if name.starts_with("trusted.") {
                ContainerError::Unsupported(format!(
                    "cannot set xattr {name} on {}: {error} (trusted.* requires root/CAP_SYS_ADMIN \
                     and a local filesystem)",
                    path.display()
                ))
            } else {
                ContainerError::Unsupported(format!(
                    "cannot set xattr {name} on {}: {error}",
                    path.display()
                ))
            }
        }
        _ => ContainerError::Io(error),
    }
}

/// A `.wh.<name>` entry must name exactly one regular path component. Rejecting
/// empty / `.` / `..` / nested names prevents a crafted layer from deleting its
/// own parent directory or escaping the extraction root.
fn validate_whiteout_target_name(real_name: &OsStr) -> ContainerResult<&OsStr> {
    let mut components = Path::new(real_name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(real_name),
        _ => {
            Err(ContainerError::Unsupported(format!("invalid whiteout target name: {real_name:?}")))
        }
    }
}

fn write_whiteout(base: &Path, target_rel: &Path) -> ContainerResult<()> {
    let parent_rel = target_rel.parent().unwrap_or_else(|| Path::new(""));
    let parent = create_dir_all_nofollow(base, parent_rel)?;
    let target = resolve_nofollow(base, target_rel)?;
    remove_path(&target)?;
    std::fs::File::create(&target)?;
    xattr::set(&target, OsStr::new(OVERLAY_WHITEOUT), b"y")
        .map_err(|error| map_setxattr_error(OVERLAY_WHITEOUT, &target, error))?;
    // Mark the directory as containing xattr whiteouts. Never downgrade an
    // already fully opaque (`y`) directory.
    set_opaque_value(&parent, b"x")
}

fn set_opaque_value(dir: &Path, value: &[u8]) -> ContainerResult<()> {
    if value == b"x".as_slice()
        && let Ok(Some(existing)) = xattr::get(dir, OsStr::new(OVERLAY_OPAQUE))
        && existing.as_slice() == b"y".as_slice()
    {
        return Ok(());
    }
    xattr::set(dir, OsStr::new(OVERLAY_OPAQUE), value)
        .map_err(|error| map_setxattr_error(OVERLAY_OPAQUE, dir, error))
}

/// Join `rel` under `base` and verify that no existing path component is a
/// symlink. This guards the custom whiteout/opaque writes (which bypass the tar
/// crate's own unpack protection) against layers that plant symlinks first.
fn resolve_nofollow(base: &Path, rel: &Path) -> ContainerResult<PathBuf> {
    safe_join(base, rel)?;

    let mut current = base.to_path_buf();
    for component in rel.components() {
        current.push(component.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(ContainerError::Unsupported(format!(
                    "refusing to write through symlink in layer path: {}",
                    current.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(current)
}

/// Create `rel` as directories under `base`, refusing to traverse or replace
/// symlinks. Returns the final directory path.
fn create_dir_all_nofollow(base: &Path, rel: &Path) -> ContainerResult<PathBuf> {
    safe_join(base, rel)?;

    let mut current = base.to_path_buf();
    for component in rel.components() {
        current.push(component.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(ContainerError::Unsupported(format!(
                    "refusing to create directory through symlink in layer path: {}",
                    current.display()
                )));
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(ContainerError::Unsupported(format!(
                    "refusing to create directory over non-directory in layer path: {}",
                    current.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(current)
}

fn safe_join(dest: &Path, rel: &Path) -> ContainerResult<PathBuf> {
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
    {
        return Err(ContainerError::Unsupported(format!(
            "refusing unsafe archive path: {}",
            rel.display()
        )));
    }
    Ok(dest.join(rel))
}

fn remove_path(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                std::fs::remove_dir_all(path)
            } else {
                std::fs::remove_file(path)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::{Compression, OVERLAY_OPAQUE, OVERLAY_WHITEOUT, safe_join, unpack_layer};
    use crate::error::ContainerError;
    use std::ffi::OsStr;
    use std::path::PathBuf;

    fn test_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("ld-image-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    fn build_tar(entries: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            match data {
                Some(bytes) => {
                    header.set_size(bytes.len() as u64);
                    header.set_cksum();
                    builder.append_data(&mut header, path, *bytes).unwrap();
                }
                None => {
                    header.set_size(0);
                    header.set_cksum();
                    builder.append_data(&mut header, path, std::io::empty()).unwrap();
                }
            }
        }
        builder.into_inner().unwrap()
    }

    #[test]
    fn unpack_limits_span_layers() {
        let root = tempfile::tempdir().unwrap();
        let blob = root.path().join("layer");
        let bytes = build_tar(&[("file", Some(b"a"))]);
        std::fs::write(&blob, &bytes).unwrap();
        for mut budget in [
            super::UnpackBudget { bytes: bytes.len() as u64, entries: 2 },
            super::UnpackBudget { bytes: u64::MAX, entries: 1 },
        ] {
            let mut extract = |name: &str| {
                super::unpack_with_budget(
                    &blob,
                    Compression::None,
                    &root.path().join(name),
                    None,
                    None,
                    &mut budget,
                )
            };
            extract("a").unwrap();
            assert!(extract("b").is_err());
        }
    }

    #[test]
    fn unpacks_regular_files() {
        let root = test_root("unpack");
        std::fs::create_dir_all(&root).unwrap();
        let tar_bytes = build_tar(&[("etc/hello.txt", Some(b"hi there"))]);
        let blob = root.join("layer.blob");
        std::fs::write(&blob, &tar_bytes).unwrap();

        let dest = root.join("layer");
        unpack_layer(&blob, Compression::None, &dest, None).unwrap();

        assert_eq!(std::fs::read_to_string(dest.join("etc/hello.txt")).unwrap(), "hi there");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn encodes_whiteouts_as_overlay_xattrs() {
        let root = test_root("whiteout");
        std::fs::create_dir_all(&root).unwrap();
        let tar_bytes = build_tar(&[
            ("dir/.wh.gone", None),
            ("dir/.wh..wh..opq", None),
            ("dir/keep.txt", Some(b"keep")),
        ]);
        let blob = root.join("layer.blob");
        std::fs::write(&blob, &tar_bytes).unwrap();

        let dest = root.join("layer");
        if let Err(error) = unpack_layer(&blob, Compression::None, &dest, None) {
            // Filesystems/hosts without trusted xattr support cannot run this
            // test; do not fail the suite.
            eprintln!("skipping whiteout xattr assertions: {error}");
            let _ = std::fs::remove_dir_all(&root);
            return;
        }

        let gone = dest.join("dir/gone");
        assert!(gone.is_file(), "whiteout should be a zero-size regular file");
        assert_eq!(std::fs::metadata(&gone).unwrap().len(), 0);
        assert_eq!(
            xattr::get(&gone, OsStr::new(OVERLAY_WHITEOUT)).unwrap().as_deref(),
            Some(b"y".as_ref())
        );

        let opaque = xattr::get(dest.join("dir"), OsStr::new(OVERLAY_OPAQUE)).unwrap();
        assert_eq!(opaque.as_deref(), Some(b"y".as_ref()));
        assert_eq!(std::fs::read_to_string(dest.join("dir/keep.txt")).unwrap(), "keep");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn filters_image_supplied_xattrs() {
        let root = test_root("xattr-filter");
        std::fs::create_dir_all(&root).unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([
                ("SCHILY.xattr.user.demo", b"keep".as_slice()),
                ("SCHILY.xattr.trusted.overlay.opaque", b"y".as_slice()),
            ])
            .unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(4);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        builder.append_data(&mut header, "etc/file", &b"data"[..]).unwrap();
        let tar_bytes = builder.into_inner().unwrap();

        let blob = root.join("layer.blob");
        std::fs::write(&blob, &tar_bytes).unwrap();
        let dest = root.join("layer");
        unpack_layer(&blob, Compression::None, &dest, None).unwrap();

        let file = dest.join("etc/file");
        assert_eq!(std::fs::read(&file).unwrap(), b"data");

        // A forged overlay marker must never reach the extracted layer.
        match xattr::get(&file, OsStr::new(OVERLAY_OPAQUE)) {
            Ok(value) => assert!(value.is_none(), "trusted.overlay.opaque must be filtered"),
            Err(error) => eprintln!("skipping trusted xattr assertion: {error}"),
        }

        // Allow-listed user xattrs are preserved when supported.
        match xattr::get(&file, OsStr::new("user.demo")) {
            Ok(value) => assert_eq!(value.as_deref(), Some(b"keep".as_ref())),
            Err(error) => eprintln!("skipping user xattr assertion: {error}"),
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_unsafe_archive_paths() {
        let dest = PathBuf::from("/tmp/landscape-layer");
        assert!(safe_join(&dest, std::path::Path::new("../escape.txt")).is_err());
        assert!(safe_join(&dest, std::path::Path::new("/etc/passwd")).is_err());
        assert!(safe_join(&dest, std::path::Path::new("etc/passwd")).is_ok());
    }

    #[test]
    fn rejects_degenerate_whiteout_names() {
        let root = test_root("whiteout-name");
        std::fs::create_dir_all(&root).unwrap();

        for name in ["dir/.wh.", "dir/.wh..", "dir/.wh..."] {
            let tar_bytes = build_tar(&[(name, None)]);
            let blob = root.join("layer.blob");
            std::fs::write(&blob, &tar_bytes).unwrap();

            let dest = root.join("layer");
            let _ = std::fs::remove_dir_all(&dest);
            std::fs::create_dir_all(dest.join("dir")).unwrap();
            std::fs::write(dest.join("dir/keep.txt"), b"keep").unwrap();

            let error = unpack_layer(&blob, Compression::None, &dest, None)
                .expect_err("degenerate whiteout name must be rejected");
            assert!(matches!(error, ContainerError::Unsupported(_)), "unexpected error: {error}");

            // The parent directory and its existing contents must survive.
            assert!(dest.join("dir/keep.txt").is_file(), "{name} deleted its parent directory");
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_whiteout_through_symlink() {
        use std::os::unix::fs::symlink;

        let root = test_root("whiteout-symlink");
        std::fs::create_dir_all(&root).unwrap();
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();

        let tar_bytes = build_tar(&[("escape/.wh.victim", None)]);
        let blob = root.join("layer.blob");
        std::fs::write(&blob, &tar_bytes).unwrap();

        let dest = root.join("layer");
        std::fs::create_dir_all(&dest).unwrap();
        symlink(&outside, dest.join("escape")).unwrap();

        let error = unpack_layer(&blob, Compression::None, &dest, None)
            .expect_err("whiteout through a symlinked directory must be rejected");
        assert!(matches!(error, ContainerError::Unsupported(_)), "unexpected error: {error}");
        assert!(!outside.join("victim").exists(), "whiteout escaped the extraction root");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn directory_entry_cannot_delete_host_file_through_symlink() {
        let root = test_root("dir-symlink-escape");
        std::fs::create_dir_all(&root).unwrap();
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim");
        std::fs::write(&victim, b"precious").unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        let mut link_hdr = tar::Header::new_gnu();
        link_hdr.set_entry_type(tar::EntryType::Symlink);
        link_hdr.set_size(0);
        link_hdr.set_mode(0o777);
        link_hdr.set_cksum();
        builder.append_link(&mut link_hdr, "escape", &outside).unwrap();

        let mut dir_hdr = tar::Header::new_gnu();
        dir_hdr.set_entry_type(tar::EntryType::Directory);
        dir_hdr.set_size(0);
        dir_hdr.set_mode(0o755);
        dir_hdr.set_cksum();
        builder.append_data(&mut dir_hdr, "escape/victim/", std::io::empty()).unwrap();
        let tar_bytes = builder.into_inner().unwrap();

        let blob = root.join("layer.blob");
        std::fs::write(&blob, &tar_bytes).unwrap();
        let dest = root.join("layer");

        let _ = unpack_layer(&blob, Compression::None, &dest, None);
        assert!(victim.is_file(), "host file must not be deleted through a symlinked directory");
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unpack_cancellation_mid_large_regular_file_does_not_spin() {
        // A reader that cancels the token after yielding the first 16 KiB chunk
        // of a multi-MiB regular file, proving `std::io::copy` inside `tar`
        // terminates immediately rather than spinning on `Interrupted`.
        struct CancelAfterFirstChunk<R> {
            inner: R,
            cancel: tokio_util::sync::CancellationToken,
            bytes_read: usize,
        }
        impl<R: std::io::Read> std::io::Read for CancelAfterFirstChunk<R> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.inner.read(buf)?;
                self.bytes_read += n;
                if self.bytes_read >= 16 * 1024 {
                    self.cancel.cancel();
                }
                Ok(n)
            }
        }

        let payload = vec![b'A'; 4 * 1024 * 1024];
        let tar_bytes = build_tar(&[("big.bin", Some(&payload))]);

        let cancel = tokio_util::sync::CancellationToken::new();
        let inner = CancelAfterFirstChunk {
            inner: std::io::Cursor::new(tar_bytes.clone()),
            cancel: cancel.clone(),
            bytes_read: 0,
        };
        let mut limited = super::HashingLimitedReader::new(
            inner,
            super::MAX_UNCOMPRESSED_LAYER_BYTES,
            Some(cancel.clone()),
        );
        let copy_err = std::io::copy(&mut limited, &mut std::io::sink())
            .expect_err("copy must abort immediately when cancelled");
        assert_ne!(copy_err.kind(), std::io::ErrorKind::Interrupted);
        assert!(cancel.is_cancelled());

        // Also verify full `unpack_layer_cancellable` aborts promptly on a
        // large regular file when cancelled mid-extraction.
        let root = test_root("cancel-large-file");
        std::fs::create_dir_all(&root).unwrap();
        let blob = root.join("large.tar");
        std::fs::write(&blob, &tar_bytes).unwrap();
        let dest = root.join("dest");

        let token = tokio_util::sync::CancellationToken::new();
        let token_trigger = token.clone();
        let handle = std::thread::spawn(move || {
            super::unpack_layer_cancellable(&blob, Compression::None, &dest, None, Some(token))
        });
        token_trigger.cancel();
        let res = handle.join().unwrap();
        assert!(matches!(res, Err(ContainerError::Cancelled) | Ok(())));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unpack_rejects_oversized_tar_extension_header_in_layer() {
        let root = test_root("oversized-layer-ext");
        std::fs::create_dir_all(&root).unwrap();
        let mut hdr = [0u8; 512];
        hdr[156] = b'L';
        hdr[124..136].copy_from_slice(format!("{:011o}\0", 16 * 1024 * 1024).as_bytes());
        let blob = root.join("bad-layer.tar");
        std::fs::write(&blob, hdr).unwrap();
        let dest = root.join("dest");

        let err = unpack_layer(&blob, Compression::None, &dest, None)
            .expect_err("oversized inner layer tar extension must be rejected");
        assert!(err.to_string().contains("tar extension header exceeds"), "unexpected: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
