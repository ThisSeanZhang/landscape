//! Layer extraction: tar unpacking plus the path-safety and overlayfs
//! whiteout/opaque encoding used by the image store.

use std::ffi::OsStr;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use super::{Compression, OVERLAY_OPAQUE, OVERLAY_WHITEOUT};
use crate::error::{ContainerError, ContainerResult};

pub(super) fn unpack_layer(
    blob: &Path,
    compression: Compression,
    dest: &Path,
) -> ContainerResult<()> {
    std::fs::create_dir_all(dest)?;

    let file = std::fs::File::open(blob)?;
    let reader: Box<dyn Read> = match compression {
        Compression::None => Box::new(file),
        Compression::Gzip => Box::new(flate2::read::GzDecoder::new(file)),
        Compression::Zstd => Box::new(zstd::stream::read::Decoder::new(file)?),
    };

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

    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel = entry.path()?.into_owned();
        let file_name = rel.file_name().and_then(|s| s.to_str()).unwrap_or_default();

        // OCI whiteouts are encoded for overlayfs instead of being applied.
        // `opaque=y` marks a fully opaque directory; `opaque=x` only marks a
        // directory as containing xattr whiteouts (it does NOT hide the whole
        // directory), matching the encoding the kernel's overlayfs understands.
        if file_name == ".wh..wh..opq" {
            let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
            let parent = create_dir_all_nofollow(dest, parent_rel)?;
            set_opaque_value(&parent, b"y")?;
            continue;
        }
        if let Some(real_name) = file_name.strip_prefix(".wh.") {
            let target_name = validate_whiteout_target_name(real_name)?;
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

        let xattrs = allowed_pax_xattrs(&mut entry)?;
        entry.unpack_in(dest)?;

        // Only regular files and directories can safely carry xattrs; skip
        // symlinks/hardlinks so we never follow a link outside the layer.
        if matches!(entry_type, tar::EntryType::Regular | tar::EntryType::Directory) {
            let target = resolve_nofollow(dest, &rel)?;
            for (name, value) in xattrs {
                xattr::set(&target, OsStr::new(&name), &value)
                    .map_err(|error| map_setxattr_error(&name, &target, error))?;
            }
        }
    }

    Ok(())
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
            ContainerError::Unsupported(format!(
                "cannot set xattr {name} on {}: {error} (trusted.* requires root/CAP_SYS_ADMIN \
                 and a local filesystem)",
                path.display()
            ))
        }
        _ => ContainerError::Io(error),
    }
}

/// A `.wh.<name>` entry must name exactly one regular path component. Rejecting
/// empty / `.` / `..` / nested names prevents a crafted layer from deleting its
/// own parent directory or escaping the extraction root.
fn validate_whiteout_target_name(real_name: &str) -> ContainerResult<&str> {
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
    fn unpacks_regular_files() {
        let root = test_root("unpack");
        std::fs::create_dir_all(&root).unwrap();
        let tar_bytes = build_tar(&[("etc/hello.txt", Some(b"hi there"))]);
        let blob = root.join("layer.blob");
        std::fs::write(&blob, &tar_bytes).unwrap();

        let dest = root.join("layer");
        unpack_layer(&blob, Compression::None, &dest).unwrap();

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
        if let Err(error) = unpack_layer(&blob, Compression::None, &dest) {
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
        unpack_layer(&blob, Compression::None, &dest).unwrap();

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

            let error = unpack_layer(&blob, Compression::None, &dest)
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

        let error = unpack_layer(&blob, Compression::None, &dest)
            .expect_err("whiteout through a symlinked directory must be rejected");
        assert!(matches!(error, ContainerError::Unsupported(_)), "unexpected error: {error}");
        assert!(!outside.join("victim").exists(), "whiteout escaped the extraction root");

        let _ = std::fs::remove_dir_all(&root);
    }
}
