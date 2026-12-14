//! Symlink-safe access to paths inside a container rootfs.
//!
//! Container image layers are untrusted. A path such as `<rootfs>/etc` can be
//! an absolute symlink (e.g. `etc -> /etc`), which a plain `std::fs` call would
//! resolve against the *host* root because the bundle is not chrooted. All
//! access here goes through `openat2(2)` with `RESOLVE_IN_ROOT`/`RESOLVE_BENEATH`
//! so symlinks are resolved inside the rootfs, never on the host.

use std::{fs::File, io::Read as _, os::fd::OwnedFd, path::Path};

use std::{io::Write as _, path::Component};

use nix::{
    errno::Errno,
    fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2},
    sys::stat::{Mode, SFlag, fstat},
};

use nix::{
    sys::stat::{fchmod, mkdirat},
    unistd::{UnlinkatFlags, unlinkat},
};

use crate::error::{ContainerError, ContainerResult};

/// Upper bound for metadata files such as `/etc/passwd` and `/etc/group`.
const MAX_METADATA_FILE_BYTES: i64 = 1 << 20;

fn io_error(error: Errno) -> ContainerError {
    if error == Errno::ENOSYS {
        return ContainerError::Unsupported(
            "openat2 is required for safe rootfs access (Linux 6.12+)".to_string(),
        );
    }
    ContainerError::Io(std::io::Error::from(error))
}

fn open_root(rootfs: &Path) -> ContainerResult<OwnedFd> {
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    open(rootfs, flags, Mode::empty()).map_err(io_error)
}

fn open_in_root(root: &OwnedFd, relative: &Path, flags: OFlag) -> Result<OwnedFd, Errno> {
    let how = OpenHow::new()
        .flags(flags | OFlag::O_CLOEXEC)
        .mode(Mode::empty())
        .resolve(ResolveFlag::RESOLVE_IN_ROOT | ResolveFlag::RESOLVE_NO_MAGICLINKS);
    openat2(root, relative, how)
}

/// Read a file relative to `rootfs`, following symlinks *inside* the rootfs.
///
/// Returns `None` when the path does not exist. Non-UTF-8 content is an error.
pub(crate) fn read_to_string(rootfs: &Path, relative: &Path) -> ContainerResult<Option<String>> {
    let root = open_root(rootfs)?;
    match open_in_root(&root, relative, OFlag::O_RDONLY | OFlag::O_NONBLOCK) {
        Ok(fd) => {
            // Refuse FIFOs/devices: an image-supplied `/etc/passwd` must not
            // make bundle preparation block or read unbounded data.
            let stat = fstat(&fd).map_err(io_error)?;
            if stat.st_mode & SFlag::S_IFMT.bits() != SFlag::S_IFREG.bits() {
                return Ok(None);
            }
            if stat.st_size > MAX_METADATA_FILE_BYTES {
                return Err(ContainerError::Unsupported(format!(
                    "rootfs metadata file is too large: {}",
                    relative.display()
                )));
            }

            let file = File::from(fd);
            let mut bytes = Vec::new();
            let mut limited = file.take(MAX_METADATA_FILE_BYTES as u64 + 1);
            limited.read_to_end(&mut bytes)?;
            if bytes.len() as i64 > MAX_METADATA_FILE_BYTES {
                return Err(ContainerError::Unsupported(format!(
                    "rootfs metadata file is too large: {}",
                    relative.display()
                )));
            }
            let content = String::from_utf8(bytes)
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
            Ok(Some(content))
        }
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(io_error(error)),
    }
}

/// Write `content` to `relative` inside `rootfs`, creating parent directories.
///
/// Parent components must be real directories (no symlinks) and any existing
/// entry at the target path is replaced without following it.
pub(crate) fn write_file(
    rootfs: &Path,
    relative: &Path,
    content: &[u8],
    mode: Mode,
) -> ContainerResult<()> {
    let root = open_root(rootfs)?;
    let parent = relative.parent().unwrap_or_else(|| Path::new(""));
    let name = relative
        .file_name()
        .ok_or_else(|| ContainerError::Runtime("missing file name".to_string()))?;
    let parent_fd = open_or_create_dir(&root, parent)?;

    // Remove an existing file or symlink. `unlinkat` never follows the final
    // component, so a symlink is removed rather than its target.
    match unlinkat(&parent_fd, name, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => {}
        Err(error) => return Err(io_error(error)),
    }

    let how = OpenHow::new()
        .flags(
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        )
        .mode(mode)
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_MAGICLINKS);
    let fd = openat2(&parent_fd, name, how).map_err(io_error)?;
    // `open` mode is masked by the umask; make the container-readable mode
    // explicit so non-root processes can read the file.
    fchmod(&fd, mode).map_err(io_error)?;
    let mut file = File::from(fd);
    file.write_all(content)?;
    Ok(())
}

fn open_or_create_dir(root: &OwnedFd, relative: &Path) -> ContainerResult<OwnedFd> {
    let dir_mode = Mode::from_bits_truncate(0o755);
    let mut current = root.try_clone().map_err(ContainerError::Io)?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            match component {
                Component::CurDir => continue,
                _ => {
                    return Err(ContainerError::Runtime(format!(
                        "invalid rootfs path component in {}",
                        relative.display()
                    )));
                }
            }
        };

        let how = OpenHow::new()
            .flags(OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .mode(Mode::empty())
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_MAGICLINKS);
        match openat2(&current, name, how) {
            Ok(fd) => current = fd,
            Err(Errno::ENOENT) => {
                match mkdirat(&current, name, dir_mode) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(error) => return Err(io_error(error)),
                }
                let fd = openat2(&current, name, how).map_err(io_error)?;
                fchmod(&fd, dir_mode).map_err(io_error)?;
                current = fd;
            }
            Err(error) => return Err(io_error(error)),
        }
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink, path::Path};

    use nix::sys::stat::Mode;

    use super::write_file;
    use super::{MAX_METADATA_FILE_BYTES, read_to_string};

    fn temp_rootfs() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn reads_absolute_symlink_inside_rootfs() {
        let root = temp_rootfs();
        fs::create_dir_all(root.path().join("etc")).unwrap();
        fs::write(root.path().join("etc/passwd"), "root:x:0:0::/:/bin/sh\n").unwrap();
        symlink("/etc/passwd", root.path().join("passwd-link")).unwrap();

        let content = read_to_string(root.path(), Path::new("passwd-link")).unwrap();
        assert_eq!(content.as_deref(), Some("root:x:0:0::/:/bin/sh\n"));
    }

    #[test]
    fn absolute_symlink_cannot_escape_rootfs() {
        let root = temp_rootfs();
        // `escape -> /etc/passwd` must resolve to `<rootfs>/etc/passwd`, which
        // does not exist here, rather than the host's `/etc/passwd`.
        symlink("/etc/passwd", root.path().join("escape")).unwrap();
        assert_eq!(read_to_string(root.path(), Path::new("escape")).unwrap(), None);
    }

    #[test]
    fn write_replaces_symlink_without_following_it() {
        let root = temp_rootfs();
        fs::create_dir_all(root.path().join("etc")).unwrap();
        let outside = root.path().join("outside");
        fs::write(&outside, b"keep").unwrap();
        symlink(&outside, root.path().join("etc/resolv.conf")).unwrap();

        write_file(
            root.path(),
            Path::new("etc/resolv.conf"),
            b"nameserver 1.1.1.1\n",
            Mode::from_bits_truncate(0o644),
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(root.path().join("etc/resolv.conf")).unwrap(),
            "nameserver 1.1.1.1\n"
        );
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep");
    }

    #[test]
    fn write_rejects_symlinked_parent() {
        let root = temp_rootfs();
        let outside = root.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, root.path().join("etc")).unwrap();

        let result = write_file(
            root.path(),
            Path::new("etc/resolv.conf"),
            b"x",
            Mode::from_bits_truncate(0o644),
        );
        assert!(result.is_err());
    }

    #[test]
    fn rejects_oversized_metadata_files() {
        let root = temp_rootfs();
        let path = root.path().join("passwd");
        let file = fs::File::create(&path).unwrap();
        file.set_len(MAX_METADATA_FILE_BYTES as u64 + 1).unwrap();

        assert!(read_to_string(root.path(), Path::new("passwd")).is_err());
    }

    #[test]
    fn ignores_non_regular_files() {
        let root = temp_rootfs();
        let fifo = root.path().join("fifo");
        nix::unistd::mkfifo(&fifo, Mode::from_bits_truncate(0o600)).unwrap();

        assert_eq!(read_to_string(root.path(), Path::new("fifo")).unwrap(), None);
    }

    #[test]
    fn write_creates_traversable_parent_directories() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_rootfs();
        write_file(
            root.path(),
            Path::new("etc/resolv.conf"),
            b"nameserver 1.1.1.1\n",
            Mode::from_bits_truncate(0o644),
        )
        .unwrap();

        let mode = fs::metadata(root.path().join("etc")).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "directories must be traversable");
    }
}
