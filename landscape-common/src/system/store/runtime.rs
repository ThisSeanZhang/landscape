use std::path::Path;

use crate::LANDSCAPE_DB_SQLITE_NAME;

#[derive(Clone, Debug)]
pub struct StoreRuntimeConfig {
    pub database_path: String,
}

/// Restrict permissions on a SQLite database file (and its optional `-wal`/`-shm`
/// sidecars when present) to `0o600` on Unix so local non-root accounts cannot read
/// stored signing keys or password hashes. Propagates all metadata/permission errors
/// and tolerates only `NotFound` for optional `-wal`/`-shm` sidecars.
pub fn tighten_sqlite_file_permissions(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tighten = |candidate: &Path, required: bool| -> Result<(), std::io::Error> {
            match std::fs::symlink_metadata(candidate) {
                Ok(meta) if meta.is_file() => {
                    std::fs::set_permissions(candidate, std::fs::Permissions::from_mode(0o600))
                }
                Ok(_) => Err(std::io::Error::other(format!(
                    "expected regular SQLite file at '{}'",
                    candidate.display()
                ))),
                Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        };
        tighten(path, true)?;
        tighten(Path::new(&format!("{}-wal", path.display())), false)?;
        tighten(Path::new(&format!("{}-shm", path.display())), false)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Best-effort pre-connect extraction of a filesystem path from a `sqlite://...` URL.
/// Authoritative permission enforcement after connect uses SQLite's `PRAGMA database_list`.
pub fn sqlite_file_path_from_url(url: &str) -> Option<std::path::PathBuf> {
    let rest = url.strip_prefix("sqlite://").or_else(|| url.strip_prefix("sqlite:"))?;
    let path = rest.split('?').next()?;
    let path = percent_encoding::percent_decode_str(path).decode_utf8().ok()?;
    if path.is_empty() || path == ":memory:" || sqlite_has_mode(url, "memory") {
        return None;
    }
    Some(std::path::PathBuf::from(path.as_ref()))
}

pub fn sqlite_has_mode(url: &str, mode: &str) -> bool {
    url.split_once('?').is_some_and(|(_, query)| {
        form_urlencoded::parse(query.as_bytes()).any(|(k, v)| k == "mode" && v == mode)
    })
}

impl StoreRuntimeConfig {
    pub fn create_default_db_store(home_path: &Path) -> String {
        let path = home_path.join(LANDSCAPE_DB_SQLITE_NAME);
        if path.exists() {
            if path.is_dir() {
                tracing::error!(
                    path = %path.display(),
                    "expected a file path for database, but found a directory"
                );
            } else if let Err(error) = tighten_sqlite_file_permissions(&path) {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "failed to tighten existing SQLite file permissions to 0600"
                );
            }
        } else {
            if let Some(parent) = path.parent()
                && !parent.exists()
                && let Err(error) = std::fs::create_dir_all(parent)
            {
                tracing::error!(
                    path = %parent.display(),
                    %error,
                    "failed to create database directory"
                );
            }
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(_) => {
                    if let Err(error) = tighten_sqlite_file_permissions(&path) {
                        tracing::warn!(
                            path = %path.display(),
                            %error,
                            "failed to tighten newly created SQLite file permissions to 0600"
                        );
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = tighten_sqlite_file_permissions(&path);
                }
                Err(error) => {
                    tracing::error!(path = %path.display(), %error, "failed to create database file");
                }
            }
        }
        format!("sqlite://{}?mode=rwc", path.display())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_paths_follow_sqlx_decoding_and_modes() {
        assert_eq!(
            sqlite_file_path_from_url("sqlite:///tmp/a%20b+%23%3F.db?cache=shared&mode=ro")
                .unwrap(),
            Path::new("/tmp/a b+#?.db")
        );
        assert!(sqlite_has_mode("sqlite:test?cache=shared&mode=r%6F", "ro"));
        assert!(sqlite_file_path_from_url("sqlite::memory:?cache=shared").is_none());
        assert!(sqlite_file_path_from_url("sqlite://named?cache=shared&mode=memory").is_none());
    }
}
