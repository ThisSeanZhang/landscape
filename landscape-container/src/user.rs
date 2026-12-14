//! Container run-as identity resolution.
//!
//! Landscape never runs workloads as host root by default. The order is:
//! explicit `security.run_as` -> image non-root `User` -> the dedicated
//! `landscape-app` account.
//!
//! Explicit `run_as` names are resolved through host NSS. The image's own
//! `User` is resolved against the image rootfs (`/etc/passwd` + `/etc/group`),
//! matching Docker/Podman semantics rather than the host's user database.
//!
//! The `landscape-app` account itself is provisioned by the installer
//! (`lkit`); this crate never mutates `/etc/passwd`. At runtime we only look it
//! up. If it is absent we fall back to the deterministic numeric identity
//! `65532:65532`, which the kernel accepts without a `/etc/passwd` entry.

use std::path::Path;

use nix::unistd::{Group, Uid, User};

use crate::error::{ContainerError, ContainerResult};

/// Default unprivileged account used for containers.
pub const DEFAULT_CONTAINER_USER: &str = "landscape-app";
/// Deterministic fallback uid (lkit should create the account with this uid).
pub const DEFAULT_CONTAINER_UID: u32 = 65532;
/// Deterministic fallback gid.
pub const DEFAULT_CONTAINER_GID: u32 = 65532;

/// Resolved numeric identity passed to the OCI runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdentity {
    pub uid: u32,
    pub gid: u32,
    pub additional_gids: Vec<u32>,
}

impl UserIdentity {
    pub fn new(uid: u32, gid: u32) -> Self {
        Self { uid, gid, additional_gids: Vec::new() }
    }

    pub fn is_root(&self) -> bool {
        self.uid == 0 || self.gid == 0
    }
}

fn lookup_name(name: &str) -> Option<UserIdentity> {
    User::from_name(name)
        .ok()
        .flatten()
        .map(|user| UserIdentity::new(user.uid.as_raw(), user.gid.as_raw()))
}

fn lookup_uid(uid: u32) -> Option<UserIdentity> {
    User::from_uid(Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|user| UserIdentity::new(user.uid.as_raw(), user.gid.as_raw()))
}

fn lookup_group_name(name: &str) -> Option<u32> {
    Group::from_name(name).ok().flatten().map(|g| g.gid.as_raw())
}

/// Identity used when no explicit `run_as` is configured.
///
/// Uses `landscape-app` when the installer created it, otherwise the fixed
/// numeric fallback (no passwd entry needed).
pub fn default_identity() -> UserIdentity {
    lookup_name(DEFAULT_CONTAINER_USER)
        .unwrap_or_else(|| UserIdentity::new(DEFAULT_CONTAINER_UID, DEFAULT_CONTAINER_GID))
}

/// Resolve an explicit spec: a host user name, `uid`, `uid:gid`, `name:group`,
/// `name:gid`, or `uid:group`.
///
/// - `user:group` resolves each side (numeric or host NSS).
/// - `uid` uses the account's gid if the uid exists, otherwise `gid = uid`.
/// - a name is looked up through NSS and must exist.
pub fn resolve(spec: &str) -> ContainerResult<UserIdentity> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err(ContainerError::Runtime("empty run_as user".to_string()));
    }

    if let Some((user_part, group_part)) = spec.split_once(':') {
        let user_part = user_part.trim();
        let group_part = group_part.trim();
        if user_part.is_empty() || group_part.is_empty() || group_part.contains(':') {
            return Err(ContainerError::Runtime(format!("invalid run_as spec: {spec:?}")));
        }

        let uid = match user_part.parse::<u32>() {
            Ok(uid) => uid,
            Err(_) => lookup_name(user_part)
                .map(|id| id.uid)
                .ok_or_else(|| ContainerError::UserNotFound(spec.to_string()))?,
        };
        let gid = match group_part.parse::<u32>() {
            Ok(gid) => gid,
            Err(_) => lookup_group_name(group_part)
                .ok_or_else(|| ContainerError::UserNotFound(spec.to_string()))?,
        };
        return Ok(UserIdentity::new(uid, gid));
    }

    if let Ok(uid) = spec.parse::<u32>() {
        return Ok(lookup_uid(uid).unwrap_or_else(|| UserIdentity::new(uid, uid)));
    }

    lookup_name(spec).ok_or_else(|| ContainerError::UserNotFound(spec.to_string()))
}

/// Reject uid 0 unless the caller explicitly opted in.
pub fn ensure_identity(identity: UserIdentity, allow_root: bool) -> ContainerResult<UserIdentity> {
    if identity.is_root() && !allow_root {
        return Err(ContainerError::Runtime(
            "refusing to run as root; set security.run_as_root=true to allow it".to_string(),
        ));
    }
    Ok(identity)
}

/// Resolve the identity a container should run as.
///
/// `run_as` wins when present; otherwise [`default_identity`] is used. Root is
/// rejected unless `allow_root` is set.
pub fn ensure(run_as: Option<&str>, allow_root: bool) -> ContainerResult<UserIdentity> {
    let identity = match run_as {
        Some(spec) => resolve(spec)?,
        None => default_identity(),
    };

    ensure_identity(identity, allow_root)
}

/// Resolve an image's `User` against the image rootfs.
///
/// The image user is looked up in `<rootfs>/etc/passwd` and `<rootfs>/etc/group`
/// (Docker/Podman semantics), never in the host user database. Accepted forms:
///
/// - `uid:gid`: ids used verbatim.
/// - `uid`: the uid; its passwd gid when present, otherwise `uid`.
/// - `name`: looked up in the image passwd.
/// - `name:group` / `uid:group`: user and group looked up in the image files.
///
/// Unknown names are an error rather than silently falling back to root.
pub fn resolve_in_image(spec: &str, rootfs: &Path) -> ContainerResult<UserIdentity> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err(ContainerError::Runtime("empty image user".to_string()));
    }

    let passwd = crate::rootfs::read_to_string(rootfs, Path::new("etc/passwd"))?;
    let group = crate::rootfs::read_to_string(rootfs, Path::new("etc/group"))?;
    resolve_from_files(spec, passwd.as_deref().unwrap_or(""), group.as_deref().unwrap_or(""))
}

/// `name:uid:gid` entries parsed from an `/etc/passwd` body.
fn parse_passwd(content: &str) -> Vec<(String, u32, u32)> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let mut fields = line.split(':');
            let name = fields.next()?;
            if name.is_empty() {
                return None;
            }
            let _password = fields.next()?;
            let uid = fields.next()?.parse().ok()?;
            let gid = fields.next()?.parse().ok()?;
            Some((name.to_string(), uid, gid))
        })
        .collect()
}

/// `(name, gid, members)` entries parsed from an `/etc/group` body.
fn parse_group(content: &str) -> Vec<(String, u32, Vec<String>)> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let mut fields = line.split(':');
            let name = fields.next()?;
            if name.is_empty() {
                return None;
            }
            let _password = fields.next()?;
            let gid = fields.next()?.parse().ok()?;
            let members = fields
                .next()
                .unwrap_or("")
                .split(',')
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string)
                .collect();
            Some((name.to_string(), gid, members))
        })
        .collect()
}

fn supplementary_gids(
    user_name: &str,
    primary_gid: u32,
    groups: &[(String, u32, Vec<String>)],
) -> Vec<u32> {
    let mut gids = Vec::new();
    for (_, gid, members) in groups {
        if *gid != primary_gid && members.iter().any(|m| m == user_name) && !gids.contains(gid) {
            gids.push(*gid);
        }
    }
    gids
}

fn resolve_from_files(spec: &str, passwd: &str, group: &str) -> ContainerResult<UserIdentity> {
    let passwd = parse_passwd(passwd);
    let group = parse_group(group);

    if let Some((user_part, group_part)) = spec.split_once(':') {
        let user_part = user_part.trim();
        let group_part = group_part.trim();
        if user_part.is_empty() || group_part.is_empty() || group_part.contains(':') {
            return Err(ContainerError::Runtime(format!("invalid image user spec: {spec:?}")));
        }

        let (uid, resolved_name) = match user_part.parse::<u32>() {
            Ok(uid) => {
                let name = passwd
                    .iter()
                    .find(|(_, entry_uid, _)| *entry_uid == uid)
                    .map(|(n, _, _)| n.as_str());
                (uid, name)
            }
            Err(_) => passwd
                .iter()
                .find(|(name, _, _)| name == user_part)
                .map(|(n, uid, _)| (*uid, Some(n.as_str())))
                .ok_or_else(|| ContainerError::UserNotFound(spec.to_string()))?,
        };
        let gid = match group_part.parse::<u32>() {
            Ok(gid) => gid,
            Err(_) => group
                .iter()
                .find(|(name, _, _)| name == group_part)
                .map(|(_, gid, _)| *gid)
                .ok_or_else(|| ContainerError::UserNotFound(spec.to_string()))?,
        };
        let additional_gids =
            resolved_name.map(|name| supplementary_gids(name, gid, &group)).unwrap_or_default();
        return Ok(UserIdentity { uid, gid, additional_gids });
    }

    if let Ok(uid) = spec.parse::<u32>() {
        if let Some((name, _, gid)) = passwd.iter().find(|(_, entry_uid, _)| *entry_uid == uid) {
            let additional_gids = supplementary_gids(name, *gid, &group);
            return Ok(UserIdentity { uid, gid: *gid, additional_gids });
        }
        return Ok(UserIdentity::new(uid, uid));
    }

    passwd
        .iter()
        .find(|(name, _, _)| name == spec)
        .map(|(name, uid, gid)| UserIdentity {
            uid: *uid,
            gid: *gid,
            additional_gids: supplementary_gids(name, *gid, &group),
        })
        .ok_or_else(|| ContainerError::UserNotFound(spec.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_numeric_uid() {
        let identity = resolve("65532").unwrap();
        assert_eq!(identity.uid, 65532);
    }

    #[test]
    fn parses_uid_gid() {
        let identity = resolve("1000:1001").unwrap();
        assert_eq!(identity, UserIdentity::new(1000, 1001));
    }

    #[test]
    fn default_identity_is_not_root() {
        assert!(!default_identity().is_root());
    }

    #[test]
    fn rejects_root_without_opt_in() {
        assert!(ensure(Some("0"), false).is_err());
        assert!(ensure(Some("0:0"), false).is_err());
        assert!(ensure(Some("1000:0"), false).is_err());
    }

    #[test]
    fn allows_root_with_opt_in() {
        let identity = ensure(Some("0:0"), true).unwrap();
        assert!(identity.is_root());
    }

    fn image_rootfs() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("etc")).unwrap();
        std::fs::write(
            root.path().join("etc/passwd"),
            "# comment\nroot:x:0:0:root:/root:/bin/sh\nnginx:x:101:102:nginx:/nonexistent:/sbin/nologin\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("etc/group"),
            "root:x:0:\nnginx:x:102:\nstaff:x:50:nginx\n",
        )
        .unwrap();
        root
    }

    #[test]
    fn resolves_image_name_from_rootfs() {
        let root = image_rootfs();
        let identity = resolve_in_image("nginx", root.path()).unwrap();
        assert_eq!(identity, UserIdentity { uid: 101, gid: 102, additional_gids: vec![50] });
    }

    #[test]
    fn numeric_uid_uses_image_passwd_gid() {
        let root = image_rootfs();
        let identity = resolve_in_image("101", root.path()).unwrap();
        assert_eq!(identity, UserIdentity { uid: 101, gid: 102, additional_gids: vec![50] });

        let unknown = resolve_in_image("1000", root.path()).unwrap();
        assert_eq!(unknown, UserIdentity::new(1000, 1000));
    }

    #[test]
    fn resolves_image_name_and_group() {
        let root = image_rootfs();
        assert_eq!(
            resolve_in_image("nginx:staff", root.path()).unwrap(),
            UserIdentity::new(101, 50)
        );
        assert_eq!(resolve_in_image("101:staff", root.path()).unwrap(), UserIdentity::new(101, 50));
    }

    #[test]
    fn unknown_image_user_is_an_error() {
        let root = image_rootfs();
        assert!(matches!(
            resolve_in_image("missing", root.path()),
            Err(ContainerError::UserNotFound(_))
        ));
        assert!(matches!(
            resolve_in_image("nginx:missing", root.path()),
            Err(ContainerError::UserNotFound(_))
        ));
    }

    #[test]
    fn missing_image_passwd_only_allows_numeric_ids() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            resolve_in_image("1000:1000", root.path()).unwrap(),
            UserIdentity::new(1000, 1000)
        );
        assert!(resolve_in_image("nginx", root.path()).is_err());
    }
}
