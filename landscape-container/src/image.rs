//! OCI image pulling and a global, content-addressed **per-layer** store.
//!
//! Layout under `<store_root>/` (all directories created `0700`):
//!
//! ```text
//! layers/sha256-<layer-digest>/
//!   diff/                            extracted layer diff, shared by every image
//!   .ready                           outside `diff/` so it never leaks into container `/`
//! images/sha256-<manifest-digest>/   image metadata only
//!   manifest.json
//!   image-config.json
//!   .ready
//! refs/<sanitized-reference>         text file containing the manifest digest
//! tmp/                               transient layer downloads
//! ```
//!
//! Layers are downloaded once, decompressed once and kept as one directory per
//! layer (keyed by the compressed layer digest). Images never materialise a
//! merged rootfs; the runtime stacks the per-layer directories with overlayfs.
//! The compressed layer blob is only kept while it is being downloaded and is
//! deleted after a successful extraction, matching Podman/classic Docker.
//!
//! Deletions inside a layer (`.wh.<name>` and `.wh..wh..opq`) cannot be applied
//! at extraction time because the same layer directory may be stacked under
//! different lower layers. They are encoded as overlayfs whiteouts instead:
//! - `.wh.<name>` -> zero-size regular file + `trusted.overlay.whiteout` xattr,
//!   with the containing directory marked `trusted.overlay.opaque="x"`.
//! - `.wh..wh..opq` -> directory xattr `trusted.overlay.opaque="y"`.
//!
//! These match the kernel's overlayfs on-disk encoding: `opaque="y"` is a fully
//! opaque directory, while `opaque="x"` only flags a directory as containing
//! xattr whiteouts (it does *not* hide the whole directory). Such layers are
//! intended to be consumed as overlayfs *lower* layers; the `trusted.` namespace
//! requires root/CAP_SYS_ADMIN, hence the store probes for it before pulling.

mod config;
mod flow_proxy;
mod import;
mod reference;
mod unpack;

use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    fmt,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use futures::TryStreamExt;
use landscape_common::system::container::{
    ContainerImageSummary, ContainerRegistry, ContainerRegistryKind, ContainerRegistryRoute,
};
use oci_client::{
    Client, Reference,
    client::{ClientConfig, ClientProtocol},
    manifest::{OciDescriptor, OciImageManifest},
    secrets::RegistryAuth,
};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use crate::error::{ContainerError, ContainerResult};

pub use config::{Compression, ImageConfig, PulledImage};
pub use reference::{normalise_reference, validate_image_reference};

use flow_proxy::FlowProxyHandle;
use oci_client::errors::OciDistributionError;
use reference::{hash_reference, parse_content_digest};

const READY_MARKER: &str = ".ready";
const DIFF_DIR: &str = "diff";
const MANIFEST_FILE: &str = "manifest.json";
const CONFIG_FILE: &str = "image-config.json";
const OVERLAY_WHITEOUT: &str = "trusted.overlay.whiteout";
const OVERLAY_OPAQUE: &str = "trusted.overlay.opaque";

/// Maximum compressed blob size accepted for a single image layer (2 GiB).
const MAX_LAYER_BLOB_BYTES: i64 = 2 * 1024 * 1024 * 1024;
const MAX_IMAGE_LAYERS: usize = 256;
const MAX_CONFIG_BYTES: i64 = 16 * 1024 * 1024;
const REGISTRY_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REGISTRY_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Create a directory and enforce `0o700` permissions so unprivileged local
/// host users cannot traverse extracted layer trees containing setuid/cap files.
fn create_private_dir_all(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

struct TempPathGuard {
    path: PathBuf,
    is_dir: bool,
    armed: bool,
}

impl TempPathGuard {
    fn file(path: PathBuf) -> Self {
        Self { path, is_dir: false, armed: true }
    }

    fn dir(path: PathBuf) -> Self {
        Self { path, is_dir: true, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if self.is_dir {
            let _ = std::fs::remove_dir_all(&self.path);
        } else {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Per-process sequence used to make transient paths unique, so concurrent
/// processes pulling the same layer never share a temp blob/directory.
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_id() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher as _, Hasher as _};

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand = RandomState::new().build_hasher().finish();
    format!("{}-{seq}-{rand:016x}", std::process::id())
}

/// Extract the originating PID from a temp entry named `<key>.<pid>-<seq>.<ext>`.
/// Returns `true` if the entry belongs to *another* currently-alive process,
/// so cross-process GC does not delete an active pull's staging files.
fn is_live_foreign_tmp(file_name: &str) -> bool {
    let Some(stem) = file_name.strip_suffix(".blob").or_else(|| file_name.strip_suffix(".tmp"))
    else {
        return false;
    };
    let Some((_, pid_seq)) = stem.rsplit_once('.') else {
        return false;
    };
    let Some((pid_str, _seq)) = pid_seq.split_once('-') else {
        return false;
    };
    let Ok(pid) = pid_str.parse::<u32>() else {
        return false;
    };
    if pid == std::process::id() {
        // Under `maintenance.write()`, no pull in this process can be active.
        return false;
    }
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Write `bytes` to `path` atomically (temp file in the same directory +
/// `rename`) so concurrent readers never observe a half-written file.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".tmp-{}", unique_tmp_id()));
    std::fs::write(&tmp, bytes)?;
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&tmp);
            Err(error)
        }
    }
}

/// Probe whether `root` lives on a filesystem able to hold the `trusted.*`
/// xattrs this store needs. The zero-size probe file is removed again; the
/// caller caches a success but retries after a failure.
fn probe_xattr_support(root: &Path) -> Result<(), String> {
    create_private_dir_all(root)
        .map_err(|error| format!("cannot create container store {}: {error}", root.display()))?;

    let probe = root.join(format!(".xattr-probe-{}", unique_tmp_id()));
    let _ = std::fs::remove_file(&probe);
    std::fs::File::create(&probe)
        .map_err(|error| format!("cannot create xattr probe file {}: {error}", probe.display()))?;

    let result = (|| {
        xattr::set(&probe, OsStr::new(OVERLAY_WHITEOUT), b"y").map_err(|error| {
            format!(
                "storage filesystem cannot set trusted.* xattrs; a local filesystem supporting \
                 trusted.overlay.* and root/CAP_SYS_ADMIN are required: {error}"
            )
        })?;
        match xattr::get(&probe, OsStr::new(OVERLAY_WHITEOUT)) {
            Ok(Some(value)) if value.as_slice() == b"y".as_slice() => Ok(()),
            Ok(_) => {
                Err("storage filesystem did not retain the trusted.overlay.whiteout xattr"
                    .to_string())
            }
            Err(error) => Err(format!("cannot read back trusted.* xattr: {error}")),
        }
    })();

    let _ = std::fs::remove_file(&probe);
    result
}

/// On-disk reference entry. Storing the original reference (instead of the
/// sanitised file name) keeps `list()` readable and avoids collisions between
/// references that sanitise to the same string.
#[derive(Debug, Serialize, Deserialize)]
struct RefEntry {
    reference: String,
    digest: String,
}

/// Concrete upstream endpoint + transport settings for one pull attempt.
#[derive(Clone)]
pub struct PullTarget {
    /// Fully-qualified OCI reference to fetch from this target.
    pub reference: String,
    /// Use plain HTTP instead of HTTPS for this target's registry host.
    pub use_http: bool,
    /// Skip TLS certificate verification for this target.
    pub accept_invalid_certs: bool,
    /// Outbound transport routing (`direct`, `flow`, or `proxy`).
    pub route: ContainerRegistryRoute,
    /// Optional basic credentials for this target.
    pub auth: Option<(String, String)>,
    /// True when this target is a mirror (used for logging fallback warnings).
    pub is_mirror: bool,
}

impl PullTarget {
    pub fn direct(reference: impl Into<String>) -> Self {
        Self {
            reference: reference.into(),
            use_http: false,
            accept_invalid_certs: false,
            route: ContainerRegistryRoute::Direct,
            auth: None,
            is_mirror: false,
        }
    }
}

impl fmt::Debug for PullTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullTarget")
            .field("reference", &self.reference)
            .field("use_http", &self.use_http)
            .field("accept_invalid_certs", &self.accept_invalid_certs)
            .field("route", &self.route)
            .field("auth", &self.auth.as_ref().map(|(u, _)| (u.as_str(), "******")))
            .field("is_mirror", &self.is_mirror)
            .finish()
    }
}

/// Options controlling a registry image pull.
#[derive(Clone)]
pub struct PullOptions {
    /// Ordered pull targets to try. When empty, defaults to a single direct
    /// HTTPS pull of the normalized `image_reference`.
    pub targets: Vec<PullTarget>,
    /// Optional cancellation token to abort the pull mid-flight.
    pub cancel: Option<CancellationToken>,
    /// When `true` (default), mutable tag references always check the remote
    /// manifest digest instead of short-circuiting on local ref cache.
    /// Immutable `@sha256:...` digest references still reuse local cache.
    pub check_remote: bool,
}

impl Default for PullOptions {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            cancel: None,
            check_remote: true,
        }
    }
}

impl fmt::Debug for PullOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullOptions")
            .field("targets", &self.targets)
            .field("has_cancel", &self.cancel.is_some())
            .field("check_remote", &self.check_remote)
            .finish()
    }
}

/// Result of resolving a user pull request against saved [`ContainerRegistry`]
/// sources.
#[derive(Debug, Clone)]
pub struct ResolvedPullPlan {
    /// Canonical reference stored locally in [`ImageStore`] and shown in task progress.
    pub canonical_reference: String,
    /// Ordered remote targets to attempt.
    pub targets: Vec<PullTarget>,
}

fn canonical_registry_host(host: &str) -> String {
    let lower = host.trim().to_ascii_lowercase();
    match lower.as_str() {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" => "docker.io".to_string(),
        _ => lower,
    }
}

fn registry_credentials(
    registry: &ContainerRegistry,
    override_auth: Option<&(String, String)>,
) -> Option<(String, String)> {
    if let Some((u, p)) = override_auth {
        return Some((u.clone(), p.clone()));
    }
    let user = registry.auth_username.as_deref().unwrap_or("").trim();
    let pass = registry.auth_password.as_deref().unwrap_or("");
    if user.is_empty() && pass.is_empty() {
        None
    } else {
        Some((user.to_string(), pass.to_string()))
    }
}

fn rewrite_reference_for_endpoint(
    original: &Reference,
    host: &str,
    path_prefix: &str,
) -> ContainerResult<String> {
    let repo = if path_prefix.is_empty() {
        original.repository().to_string()
    } else {
        format!("{path_prefix}/{}", original.repository())
    };
    let rewritten = if let Some(digest) = original.digest() {
        format!("{host}/{repo}@{digest}")
    } else if let Some(tag) = original.tag() {
        format!("{host}/{repo}:{tag}")
    } else {
        format!("{host}/{repo}:latest")
    };
    let parsed = rewritten
        .parse::<Reference>()
        .map_err(|e| ContainerError::Runtime(format!("invalid rewritten image reference: {e}")))?;
    if canonical_registry_host(parsed.registry()) != canonical_registry_host(host) {
        return Err(ContainerError::Runtime(format!(
            "rewritten reference '{rewritten}' resolved to unexpected registry '{}'",
            parsed.registry()
        )));
    }
    Ok(rewritten)
}

fn qualify_reference_for_registry(
    raw_ref: &str,
    host: &str,
    path_prefix: &str,
) -> ContainerResult<String> {
    let input = raw_ref.trim();
    let input = input.strip_prefix("docker://").unwrap_or(input).trim();
    if input.is_empty() {
        return Err(ContainerError::Runtime("empty image reference".to_string()));
    }

    let mut qualified = if let Some((first, rest)) = input.split_once('/')
        && (first.contains('.') || first.contains(':') || first == "localhost")
    {
        if canonical_registry_host(first) == canonical_registry_host(host) {
            input.to_string()
        } else if path_prefix.is_empty() {
            format!("{host}/{rest}")
        } else {
            format!("{host}/{path_prefix}/{rest}")
        }
    } else if path_prefix.is_empty() {
        format!("{host}/{input}")
    } else {
        format!("{host}/{path_prefix}/{input}")
    };

    let has_digest = qualified.contains('@');
    let last = qualified.rsplit('/').next().unwrap_or_default();
    if !has_digest && !last.contains(':') {
        qualified.push_str(":latest");
    }

    let parsed = qualified
        .parse::<Reference>()
        .map_err(|e| ContainerError::Runtime(format!("invalid image reference: {e}")))?;
    if canonical_registry_host(parsed.registry()) != canonical_registry_host(host) {
        return Err(ContainerError::Runtime(format!(
            "qualified reference '{qualified}' resolved to unexpected registry '{}'",
            parsed.registry()
        )));
    }
    Ok(qualified)
}

/// Resolve a raw image reference + pull selection into a canonical local
/// reference and ordered remote [`PullTarget`] list.
pub fn resolve_pull_plan(
    raw_image_ref: &str,
    registries: &[ContainerRegistry],
    selected: Option<&ContainerRegistry>,
    direct: bool,
    auth_override: Option<(String, String)>,
) -> ContainerResult<ResolvedPullPlan> {
    let raw = raw_image_ref.trim();
    if raw.is_empty() {
        return Err(ContainerError::Runtime("empty image reference".to_string()));
    }

    if direct {
        let canonical = normalise_reference(raw);
        canonical
            .parse::<Reference>()
            .map_err(|e| ContainerError::Runtime(format!("invalid image reference: {e}")))?;
        return Ok(ResolvedPullPlan {
            targets: vec![PullTarget {
                reference: canonical.clone(),
                use_http: false,
                accept_invalid_certs: false,
                route: ContainerRegistryRoute::Direct,
                auth: auth_override,
                is_mirror: false,
            }],
            canonical_reference: canonical,
        });
    }

    if let Some(reg) = selected {
        let (use_http, host, path_prefix) = reg.parse_endpoint().ok_or_else(|| {
            ContainerError::Runtime(format!("invalid registry endpoint '{}'", reg.endpoint))
        })?;
        let auth = registry_credentials(reg, auth_override.as_ref());
        return match reg.kind {
            ContainerRegistryKind::Mirror => {
                let upstream = reg
                    .upstream_host
                    .as_deref()
                    .and_then(landscape_common::system::container::registry::validate_registry_host)
                    .ok_or_else(|| {
                        ContainerError::Runtime("missing or invalid mirror upstream".into())
                    })?;
                let upstream = canonical_registry_host(&upstream);
                let input = raw.strip_prefix("docker://").unwrap_or(raw).trim();
                let repo = if let Some((first, rest)) = input.split_once('/')
                    && (first.contains(['.', ':']) || first == "localhost")
                {
                    if canonical_registry_host(first) != upstream {
                        return Err(ContainerError::Runtime(
                            "image registry differs from mirror upstream".into(),
                        ));
                    }
                    rest
                } else {
                    input
                };
                let canonical = normalise_reference(&format!("{upstream}/{repo}"));
                let original: Reference = canonical.parse().map_err(|e| {
                    ContainerError::Runtime(format!("invalid image reference: {e}"))
                })?;
                let mirror_ref = rewrite_reference_for_endpoint(&original, &host, &path_prefix)?;
                Ok(ResolvedPullPlan {
                    canonical_reference: canonical,
                    targets: vec![PullTarget {
                        reference: mirror_ref,
                        use_http,
                        accept_invalid_certs: reg.accept_invalid_certs,
                        route: reg.route.clone(),
                        auth,
                        is_mirror: true,
                    }],
                })
            }
            ContainerRegistryKind::Registry => {
                let canonical = qualify_reference_for_registry(raw, &host, &path_prefix)?;
                Ok(ResolvedPullPlan {
                    targets: vec![PullTarget {
                        reference: canonical.clone(),
                        use_http,
                        accept_invalid_certs: reg.accept_invalid_certs,
                        route: reg.route.clone(),
                        auth,
                        is_mirror: false,
                    }],
                    canonical_reference: canonical,
                })
            }
        };
    }

    // Automatic mode: match enabled mirrors by priority, then matching standalone
    // registry (for auth/TLS/route), or fall back to direct upstream.
    let canonical = normalise_reference(raw);
    let original: Reference = canonical
        .parse()
        .map_err(|e| ContainerError::Runtime(format!("invalid image reference: {e}")))?;
    let orig_host = canonical_registry_host(original.registry());

    let mut enabled: Vec<&ContainerRegistry> = registries.iter().filter(|r| r.enable).collect();
    enabled.sort_by(|a, b| {
        a.priority.cmp(&b.priority).then_with(|| a.name.cmp(&b.name)).then_with(|| a.id.cmp(&b.id))
    });

    let mut targets = Vec::new();
    for reg in enabled.iter().copied().filter(|r| r.kind == ContainerRegistryKind::Mirror) {
        let matches_upstream =
            reg.upstream_host.as_deref().is_some_and(|u| canonical_registry_host(u) == orig_host);
        if !matches_upstream {
            continue;
        }
        let Some((use_http, host, path_prefix)) = reg.parse_endpoint() else {
            continue;
        };
        match rewrite_reference_for_endpoint(&original, &host, &path_prefix) {
            Ok(mirror_ref) => targets.push(PullTarget {
                reference: mirror_ref,
                use_http,
                accept_invalid_certs: reg.accept_invalid_certs,
                route: reg.route.clone(),
                // Never forward upstream per-request credentials to an auto-selected mirror.
                auth: registry_credentials(reg, None),
                is_mirror: true,
            }),
            Err(err) => {
                tracing::warn!(
                    registry = %reg.name,
                    "ignoring mirror with invalid rewritten reference: {err}"
                );
            }
        }
    }

    let matching_registry = enabled.into_iter().find(|reg| {
        if reg.kind != ContainerRegistryKind::Registry {
            return false;
        }
        let Some((_, host, path_prefix)) = reg.parse_endpoint() else {
            return false;
        };
        if canonical_registry_host(&host) != orig_host {
            return false;
        }
        path_prefix.is_empty()
            || original.repository() == path_prefix
            || original.repository().starts_with(&format!("{path_prefix}/"))
    });

    if let Some(reg) = matching_registry
        && let Some((use_http, _, _)) = reg.parse_endpoint()
    {
        targets.push(PullTarget {
            reference: canonical.clone(),
            use_http,
            accept_invalid_certs: reg.accept_invalid_certs,
            route: reg.route.clone(),
            auth: registry_credentials(reg, auth_override.as_ref()),
            is_mirror: false,
        });
    } else {
        targets.push(PullTarget {
            reference: canonical.clone(),
            use_http: false,
            accept_invalid_certs: false,
            route: ContainerRegistryRoute::Direct,
            auth: auth_override,
            is_mirror: false,
        });
    }

    Ok(ResolvedPullPlan { canonical_reference: canonical, targets })
}

async fn cancellable<T, F: std::future::Future<Output = T>>(
    cancel: Option<&CancellationToken>,
    fut: F,
) -> ContainerResult<T> {
    let Some(token) = cancel else {
        return Ok(fut.await);
    };
    if token.is_cancelled() {
        return Err(ContainerError::Cancelled);
    }
    tokio::select! {
        biased;
        _ = token.cancelled() => Err(ContainerError::Cancelled),
        res = fut => Ok(res),
    }
}

// Never display client errors directly. They can contain signed redirect URLs,
// proxy credentials, or arbitrary response bodies.
fn registry_error(operation: &str, reference: &Reference, error: &OciDistributionError) -> String {
    use OciDistributionError as E;
    let category = match error {
        E::ServerError { code, .. } => format!("HTTP {code}"),
        E::RegistryError { envelope, .. } => envelope
            .errors
            .first()
            .map(|e| match &e.code {
                oci_client::errors::OciErrorCode::Other(_) => "unknown OCI error".into(),
                code => format!("OCI {code:?}"),
            })
            .unwrap_or_else(|| "registry error".into()),
        E::RequestError(e) if e.is_timeout() => "timeout".into(),
        E::RequestError(e) => e
            .status()
            .map(|s| format!("HTTP {}", s.as_u16()))
            .unwrap_or_else(|| "transport error".into()),
        E::DigestError(_) => "digest verification failed".into(),
        E::UnauthorizedError { .. }
        | E::AuthenticationFailure(_)
        | E::RegistryTokenDecodeError(_) => "authentication failed".into(),
        E::ImageManifestNotFoundError(_) => "manifest not found".into(),
        E::IoError(_) => "I/O error".into(),
        _ => "invalid OCI request or response".into(),
    };
    format!("{operation} failed for {}: {category}", reference.registry())
}

fn stream_error(operation: &str, reference: &Reference, error: std::io::Error) -> ContainerError {
    if error.get_ref().is_some_and(|e| e.is::<oci_client::errors::DigestError>()) {
        ContainerError::Runtime(format!(
            "{operation} failed for {}: digest verification failed",
            reference.registry()
        ))
    } else {
        ContainerError::LayerTransport(format!(
            "{operation} failed for {}: stream interrupted",
            reference.registry()
        ))
    }
}

fn validate_layers(layers: &[OciDescriptor]) -> ContainerResult<()> {
    if layers.len() > MAX_IMAGE_LAYERS {
        return Err(ContainerError::Unsupported("too many image layers".into()));
    }
    for layer in layers {
        if parse_content_digest(&layer.digest).is_none()
            || !(0..=MAX_LAYER_BLOB_BYTES).contains(&layer.size)
        {
            return Err(ContainerError::Unsupported("invalid layer digest or size".into()));
        }
        use oci_client::manifest::*;
        if !matches!(
            layer.media_type.as_str(),
            IMAGE_LAYER_MEDIA_TYPE
                | IMAGE_LAYER_GZIP_MEDIA_TYPE
                | IMAGE_DOCKER_LAYER_TAR_MEDIA_TYPE
                | IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE
                | IMAGE_LAYER_NONDISTRIBUTABLE_MEDIA_TYPE
                | IMAGE_LAYER_NONDISTRIBUTABLE_GZIP_MEDIA_TYPE
                | "application/vnd.oci.image.layer.v1.tar+zstd"
                | "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd"
                | "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"
                | "application/vnd.docker.image.rootfs.diff.tar.zstd"
        ) {
            return Err(ContainerError::Unsupported("unsupported layer media type".into()));
        }
    }
    Ok(())
}

async fn download_config(
    client: &Client,
    reference: &Reference,
    descriptor: &OciDescriptor,
    cancel: Option<&CancellationToken>,
) -> ContainerResult<String> {
    if !(0..=MAX_CONFIG_BYTES).contains(&descriptor.size)
        || parse_content_digest(&descriptor.digest).is_none()
    {
        return Err(ContainerError::Unsupported("invalid image config size or digest".into()));
    }
    let stream = cancellable(cancel, client.pull_blob_stream(reference, descriptor)).await?;
    let mut response = stream.map_err(|e| {
        let message = registry_error("pull config", reference, &e);
        if matches!(e, OciDistributionError::DigestError(_)) {
            ContainerError::Runtime(message)
        } else {
            ContainerError::LayerTransport(message)
        }
    })?;
    let mut bytes = Vec::with_capacity(descriptor.size as usize);
    while let Some(chunk) = cancellable(cancel, response.stream.try_next())
        .await?
        .map_err(|e| stream_error("pull config", reference, e))?
    {
        if chunk.len() > descriptor.size as usize - bytes.len() {
            return Err(ContainerError::Runtime("config exceeds declared size".into()));
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() != descriptor.size as usize {
        return Err(ContainerError::Runtime("config size mismatch".into()));
    }
    String::from_utf8(bytes).map_err(|_| ContainerError::Runtime("invalid config encoding".into()))
}

#[derive(PartialEq, Eq, Debug)]
enum LayerState {
    Missing,
    Legacy,
    Verified,
}

/// Content-addressed per-layer image store.
#[derive(Clone)]
pub struct ImageStore {
    root: PathBuf,
    ref_writes: Arc<std::sync::Mutex<()>>,
    /// In-process per-layer locks so concurrent pulls do not unpack the same
    /// layer twice.
    layer_locks: Arc<tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Serialises destructive maintenance against pulls. Pulls hold the read
    /// side for their whole duration; `remove`/`gc` take the write side, so
    /// deletes and GCs are mutually exclusive and never overlap a pull.
    maintenance: Arc<tokio::sync::RwLock<()>>,
    /// Set to `true` once the store-filesystem xattr capability probe succeeds.
    /// Failures are intentionally not permanently cached so transient mount
    /// readiness issues can recover on retry.
    xattr_verified: Arc<AtomicBool>,
}

impl ImageStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            ref_writes: Arc::default(),
            layer_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            maintenance: Arc::new(tokio::sync::RwLock::new(())),
            xattr_verified: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Build a fresh per-target OCI registry client so per-source credentials,
    /// TLS settings, HTTP/HTTPS protocol, proxy URL, or ephemeral Flow `SO_MARK`
    /// proxy stay strictly isolated to that attempt.
    async fn build_target_client(
        target: &PullTarget,
        target_ref: &Reference,
    ) -> ContainerResult<(Client, Option<FlowProxyHandle>)> {
        let protocol = if target.use_http {
            ClientProtocol::HttpsExcept(vec![target_ref.resolve_registry().to_string()])
        } else {
            ClientProtocol::Https
        };

        let (proxy_url, flow_proxy) = match &target.route {
            ContainerRegistryRoute::Direct => (None, None),
            ContainerRegistryRoute::Flow { flow_id } => {
                let handle = FlowProxyHandle::start(*flow_id).await?;
                let url = handle.url().to_string();
                (Some(url), Some(handle))
            }
            ContainerRegistryRoute::Proxy { url } => (Some(url.clone()), None),
        };

        let config = ClientConfig {
            protocol,
            accept_invalid_certificates: target.accept_invalid_certs,
            // oci-client 0.18 has no public reqwest client injection. Installing
            // any explicit proxy disables reqwest auto_sys_proxy. For Direct,
            // bypass it for all domains and both IP families (matched separately).
            no_proxy: proxy_url.is_none().then(|| "*,0.0.0.0/0,::/0".into()),
            http_proxy: Some(proxy_url.clone().unwrap_or_else(|| "http://127.0.0.1:0".into())),
            https_proxy: proxy_url,
            connect_timeout: Some(REGISTRY_CONNECT_TIMEOUT),
            read_timeout: Some(REGISTRY_READ_TIMEOUT),
            ..Default::default()
        };
        let client = Client::try_from(config).map_err(|e| {
            ContainerError::Runtime(registry_error("initialize client", target_ref, &e))
        })?;
        Ok((client, flow_proxy))
    }

    /// Verify that the store filesystem can hold the overlayfs xattr markers
    /// this store produces (`trusted.overlay.*`).
    pub(super) fn ensure_xattr_supported(&self) -> ContainerResult<()> {
        if self.xattr_verified.load(Ordering::Acquire) {
            return Ok(());
        }
        probe_xattr_support(&self.root).map_err(ContainerError::Unsupported)?;
        self.xattr_verified.store(true, Ordering::Release);
        Ok(())
    }

    pub(super) fn ensure_store_dirs(&self) -> ContainerResult<()> {
        create_private_dir_all(&self.root)?;
        create_private_dir_all(&self.images_dir())?;
        create_private_dir_all(&self.layers_dir())?;
        create_private_dir_all(&self.tmp_dir())?;
        create_private_dir_all(&self.root.join("refs"))?;
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn images_dir(&self) -> PathBuf {
        self.root.join("images")
    }

    fn layers_dir(&self) -> PathBuf {
        self.root.join("layers")
    }

    fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    /// Map a digest to a safe path component. Never let a digest introduce a
    /// path separator or `..`, since digests can reach this code from user
    /// input (`digest_for_reference`/`remove`).
    fn digest_key(digest: &str) -> String {
        digest
            .chars()
            .map(|c| match c {
                ':' => '-',
                c if c.is_ascii_alphanumeric() || c == '-' || c == '_' => c,
                _ => '_',
            })
            .collect()
    }

    fn image_dir(&self, manifest_digest: &str) -> PathBuf {
        self.images_dir().join(Self::digest_key(manifest_digest))
    }

    fn layer_dir(&self, layer_digest: &str) -> PathBuf {
        self.layers_dir().join(Self::digest_key(layer_digest))
    }

    fn layer_diff_dir(&self, layer_digest: &str) -> PathBuf {
        self.layer_dir(layer_digest).join(DIFF_DIR)
    }

    fn ref_index_path(&self, reference: &str) -> PathBuf {
        let sanitized: String = reference
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .take(120)
            .collect();
        // Include a hash so distinct references never collide even if their
        // sanitised prefixes are identical (e.g. `foo:1.0` vs `foo:1_0`).
        let hash = hash_reference(reference);
        self.root.join("refs").join(format!("{sanitized}-{hash}"))
    }

    fn read_ref(&self, reference: &str) -> Option<RefEntry> {
        let raw = std::fs::read(self.ref_index_path(reference)).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    async fn layer_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.layer_locks.lock().await;
        locks
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    async fn release_layer_lock(&self, key: &str, lock: Arc<tokio::sync::Mutex<()>>) {
        let mut locks = self.layer_locks.lock().await;
        // Evict if only this caller and the map hold references.
        if Arc::strong_count(&lock) == 2 {
            locks.remove(key);
        }
    }

    fn layer_ready(&self, layer_digest: &str) -> bool {
        self.layer_dir(layer_digest).join(READY_MARKER).exists()
            && self.layer_diff_dir(layer_digest).is_dir()
    }

    fn layer_state(&self, digest: &str, expected: &str) -> ContainerResult<LayerState> {
        if !self.layer_ready(digest) {
            return Ok(LayerState::Missing);
        }
        let stored = std::fs::read_to_string(self.layer_dir(digest).join(READY_MARKER))?;
        if stored.is_empty() {
            return Ok(LayerState::Legacy);
        }
        if !stored.eq_ignore_ascii_case(expected) {
            return Err(ContainerError::Runtime(format!(
                "cached layer {digest} has mismatched diff_id"
            )));
        }
        Ok(LayerState::Verified)
    }

    fn read_layers(&self, manifest: &OciImageManifest) -> Vec<PathBuf> {
        manifest.layers.iter().map(|layer| self.layer_diff_dir(&layer.digest)).collect()
    }

    fn all_layers_ready(
        &self,
        manifest: &OciImageManifest,
        config: &ImageConfig,
    ) -> ContainerResult<bool> {
        // Offline images may predate pull limits or use import-only media types.
        if manifest.layers.iter().any(|layer| parse_content_digest(&layer.digest).is_none()) {
            return Err(ContainerError::Unsupported("invalid cached layer digest".into()));
        }
        if manifest.layers.len() != config.diff_ids.len() {
            return Ok(false);
        }
        for (layer, id) in manifest.layers.iter().zip(&config.diff_ids) {
            if self.layer_state(&layer.digest, id)? == LayerState::Missing {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn read_manifest(&self, image_dir: &Path) -> ContainerResult<OciImageManifest> {
        let raw = std::fs::read(image_dir.join(MANIFEST_FILE))?;
        Ok(serde_json::from_slice(&raw)?)
    }

    fn load_cached(&self, reference: &str) -> ContainerResult<Option<PulledImage>> {
        let Some(entry) = self.read_ref(reference) else {
            return Ok(None);
        };
        let digest = entry.digest.trim();
        let image_dir = self.image_dir(digest);
        if !image_dir.join(READY_MARKER).exists() {
            return Ok(None);
        }

        let manifest = self.read_manifest(&image_dir)?;
        let config = ImageConfig::parse(&std::fs::read_to_string(image_dir.join(CONFIG_FILE))?)?;
        if !self.all_layers_ready(&manifest, &config)? {
            return Ok(None);
        }
        let layers = self.read_layers(&manifest);

        Ok(Some(PulledImage {
            reference: reference.to_string(),
            manifest_digest: digest.to_string(),
            config,
            layers,
        }))
    }

    /// Load an already-pulled local image by reference or content digest
    /// without contacting any remote registry.
    ///
    /// Acquires the maintenance read lock so a concurrent `remove`/`gc` cannot
    /// delete the image or its layers while metadata is being read.
    pub async fn load_local(
        &self,
        reference_or_digest: &str,
    ) -> ContainerResult<Option<PulledImage>> {
        self.load_local_with(reference_or_digest, |_| {}).await
    }

    /// Like [`Self::load_local`], invoking `on_loaded(&manifest_digest)` while
    /// the maintenance read lock is still held so callers can register an
    /// in-use pin before any concurrent `remove`/`gc` can proceed.
    pub async fn load_local_with<F>(
        &self,
        reference_or_digest: &str,
        on_loaded: F,
    ) -> ContainerResult<Option<PulledImage>>
    where
        F: FnOnce(&str),
    {
        let _guard = self.maintenance.read().await;
        let store = self.clone();
        let ref_owned = reference_or_digest.to_string();
        let loaded = tokio::task::spawn_blocking(move || store.load_local_sync(&ref_owned))
            .await
            .map_err(|_| ContainerError::Runtime("load_local task panicked".to_string()))??;
        if let Some(ref img) = loaded {
            on_loaded(&img.manifest_digest);
        }
        Ok(loaded)
    }

    fn load_local_sync(&self, reference_or_digest: &str) -> ContainerResult<Option<PulledImage>> {
        let Some(digest) = self.digest_for_reference(reference_or_digest) else {
            return Ok(None);
        };
        let image_dir = self.image_dir(&digest);
        if !image_dir.join(READY_MARKER).exists() {
            return Ok(None);
        }
        let manifest = self.read_manifest(&image_dir)?;
        let config = ImageConfig::parse(&std::fs::read_to_string(image_dir.join(CONFIG_FILE))?)?;
        if !self.all_layers_ready(&manifest, &config)? {
            return Ok(None);
        }
        let layers = self.read_layers(&manifest);
        let normalized = if parse_content_digest(reference_or_digest.trim()).is_some() {
            digest.clone()
        } else {
            normalise_reference(reference_or_digest)
        };
        Ok(Some(PulledImage {
            reference: normalized,
            manifest_digest: digest,
            config,
            layers,
        }))
    }

    /// Pull (or check & update) `image_reference` using default options.
    pub async fn pull(&self, image_reference: &str) -> ContainerResult<PulledImage> {
        self.pull_with_progress(image_reference, |_, _, _| {}).await
    }

    /// Pull (or check & update) `image_reference`, reporting per-layer
    /// download progress as `(layer_digest, current_bytes, total_bytes)`.
    pub async fn pull_with_progress<F>(
        &self,
        image_reference: &str,
        on_progress: F,
    ) -> ContainerResult<PulledImage>
    where
        F: FnMut(&str, Option<i64>, Option<i64>),
    {
        self.pull_with_options(image_reference, PullOptions::default(), on_progress).await
    }

    /// Pull (or update) `image_reference` with explicit registry options
    /// (authentication, mirrors, proxy, insecure hosts, cancellation).
    ///
    /// - Immutable `@sha256:...` digest references reuse a complete local copy
    ///   without contacting any registry.
    /// - Mutable tag references (e.g. `:latest`) check the remote manifest
    ///   digest when `options.check_remote` is true. If the digest matches a
    ///   complete local image, layers are reused immediately; if updated, only
    ///   newly added layers are downloaded and the reference is atomically
    ///   switched to the new digest (leaving the old unreferenced image
    ///   cleanable via [`Self::gc`]).
    pub async fn pull_with_options<F>(
        &self,
        image_reference: &str,
        options: PullOptions,
        mut on_progress: F,
    ) -> ContainerResult<PulledImage>
    where
        F: FnMut(&str, Option<i64>, Option<i64>),
    {
        let cancel = options.cancel.as_ref();
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(ContainerError::Cancelled);
        }

        // Fail fast (before downloading) on filesystems that cannot hold the
        // overlayfs xattr markers used to encode layer deletions.
        self.ensure_xattr_supported()?;

        // Block `remove`/`gc` until this pull (including publishing) is done.
        let _pull_guard = cancellable(cancel, self.maintenance.read()).await?;

        let reference_str = normalise_reference(image_reference);
        let is_immutable_digest_ref = reference_str.contains('@');

        if (!options.check_remote || is_immutable_digest_ref)
            && let Some(cached) = self.load_cached(&reference_str)?
        {
            return Ok(cached);
        }

        let targets = if options.targets.is_empty() {
            vec![PullTarget::direct(reference_str.clone())]
        } else {
            options.targets
        };

        let mut last_err = None;
        let mut pinned_digest = None;
        let mut budget = unpack::UnpackBudget::archive();
        'candidate: for target in &targets {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(ContainerError::Cancelled);
            }
            let target_ref: Reference = match target.reference.parse() {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(ContainerError::Runtime(format!(
                        "invalid pull target reference '{}': {e}",
                        target.reference
                    )));
                    continue;
                }
            };
            let (client, flow_proxy) = match Self::build_target_client(target, &target_ref).await {
                Ok(pair) => pair,
                Err(err) => {
                    last_err = Some(err);
                    continue;
                }
            };
            let auth = match &target.auth {
                Some((user, pass)) => RegistryAuth::Basic(user.clone(), pass.clone()),
                None => RegistryAuth::Anonymous,
            };

            let attempt =
                cancellable(cancel, client.pull_image_manifest(&target_ref, &auth)).await?;

            let (manifest, manifest_digest) = match attempt {
                Ok(response) => response,
                Err(err) => {
                    let message = registry_error("pull manifest", &target_ref, &err);
                    if matches!(err, OciDistributionError::DigestError(_)) {
                        return Err(ContainerError::Runtime(message));
                    }
                    last_err = Some(ContainerError::Runtime(message));
                    continue;
                }
            };
            if pinned_digest.as_ref().is_some_and(|digest| digest != &manifest_digest) {
                return Err(ContainerError::Runtime(
                    "manifest digest changed during layer fallback".into(),
                ));
            }
            let _flow_proxy = flow_proxy;
            // OCI image spec / Docker schema2 only. No legacy schema1 support.
            if manifest.schema_version != 2 {
                return Err(ContainerError::Unsupported(format!(
                    "unsupported image manifest schemaVersion {} (only v2 is supported)",
                    manifest.schema_version
                )));
            }

            validate_layers(&manifest.layers)?;
            let config_json =
                match download_config(&client, &target_ref, &manifest.config, cancel).await {
                    Err(e @ ContainerError::LayerTransport(_)) => {
                        last_err = Some(e);
                        continue;
                    }
                    result => result?,
                };
            let config = ImageConfig::parse(&config_json)?;
            if !config.os.is_empty() && !config.os.eq_ignore_ascii_case("linux") {
                return Err(ContainerError::Unsupported(format!(
                    "unsupported image OS '{}' (only linux is supported)",
                    config.os
                )));
            }

            if config.diff_ids.len() != manifest.layers.len() {
                return Err(ContainerError::Runtime(format!(
                    "manifest has {} layers but image config has {} diff_ids",
                    manifest.layers.len(),
                    config.diff_ids.len()
                )));
            }

            self.ensure_store_dirs()?;

            // Even an already published manifest may reference legacy layers.
            for (layer, diff_id) in manifest.layers.iter().zip(config.diff_ids.iter()) {
                match self
                    .ensure_layer(
                        (&client, &target_ref),
                        layer,
                        diff_id,
                        cancel,
                        &mut budget,
                        &mut on_progress,
                    )
                    .await
                {
                    Err(error @ ContainerError::LayerTransport(_)) if target.is_mirror => {
                        tracing::warn!(mirror=%target_ref,"retrying layer fetch with next source: {error}");
                        last_err = Some(error);
                        pinned_digest = Some(manifest_digest);
                        continue 'candidate;
                    }
                    result => result?,
                }
            }

            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(ContainerError::Cancelled);
            }

            let layers = self.read_layers(&manifest);
            if !self.image_dir(&manifest_digest).join(READY_MARKER).is_file() {
                self.publish_image_metadata(&manifest_digest, &manifest, &config_json)?;
            }
            self.write_ref(&reference_str, &manifest_digest)?;

            return Ok(PulledImage {
                reference: reference_str,
                manifest_digest,
                config,
                layers,
            });
        }
        Err(last_err.unwrap_or_else(|| ContainerError::Runtime("no registry candidates".into())))
    }

    /// Import one or more images from a local OCI Image Layout or Docker
    /// `docker save` tar archive (plain, gzip, or zstd).
    pub async fn import_tar(
        &self,
        archive_path: &Path,
    ) -> ContainerResult<Vec<ContainerImageSummary>> {
        import::import_tar_archive(self, archive_path).await
    }

    pub(super) fn publish_image_metadata(
        &self,
        manifest_digest: &str,
        manifest: &OciImageManifest,
        config_json: &str,
    ) -> ContainerResult<()> {
        let image_dir = self.image_dir(manifest_digest);
        // Stage image metadata into a PID-tagged temp dir and publish via
        // atomic rename so concurrent cross-process GC never deletes an
        // in-progress image directory.
        let key = Self::digest_key(manifest_digest);
        let tmp_image_dir = self.images_dir().join(format!("{key}.{}.tmp", unique_tmp_id()));
        let mut tmp_image_guard = TempPathGuard::dir(tmp_image_dir.clone());
        std::fs::create_dir_all(&tmp_image_dir)?;
        write_atomic(&tmp_image_dir.join(MANIFEST_FILE), &serde_json::to_vec(manifest)?)?;
        write_atomic(&tmp_image_dir.join(CONFIG_FILE), config_json.as_bytes())?;
        write_atomic(&tmp_image_dir.join(READY_MARKER), b"")?;

        match std::fs::rename(&tmp_image_dir, &image_dir) {
            Ok(()) => {
                tmp_image_guard.disarm();
                Ok(())
            }
            Err(error) => {
                if image_dir.join(READY_MARKER).exists() {
                    // Another process published the same manifest concurrently.
                    Ok(())
                } else {
                    Err(error.into())
                }
            }
        }
    }

    async fn import_layer_blob(
        &self,
        layer_digest: &str,
        blob_path: &Path,
        compression: Compression,
        expected_diff_id: &str,
        budget: &mut unpack::UnpackBudget,
    ) -> ContainerResult<()> {
        let key = Self::digest_key(layer_digest);
        let lock = self.layer_lock(&key).await;
        let guard = lock.lock().await;
        let result = self
            .publish_layer(layer_digest, blob_path, compression, expected_diff_id, None, budget)
            .await;
        drop(guard);
        self.release_layer_lock(&key, lock).await;
        result
    }

    // Caller holds the digest lock. Legacy layers may be mounted, so only
    // replace their marker after verifying the incoming uncompressed stream.
    async fn publish_layer(
        &self,
        digest: &str,
        blob: &Path,
        compression: Compression,
        expected: &str,
        cancel: Option<&CancellationToken>,
        budget: &mut unpack::UnpackBudget,
    ) -> ContainerResult<()> {
        let state = self.layer_state(digest, expected)?;
        if state == LayerState::Verified {
            return Ok(());
        }
        let final_dir = self.layer_dir(digest);
        let tmp_layer =
            self.layers_dir().join(format!("{}.{}.tmp", Self::digest_key(digest), unique_tmp_id()));
        let mut guard = TempPathGuard::dir(tmp_layer.clone());
        let dest = tmp_layer.join(DIFF_DIR);
        let blob = blob.to_path_buf();
        let diff_id = expected.to_owned();
        let cancel = cancel.cloned();
        let mut remaining = *budget;
        let legacy = state == LayerState::Legacy;
        *budget = tokio::task::spawn_blocking(move || {
            if legacy {
                unpack::verify_legacy_blob(&blob, compression, &diff_id, cancel, &mut remaining)?;
            } else {
                unpack::unpack_with_budget(
                    &blob,
                    compression,
                    &dest,
                    Some(&diff_id),
                    cancel,
                    &mut remaining,
                )?;
            }
            Ok::<_, ContainerError>(remaining)
        })
        .await
        .map_err(|_| ContainerError::Runtime("layer unpack task panicked".into()))??;
        if legacy {
            write_atomic(&final_dir.join(READY_MARKER), expected.as_bytes())?;
        } else {
            std::fs::write(tmp_layer.join(READY_MARKER), expected)?;
            match std::fs::rename(&tmp_layer, &final_dir) {
                Ok(()) => guard.disarm(),
                Err(error) => {
                    if self.layer_state(digest, expected)? != LayerState::Verified {
                        return Err(error.into());
                    }
                }
            }
        }
        Ok(())
    }

    fn commit_refs(&self, updates: Vec<(String, String)>) -> ContainerResult<()> {
        // Keep concurrent pull writers out of the rollback window.
        let _guard = self.ref_writes.lock().unwrap_or_else(|e| e.into_inner());
        let mut undo: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
        for (reference, digest) in updates {
            let path = self.ref_index_path(&reference);
            let result = (|| {
                let prior = match std::fs::read(&path) {
                    Ok(bytes) => Some(bytes),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.into()),
                };
                self.write_ref_locked(&reference, &digest)?;
                undo.push((path, prior));
                Ok(())
            })();
            if let Err(error) = result {
                for (path, prior) in undo.into_iter().rev() {
                    let restored = match prior {
                        Some(bytes) => write_atomic(&path, &bytes),
                        None => std::fs::remove_file(path),
                    };
                    if let Err(err) = restored {
                        tracing::warn!("failed to roll back imported image tag: {err}");
                    }
                }
                return Err(error);
            }
        }
        Ok(())
    }

    fn write_ref(&self, reference: &str, manifest_digest: &str) -> ContainerResult<()> {
        let _guard = self.ref_writes.lock().unwrap_or_else(|e| e.into_inner());
        self.write_ref_locked(reference, manifest_digest)
    }

    fn write_ref_locked(&self, reference: &str, manifest_digest: &str) -> ContainerResult<()> {
        let index = self.ref_index_path(reference);
        let entry = RefEntry {
            reference: reference.to_string(),
            digest: manifest_digest.to_string(),
        };
        write_atomic(&index, &serde_json::to_vec(&entry)?)?;
        Ok(())
    }

    async fn ensure_layer<F>(
        &self,
        (client, reference): (&Client, &Reference),
        layer: &OciDescriptor,
        expected_diff_id: &str,
        cancel: Option<&CancellationToken>,
        budget: &mut unpack::UnpackBudget,
        on_progress: &mut F,
    ) -> ContainerResult<()>
    where
        F: FnMut(&str, Option<i64>, Option<i64>),
    {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(ContainerError::Cancelled);
        }

        let layer_id = layer.digest.as_str();
        if self.layer_state(&layer.digest, expected_diff_id)? == LayerState::Verified {
            on_progress(layer_id, Some(layer.size), Some(layer.size));
            return Ok(());
        }

        let key = Self::digest_key(&layer.digest);
        let lock = self.layer_lock(&key).await;
        let result: ContainerResult<()> = async {
            let _guard = cancellable(cancel, lock.lock()).await?;

            // Another task may have finished this layer while we waited.
            if self.layer_state(&layer.digest, expected_diff_id)? == LayerState::Verified {
                on_progress(layer_id, Some(layer.size), Some(layer.size));
                return Ok(());
            }

            let tmp_blob = self.tmp_dir().join(format!("{key}.{}.blob", unique_tmp_id()));
            let _blob_guard = TempPathGuard::file(tmp_blob.clone());
            let compression = Compression::from_media_type(&layer.media_type)?;
            self.download_layer(client, reference, layer, &tmp_blob, cancel, on_progress).await?;
            self.publish_layer(
                &layer.digest,
                &tmp_blob,
                compression,
                expected_diff_id,
                cancel,
                budget,
            )
            .await
        }
        .await;
        self.release_layer_lock(&key, lock).await;
        result
    }

    async fn download_layer<F>(
        &self,
        client: &Client,
        reference: &Reference,
        layer: &OciDescriptor,
        dest: &Path,
        cancel: Option<&CancellationToken>,
        on_progress: &mut F,
    ) -> ContainerResult<()>
    where
        F: FnMut(&str, Option<i64>, Option<i64>),
    {
        if layer.size < 0 || layer.size > MAX_LAYER_BLOB_BYTES {
            return Err(ContainerError::Unsupported(format!(
                "layer {} size {} is out of allowed bounds (max {})",
                layer.digest, layer.size, MAX_LAYER_BLOB_BYTES
            )));
        }

        let layer_id = layer.digest.as_str();
        let descriptor_total = Some(layer.size);
        let mut sized =
            cancellable(cancel, client.pull_blob_stream(reference, layer)).await?.map_err(|e| {
                use oci_client::errors::{OciDistributionError as Error, OciErrorCode};
                let retry = match &e {
                    // A mirror can have the manifest before all of its blobs.
                    // Some registries send a plain 404 instead of an OCI envelope.
                    Error::ServerError { code, .. } => matches!(code, 404 | 408 | 429 | 500..=599),
                    Error::RequestError(err) => {
                        err.is_timeout() || err.is_connect() || err.is_request() || err.is_body()
                    }
                    Error::RegistryError { envelope, .. } => {
                        !envelope.errors.is_empty()
                            && envelope.errors.iter().all(|err| {
                                matches!(
                                    err.code,
                                    OciErrorCode::BlobUnknown | OciErrorCode::Toomanyrequests
                                )
                            })
                    }
                    _ => false,
                };
                let message = registry_error("pull layer", reference, &e);
                if retry {
                    ContainerError::LayerTransport(message)
                } else {
                    ContainerError::Runtime(message)
                }
            })?;
        let total = sized.content_length.map(|v| v as i64).or(descriptor_total);

        let mut file = tokio::fs::File::create(dest).await?;
        let mut current: i64 = 0;
        on_progress(layer_id, Some(0), total);
        while let Some(chunk) = cancellable(cancel, sized.stream.try_next())
            .await?
            .map_err(|e| stream_error("pull layer", reference, e))?
        {
            current = current.saturating_add(chunk.len() as i64);
            if current > layer.size {
                return Err(ContainerError::Runtime(format!(
                    "layer {} stream exceeded declared size {}",
                    layer.digest, layer.size
                )));
            }
            file.write_all(&chunk).await?;
            on_progress(layer_id, Some(current), total);
        }
        file.flush().await?;
        drop(file);

        if current != layer.size {
            return Err(ContainerError::Runtime(format!(
                "layer {} size mismatch: expected {}, got {}",
                layer.digest, layer.size, current
            )));
        }
        Ok(())
    }

    /// List fully-pulled images and the references pointing at them.
    pub fn list(&self) -> ContainerResult<Vec<ContainerImageSummary>> {
        let dir = self.images_dir();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }

        let mut refs: HashMap<String, Vec<String>> = HashMap::new();
        let refs_dir = self.root.join("refs");
        if let Ok(entries) = std::fs::read_dir(&refs_dir) {
            for dir_entry in entries.flatten() {
                // Skip in-flight atomic-write temp files.
                if dir_entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                if let Ok(raw) = std::fs::read(dir_entry.path())
                    && let Ok(ref_entry) = serde_json::from_slice::<RefEntry>(&raw)
                {
                    refs.entry(ref_entry.digest).or_default().push(ref_entry.reference);
                }
            }
        }

        let mut images = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            let is_dir = match entry.file_type() {
                Ok(ft) => ft.is_dir(),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            if !is_dir || !entry.path().join(READY_MARKER).exists() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".tmp") {
                continue;
            }
            // `digest_key` only replaces the first `:` with `-`, so reverse it
            // for any digest algorithm (not just sha256).
            let id = name.replacen('-', ":", 1);
            let mut references = refs.get(&id).cloned().unwrap_or_default();
            references.sort();

            let (size_bytes, layer_count) = match self.read_manifest(&entry.path()) {
                Ok(manifest) => {
                    let config_size = u64::try_from(manifest.config.size).unwrap_or(0);
                    let layers_size: u64 = manifest
                        .layers
                        .iter()
                        .map(|l| u64::try_from(l.size).unwrap_or(0))
                        .fold(0u64, u64::saturating_add);
                    (config_size.saturating_add(layers_size), manifest.layers.len() as u32)
                }
                Err(_) => (0, 0),
            };

            let (architecture, os, created) =
                match std::fs::read_to_string(entry.path().join(CONFIG_FILE))
                    .ok()
                    .and_then(|raw| ImageConfig::parse(&raw).ok())
                {
                    Some(cfg) => (
                        (!cfg.architecture.is_empty()).then_some(cfg.architecture),
                        (!cfg.os.is_empty()).then_some(cfg.os),
                        cfg.created,
                    ),
                    None => (None, None, None),
                };

            images.push(ContainerImageSummary {
                id,
                references,
                size_bytes,
                layer_count,
                architecture,
                os,
                created,
                used_by: Vec::new(),
            });
        }
        Ok(images)
    }

    /// Resolve a tag/reference (or a bare `sha256:...` digest) to the manifest
    /// digest of a fully-pulled local image.
    pub fn digest_for_reference(&self, reference: &str) -> Option<String> {
        let reference = reference.trim();
        // A bare image ID is a content digest, never an arbitrary string.
        if let Some(digest) = parse_content_digest(reference) {
            let digest = digest.as_ref().to_string();
            return self.image_dir(&digest).join(READY_MARKER).exists().then_some(digest);
        }

        let normalized = normalise_reference(reference);
        let digest = self.read_ref(&normalized)?.digest;
        if digest.is_empty() {
            return None;
        }
        self.image_dir(&digest).join(READY_MARKER).exists().then_some(digest)
    }

    /// Remove an image's metadata and every reference pointing at it, then
    /// reclaim layers that are no longer referenced by any remaining image.
    ///
    /// This is serialised with pulls and [`Self::gc`] via the maintenance lock,
    /// so two deletes cannot race and a delete never overlaps a pull.
    pub async fn remove(&self, manifest_digest: &str) -> ContainerResult<()> {
        self.remove_if(manifest_digest, |_| async { Ok::<bool, ContainerError>(true) }).await
    }

    /// Remove an image only if `allow` returns `Ok(true)` while the
    /// maintenance write lock is held.
    ///
    /// Running the reference check under the write lock closes the TOCTOU race
    /// where a concurrent pull or container insert happens between checking
    /// usage and deleting the image.
    pub async fn remove_if<F, Fut, E>(&self, manifest_digest: &str, allow: F) -> Result<(), E>
    where
        F: FnOnce(&str) -> Fut,
        Fut: std::future::Future<Output = Result<bool, E>>,
        E: From<ContainerError>,
    {
        // Only accept a real content digest: `remove` is destructive, so never
        // let an arbitrary API string reach the filesystem layout.
        let digest = parse_content_digest(manifest_digest).ok_or_else(|| {
            E::from(ContainerError::Unsupported(format!("invalid image digest: {manifest_digest}")))
        })?;
        let manifest_digest = digest.as_ref().to_string();

        let guard = self.maintenance.clone().write_owned().await;
        if !allow(&manifest_digest).await? {
            return Ok(());
        }

        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            store.remove_sync(&manifest_digest)
        })
        .await
        .map_err(|_| E::from(ContainerError::Runtime("image remove task panicked".into())))?
        .map_err(E::from)
    }

    fn remove_sync(&self, manifest_digest: &str) -> ContainerResult<()> {
        let dir = self.image_dir(manifest_digest);
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }

        self.remove_refs_pointing_to(manifest_digest);
        self.reclaim_unreferenced_layers(manifest_digest);
        Ok(())
    }

    /// Collect the compressed layer digests referenced by every image manifest
    /// currently under `images/`.
    ///
    /// Both ready and still-publishing image directories are considered: as long
    /// as `manifest.json` exists it is a complete manifest (written atomically),
    /// so treating its layers as referenced is always safe.
    fn referenced_layers(&self) -> ContainerResult<HashSet<String>> {
        let mut referenced = HashSet::new();
        let images_dir = self.images_dir();
        if !images_dir.is_dir() {
            return Ok(referenced);
        }

        for entry in std::fs::read_dir(&images_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let manifest_path = entry.path().join(MANIFEST_FILE);
            if !manifest_path.exists() {
                continue;
            }
            let manifest: OciImageManifest =
                serde_json::from_slice(&std::fs::read(&manifest_path)?)?;
            for layer in manifest.layers {
                referenced.insert(layer.digest);
            }
        }

        Ok(referenced)
    }

    /// Delete layer directories not referenced by any remaining image.
    ///
    /// Only fully extracted layers (`<digest>/.ready`) are considered; transient
    /// staging directories (`*.tmp`) and partial extractions are left alone.
    /// Returns the number of layer directories removed.
    fn remove_unreferenced_layers(&self, referenced: &HashSet<String>) -> ContainerResult<usize> {
        let layers_dir = self.layers_dir();
        if !layers_dir.is_dir() {
            return Ok(0);
        }

        let mut removed = 0;
        for entry in std::fs::read_dir(&layers_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".tmp") || !entry.path().join(READY_MARKER).exists() {
                continue;
            }
            let digest = name.replacen('-', ":", 1);
            if referenced.contains(&digest) {
                continue;
            }
            match std::fs::remove_dir_all(entry.path()) {
                Ok(()) => removed += 1,
                Err(error) => {
                    tracing::warn!(
                        "failed to remove unreferenced layer {}: {error}",
                        entry.path().display()
                    );
                }
            }
        }
        Ok(removed)
    }

    /// Remove stale temporary blob files left in `tmp/` by cancelled/crashed pulls.
    fn remove_stale_tmp_blobs(&self) {
        let tmp_dir = self.tmp_dir();
        if !tmp_dir.is_dir() {
            return;
        }
        let entries = match std::fs::read_dir(&tmp_dir) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!("failed to scan tmp blob dir: {error}");
                return;
            }
        };
        let mut removed = 0;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_live_foreign_tmp(&name) {
                continue;
            }
            let path = entry.path();
            let res = if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
            match res {
                Ok(()) => removed += 1,
                Err(error) => {
                    tracing::warn!("failed to remove stale tmp entry {}: {error}", path.display());
                }
            }
        }
        if removed > 0 {
            tracing::info!("reclaimed {removed} stale tmp entry/entries after image gc");
        }
    }

    /// Remove transient layer staging directories (`*.tmp`) left behind by
    /// interrupted pulls. Best-effort: failures are logged and never fail GC.
    ///
    /// Only invoked under the maintenance write lock, so no pull in this process
    /// can still be writing these directories.
    fn remove_stale_layer_staging(&self) {
        let layers_dir = self.layers_dir();
        if !layers_dir.is_dir() {
            return;
        }
        let entries = match std::fs::read_dir(&layers_dir) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!("failed to scan layer staging dirs: {error}");
                return;
            }
        };

        let mut removed = 0;
        for entry in entries.flatten() {
            let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_dir || !name.ends_with(".tmp") || is_live_foreign_tmp(&name) {
                continue;
            }
            match std::fs::remove_dir_all(entry.path()) {
                Ok(()) => removed += 1,
                Err(error) => {
                    tracing::warn!(
                        "failed to remove stale layer staging dir {}: {error}",
                        entry.path().display()
                    );
                }
            }
        }
        if removed > 0 {
            tracing::info!("reclaimed {removed} stale layer staging dir(s) after image gc");
        }
    }

    /// Best-effort layer reclamation after a destructive image operation.
    ///
    /// If the referenced-layer snapshot cannot be computed (e.g. an unreadable
    /// manifest), we skip reclamation rather than risk deleting a live shared
    /// layer.
    fn reclaim_unreferenced_layers(&self, context: &str) {
        let referenced = match self.referenced_layers() {
            Ok(referenced) => referenced,
            Err(error) => {
                tracing::warn!("skipping layer reclamation after {context}: {error}");
                return;
            }
        };

        match self.remove_unreferenced_layers(&referenced) {
            Ok(0) => {}
            Ok(removed) => {
                tracing::info!("reclaimed {removed} unreferenced layer(s) after {context}");
            }
            Err(error) => {
                tracing::warn!("failed to reclaim layers after {context}: {error}");
            }
        }
    }

    /// Remove unreferenced image directories and stale references.
    ///
    /// `keep` holds manifest digests that must be retained (e.g. images still
    /// referenced by container configs). When `all_unused` is true every image
    /// whose digest is not in `keep` is removed; otherwise only orphaned images
    /// with no ref tag are removed.
    ///
    /// This is an explicit operation, never run implicitly by [`Self::remove`].
    /// It removes image metadata + refs and then reclaims layers that are no
    /// longer referenced by any remaining image (shared layers are kept).
    ///
    /// Returns the number of image directories removed.
    pub async fn gc(&self, keep: &HashSet<String>, all_unused: bool) -> ContainerResult<usize> {
        let keep = keep.clone();
        self.gc_with_keep_resolver(all_unused, move || async move {
            Ok::<HashSet<String>, ContainerError>(keep)
        })
        .await
    }

    /// Run garbage collection while computing the `keep` digest set *under* the
    /// maintenance write lock, preventing TOCTOU races with concurrent pulls.
    pub async fn gc_with_keep_resolver<F, Fut, E>(
        &self,
        all_unused: bool,
        resolve_keep: F,
    ) -> Result<usize, E>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<HashSet<String>, E>>,
        E: From<ContainerError>,
    {
        let guard = self.maintenance.clone().write_owned().await;
        let keep = resolve_keep().await?;

        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            store.gc_sync(&keep, all_unused)
        })
        .await
        .map_err(|_| E::from(ContainerError::Runtime("image gc task panicked".into())))?
        .map_err(E::from)
    }

    fn gc_sync(&self, keep: &HashSet<String>, all_unused: bool) -> ContainerResult<usize> {
        // First pass: map manifest digest -> ref files pointing at it.
        let refs_dir = self.root.join("refs");
        let mut refs: HashMap<String, Vec<PathBuf>> = HashMap::new();
        if let Ok(entries) = std::fs::read_dir(&refs_dir) {
            for dir_entry in entries.flatten() {
                if dir_entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                let path = dir_entry.path();
                if let Ok(raw) = std::fs::read(&path)
                    && let Ok(ref_entry) = serde_json::from_slice::<RefEntry>(&raw)
                {
                    refs.entry(ref_entry.digest).or_default().push(path);
                }
            }
        }

        let mut removed = 0;
        let images_dir = self.images_dir();
        if images_dir.is_dir() {
            for entry in std::fs::read_dir(&images_dir)? {
                let entry = entry?;
                if !entry.file_type()?.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".tmp") {
                    if !is_live_foreign_tmp(&name) {
                        std::fs::remove_dir_all(entry.path())?;
                        removed += 1;
                    }
                    continue;
                }
                // Incomplete images (failed/interrupted pulls) are unusable and
                // have no committed ref, so reclaim them regardless of `keep`.
                if !entry.path().join(READY_MARKER).exists() {
                    std::fs::remove_dir_all(entry.path())?;
                    removed += 1;
                    continue;
                }
                let digest = name.replacen('-', ":", 1);
                if keep.contains(&digest) {
                    continue;
                }
                let has_refs = refs.contains_key(&digest);
                if !all_unused && has_refs {
                    continue;
                }
                std::fs::remove_dir_all(entry.path())?;
                removed += 1;
            }
        }

        // Drop refs that point at images which no longer exist.
        if let Ok(entries) = std::fs::read_dir(&refs_dir) {
            for dir_entry in entries.flatten() {
                if dir_entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                let path = dir_entry.path();
                let Ok(raw) = std::fs::read(&path) else {
                    continue;
                };
                let Ok(ref_entry) = serde_json::from_slice::<RefEntry>(&raw) else {
                    continue;
                };
                if !self.image_dir(&ref_entry.digest).join(READY_MARKER).exists() {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }

        self.remove_stale_layer_staging();
        self.remove_stale_tmp_blobs();
        self.reclaim_unreferenced_layers("image gc");

        Ok(removed)
    }

    fn remove_refs_pointing_to(&self, manifest_digest: &str) {
        let refs_dir = self.root.join("refs");
        if let Ok(entries) = std::fs::read_dir(&refs_dir) {
            for dir_entry in entries.flatten() {
                if dir_entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                let path = dir_entry.path();
                if let Ok(raw) = std::fs::read(&path)
                    && let Ok(ref_entry) = serde_json::from_slice::<RefEntry>(&raw)
                    && ref_entry.digest == manifest_digest
                {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ImageStore, normalise_reference};
    use std::collections::HashSet;
    use std::path::PathBuf;

    const DIGEST_A: &str =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST_B: &str =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn test_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("ld-image-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    #[test]
    fn layers_are_keyed_by_digest() {
        let store = ImageStore::new(test_root("layout"));
        assert!(store.layer_dir("sha256:abc").ends_with("sha256-abc"));
        assert!(store.image_dir("sha256:def").ends_with("sha256-def"));
    }

    #[test]
    fn digest_keys_cannot_escape_the_store() {
        let key = ImageStore::digest_key("sha256:../../etc/passwd");
        assert!(!key.contains('/'));
        assert!(!key.contains('.'));
        assert!(key.starts_with("sha256-"));
    }

    #[test]
    fn references_keep_original_name_and_do_not_collide() {
        let root = test_root("refs");
        let store = ImageStore::new(&root);
        create_image(&store, DIGEST_A);
        create_image(&store, DIGEST_B);

        // These two references sanitise to the same file-name prefix.
        store.write_ref(&normalise_reference("foo:1.0"), DIGEST_A).unwrap();
        store.write_ref(&normalise_reference("foo:1_0"), DIGEST_B).unwrap();

        assert_eq!(store.digest_for_reference("foo:1.0").as_deref(), Some(DIGEST_A));
        assert_eq!(store.digest_for_reference("foo:1_0").as_deref(), Some(DIGEST_B));

        let images = store.list().unwrap();
        let aaa = images.iter().find(|i| i.id == DIGEST_A).unwrap();
        assert!(aaa.references.iter().any(|r| r == "docker.io/library/foo:1.0"));
        let bbb = images.iter().find(|i| i.id == DIGEST_B).unwrap();
        assert!(bbb.references.iter().any(|r| r == "docker.io/library/foo:1_0"));

        let _ = std::fs::remove_dir_all(&root);
    }

    fn create_image(store: &ImageStore, digest: &str) {
        let dir = store.image_dir(digest);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(super::READY_MARKER), b"").unwrap();
    }

    fn create_ref(store: &ImageStore, reference: &str, digest: &str) {
        store.write_ref(&normalise_reference(reference), digest).unwrap();
    }

    #[test]
    fn registry_errors_omit_redirects_credentials_and_bodies() {
        use super::OciDistributionError as E;
        let reference = "registry.example.com/app:latest".parse().unwrap();
        let url = "https://user:secret@example.com/blob?signature=private#fragment".to_owned();
        let err = E::ServerError {
            code: 503,
            url: url.clone(),
            message: "raw body".into(),
        };
        assert_eq!(
            super::registry_error("pull layer", &reference, &err),
            "pull layer failed for registry.example.com: HTTP 503"
        );
        let custom = E::RegistryError {
            url: url.clone(),
            envelope: serde_json::from_value(serde_json::json!({
                "errors": [{"code":"raw body"}]
            }))
            .unwrap(),
        };
        assert!(!super::registry_error("pull config", &reference, &custom).contains("raw body"));
        let err = E::RegistryError {
            url,
            envelope: serde_json::from_value(
                serde_json::json!({"errors":[{"code":"DENIED","message":"raw body"}]}),
            )
            .unwrap(),
        };
        assert_eq!(
            super::registry_error("pull config", &reference, &err),
            "pull config failed for registry.example.com: OCI Denied"
        );
    }

    #[test]
    fn rejects_invalid_descriptors_before_cache_lookup() {
        let mut layer = super::OciDescriptor {
            digest: DIGEST_A.into(),
            media_type: "application/vnd.oci.image.layer.v1.tar".into(),
            size: 1,
            ..Default::default()
        };
        assert!(super::validate_layers(&vec![layer.clone(); super::MAX_IMAGE_LAYERS]).is_ok());
        assert!(super::validate_layers(&vec![layer.clone(); super::MAX_IMAGE_LAYERS + 1]).is_err());
        layer.digest = DIGEST_A.replace(':', "-");
        assert!(super::validate_layers(&[layer.clone()]).is_err());
        layer.digest = DIGEST_A.into();
        layer.size = -1;
        assert!(super::validate_layers(&[layer.clone()]).is_err());
        layer.size = 0;
        layer.media_type = "text/plain".into();
        assert!(super::validate_layers(&[layer]).is_err());
    }

    #[test]
    fn cancelled_maintenance_keeps_exclusive_lock_during_blocking_work() {
        let rt =
            tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).build().unwrap();
        rt.block_on(async {
            let root = tempfile::tempdir().unwrap();
            let store = ImageStore::new(root.path());
            for gc in [true, false] {
                let (release, wait) = std::sync::mpsc::channel();
                let blocker = tokio::task::spawn_blocking(move || wait.recv());
                let maintenance = async {
                    if gc {
                        store.gc(&HashSet::new(), false).await.map(|_| ())
                    } else {
                        store.remove(DIGEST_A).await
                    }
                };
                tokio::select! {
                    biased;
                    result = maintenance => panic!("unexpected completion {result:?}"),
                    _ = std::future::ready(()) => {}
                }
                assert!(store.maintenance.try_read().is_err());
                release.send(()).unwrap();
                blocker.await.unwrap().unwrap();
                let _guard = store.maintenance.read().await;
            }
        });
    }

    #[test]
    fn failed_ref_commit_restores_previous_tags() {
        let root = tempfile::tempdir().unwrap();
        let store = ImageStore::new(root.path());
        store.write_ref("first", DIGEST_A).unwrap();
        std::fs::create_dir(store.ref_index_path("broken")).unwrap();
        assert!(
            store
                .commit_refs(vec![
                    ("first".into(), DIGEST_B.into()),
                    ("new".into(), DIGEST_B.into()),
                    ("broken".into(), DIGEST_B.into())
                ])
                .is_err()
        );
        assert_eq!(store.read_ref("first").unwrap().digest, DIGEST_A);
        assert!(store.read_ref("new").is_none());
    }

    #[test]
    fn cached_layer_requires_matching_diff_id() {
        let root = tempfile::tempdir().unwrap();
        let store = ImageStore::new(root.path());
        create_layer(&store, "layer");
        assert_eq!(store.layer_state("layer", "expected").unwrap(), super::LayerState::Legacy);
        std::fs::write(store.layer_dir("layer").join(super::READY_MARKER), "expected").unwrap();
        assert_eq!(store.layer_state("layer", "expected").unwrap(), super::LayerState::Verified);
        assert!(store.layer_state("layer", "other").is_err());
    }

    fn create_layer(store: &ImageStore, digest: &str) {
        let dir = store.layer_dir(digest);
        std::fs::create_dir_all(dir.join(super::DIFF_DIR)).unwrap();
        std::fs::write(dir.join(super::READY_MARKER), b"").unwrap();
    }

    fn create_image_with_layers(store: &ImageStore, digest: &str, layers: &[&str]) {
        let dir = store.image_dir(digest);
        std::fs::create_dir_all(&dir).unwrap();
        let layers: Vec<String> = layers
            .iter()
            .map(|layer| {
                format!(
                    r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{layer}","size":0}}"#
                )
            })
            .collect();
        let manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:config","size":0}},"layers":[{}]}}"#,
            layers.join(",")
        );
        std::fs::write(dir.join(super::MANIFEST_FILE), manifest).unwrap();
        std::fs::write(dir.join(super::READY_MARKER), b"").unwrap();
    }

    #[tokio::test]
    async fn lists_resolves_and_removes_images() {
        let root = test_root("list");
        let store = ImageStore::new(&root);
        create_image(&store, DIGEST_A);
        create_ref(&store, "busybox:latest", DIGEST_A);

        assert_eq!(store.digest_for_reference("busybox:latest").as_deref(), Some(DIGEST_A));
        assert_eq!(store.digest_for_reference(DIGEST_A).as_deref(), Some(DIGEST_A));

        let images = store.list().unwrap();
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].id, DIGEST_A);
        assert!(images[0].references.iter().any(|r| r.contains("busybox")));

        store.remove(DIGEST_A).await.unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(store.digest_for_reference("busybox:latest").is_none());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn remove_reclaims_only_layers_not_shared_by_other_images() {
        let root = test_root("reclaim");
        let store = ImageStore::new(&root);
        let shared = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let exclusive = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        create_layer(&store, shared);
        create_layer(&store, exclusive);
        create_image_with_layers(&store, DIGEST_A, &[shared, exclusive]);
        create_image_with_layers(&store, DIGEST_B, &[shared]);

        store.remove(DIGEST_A).await.unwrap();

        // DIGEST_B still references the shared layer; the exclusive one is gone.
        assert!(store.layer_dir(shared).join(super::READY_MARKER).exists());
        assert!(!store.layer_dir(exclusive).exists());
        // The remaining image is intact.
        assert!(store.digest_for_reference(DIGEST_B).is_some());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn gc_removes_dangling_images_and_stale_refs() {
        let root = test_root("gc-dangling");
        let store = ImageStore::new(&root);
        create_image(&store, DIGEST_A);
        create_image(&store, DIGEST_B);
        create_ref(&store, "busybox:latest", DIGEST_A);
        // B has no ref -> dangling image.
        // A ref pointing at a missing image -> stale ref.
        create_ref(
            &store,
            "gone:latest",
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        );

        let removed = store.gc(&HashSet::new(), false).await.unwrap();
        assert_eq!(removed, 1);
        let images = store.list().unwrap();
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].id, DIGEST_A);
        assert!(store.digest_for_reference("gone:latest").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn gc_all_removes_unkept_images_but_preserves_kept() {
        let root = test_root("gc-all");
        let store = ImageStore::new(&root);
        create_image(&store, DIGEST_A);
        create_image(&store, DIGEST_B);
        create_ref(&store, "busybox:latest", DIGEST_A);
        create_ref(&store, "alpine:latest", DIGEST_B);

        let keep = HashSet::from([DIGEST_A.to_string()]);
        let removed = store.gc(&keep, true).await.unwrap();
        assert_eq!(removed, 1);
        assert!(store.digest_for_reference("busybox:latest").is_some());
        assert!(store.digest_for_reference("alpine:latest").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn gc_reclaims_incomplete_images_and_stale_staging() {
        let root = test_root("gc-incomplete");
        let store = ImageStore::new(&root);
        create_image(&store, DIGEST_A);
        create_ref(&store, "busybox:latest", DIGEST_A);

        // An image directory left behind by an interrupted pull (no `.ready`).
        let incomplete = store.image_dir(DIGEST_B);
        std::fs::create_dir_all(&incomplete).unwrap();
        std::fs::write(incomplete.join(super::MANIFEST_FILE), b"{}").unwrap();

        // A layer staging directory left behind by an interrupted extraction.
        let staging = store.layers_dir().join("sha256-dead.tmp");
        std::fs::create_dir_all(&staging).unwrap();

        // A stale tmp blob owned by this process and a live foreign blob owned
        // by PID 1 (always alive on Linux).
        std::fs::create_dir_all(store.tmp_dir()).unwrap();
        let stale_blob = store.tmp_dir().join(format!("sha256-dead.{}-0.blob", std::process::id()));
        let live_foreign_blob = store.tmp_dir().join("sha256-live.1-0.blob");
        std::fs::write(&stale_blob, b"partial").unwrap();
        std::fs::write(&live_foreign_blob, b"active").unwrap();

        let removed = store.gc(&HashSet::new(), false).await.unwrap();
        assert_eq!(removed, 1);
        assert!(!incomplete.exists());
        assert!(!staging.exists());
        assert!(!stale_blob.exists());
        assert!(live_foreign_blob.exists(), "must not delete active foreign process tmp blob");
        assert!(store.digest_for_reference("busybox:latest").is_some());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn list_populates_rich_image_metadata() {
        let root = test_root("metadata");
        let store = ImageStore::new(&root);
        let dir = store.image_dir(DIGEST_A);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = r#"{
            "schemaVersion": 2,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:cfg", "size": 512},
            "layers": [
                {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:111", "size": 1000},
                {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:222", "size": 2500}
            ]
        }"#;
        let cfg = r#"{
            "architecture": "arm64",
            "os": "linux",
            "created": "2026-05-01T12:00:00Z",
            "rootfs": {"type": "layers", "diff_ids": ["sha256:aaa", "sha256:bbb"]}
        }"#;
        std::fs::write(dir.join(super::MANIFEST_FILE), manifest).unwrap();
        std::fs::write(dir.join(super::CONFIG_FILE), cfg).unwrap();
        std::fs::write(dir.join(super::READY_MARKER), b"").unwrap();
        create_ref(&store, "myapp:1.0", DIGEST_A);

        let images = store.list().unwrap();
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].size_bytes, 4012);
        assert_eq!(images[0].layer_count, 2);
        assert_eq!(images[0].architecture.as_deref(), Some("arm64"));
        assert_eq!(images[0].os.as_deref(), Some("linux"));
        assert_eq!(images[0].created.as_deref(), Some("2026-05-01T12:00:00Z"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_pull_plan_handles_auto_selected_and_direct_modes() {
        use landscape_common::system::container::{
            ContainerRegistry, ContainerRegistryKind, ContainerRegistryRoute,
        };
        use landscape_common::utils::id::gen_database_uuid;

        let mirror_low = ContainerRegistry {
            id: gen_database_uuid(),
            name: "LAN Mirror".into(),
            kind: ContainerRegistryKind::Mirror,
            endpoint: "http://192.168.1.5:5000".into(),
            upstream_host: Some("docker.io".into()),
            enable: true,
            priority: 10,
            accept_invalid_certs: false,
            route: ContainerRegistryRoute::Direct,
            auth_username: None,
            auth_password: None,
            has_password: false,
            clear_password: false,
            remark: String::new(),
            update_at: 0.0,
        };
        let mirror_high = ContainerRegistry {
            id: gen_database_uuid(),
            name: "Cloud Mirror".into(),
            kind: ContainerRegistryKind::Mirror,
            endpoint: "https://mirror.example.com/dockerhub/".into(),
            upstream_host: Some("docker.io".into()),
            enable: true,
            priority: 20,
            accept_invalid_certs: false,
            route: ContainerRegistryRoute::Flow { flow_id: 2 },
            auth_username: Some("mirror-user".into()),
            auth_password: Some("mirror-pass".into()),
            has_password: true,
            clear_password: false,
            remark: String::new(),
            update_at: 0.0,
        };
        let private_reg = ContainerRegistry {
            id: gen_database_uuid(),
            name: "Private Registry".into(),
            kind: ContainerRegistryKind::Registry,
            endpoint: "http://192.168.1.10:5000".into(),
            upstream_host: None,
            enable: true,
            priority: 50,
            accept_invalid_certs: true,
            route: ContainerRegistryRoute::Proxy { url: "http://127.0.0.1:7890".into() },
            auth_username: Some("robot".into()),
            auth_password: Some("tok".into()),
            has_password: true,
            clear_password: false,
            remark: String::new(),
            update_at: 0.0,
        };
        let registries = vec![mirror_high.clone(), private_reg.clone(), mirror_low.clone()];

        // Auto mode orders mirrors by priority, doesn't leak upstream auth to mirrors,
        // and appends direct upstream with upstream auth.
        let plan = super::resolve_pull_plan(
            "alpine:3.20",
            &registries,
            None,
            false,
            Some(("upstream-user".into(), "upstream-pass".into())),
        )
        .unwrap();
        assert_eq!(plan.canonical_reference, "docker.io/library/alpine:3.20");
        assert_eq!(plan.targets.len(), 3);
        assert_eq!(plan.targets[0].reference, "192.168.1.5:5000/library/alpine:3.20");
        assert!(plan.targets[0].use_http);
        assert!(plan.targets[0].is_mirror);
        assert!(plan.targets[0].auth.is_none());
        assert_eq!(plan.targets[1].reference, "mirror.example.com/dockerhub/library/alpine:3.20");
        assert_eq!(plan.targets[1].route, ContainerRegistryRoute::Flow { flow_id: 2 });
        assert_eq!(
            plan.targets[1].auth,
            Some(("mirror-user".to_string(), "mirror-pass".to_string()))
        );
        assert_eq!(plan.targets[2].reference, "docker.io/library/alpine:3.20");
        assert!(!plan.targets[2].is_mirror);
        assert_eq!(
            plan.targets[2].auth,
            Some(("upstream-user".to_string(), "upstream-pass".to_string()))
        );

        let mut mirror = mirror_high.clone();
        mirror.upstream_host = Some("registry.example.com".into());
        let plan = super::resolve_pull_plan("team/app", &[], Some(&mirror), false, None).unwrap();
        assert_eq!(plan.canonical_reference, "registry.example.com/team/app:latest");
        assert!(
            super::resolve_pull_plan("wrong.example.com/team/app", &[], Some(&mirror), false, None)
                .is_err()
        );

        // Selecting a standalone registry qualifies short names without inserting `library/`.
        let selected_plan =
            super::resolve_pull_plan("team/app:1.0", &registries, Some(&private_reg), false, None)
                .unwrap();
        assert_eq!(selected_plan.canonical_reference, "192.168.1.10:5000/team/app:1.0");
        assert_eq!(selected_plan.targets.len(), 1);
        assert!(selected_plan.targets[0].use_http);
        assert!(selected_plan.targets[0].accept_invalid_certs);
        assert_eq!(selected_plan.targets[0].auth, Some(("robot".to_string(), "tok".to_string())));

        // Auto mode also matches a standalone registry by host.
        let auto_private = super::resolve_pull_plan(
            "192.168.1.10:5000/team/app:1.0",
            &registries,
            None,
            false,
            None,
        )
        .unwrap();
        assert_eq!(auto_private.targets.len(), 1);
        assert!(auto_private.targets[0].use_http);
        assert_eq!(auto_private.targets[0].auth, Some(("robot".to_string(), "tok".to_string())));

        // Force direct skips all mirrors and saved registries.
        let direct_plan =
            super::resolve_pull_plan("alpine:3.20", &registries, Some(&mirror_low), true, None)
                .unwrap();
        assert_eq!(direct_plan.canonical_reference, "docker.io/library/alpine:3.20");
        assert_eq!(direct_plan.targets.len(), 1);
        assert_eq!(direct_plan.targets[0].reference, "docker.io/library/alpine:3.20");
        assert_eq!(direct_plan.targets[0].route, ContainerRegistryRoute::Direct);
    }

    fn sha256_digest_str(data: &[u8]) -> String {
        use sha2::{Digest as _, Sha256};
        use std::fmt::Write as _;
        let mut s = String::from("sha256:");
        for b in Sha256::digest(data) {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// Helper: build an uncompressed tar blob containing one regular file and return
    /// `(tar_bytes, sha256_digest)`.
    fn build_single_file_tar(path: &str, content: &[u8]) -> (Vec<u8>, String) {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_cksum();
            builder.append_data(&mut header, path, content).unwrap();
            builder.finish().unwrap();
        }
        let digest = sha256_digest_str(&tar_bytes);
        (tar_bytes, digest)
    }

    fn gzip_bytes(raw: &[u8]) -> (Vec<u8>, String) {
        use flate2::{Compression as FlateLevel, write::GzEncoder};
        use std::io::Write as _;
        let mut enc = GzEncoder::new(Vec::new(), FlateLevel::fast());
        enc.write_all(raw).unwrap();
        let gz = enc.finish().unwrap();
        let digest = sha256_digest_str(&gz);
        (gz, digest)
    }

    struct MockImageVersion {
        manifest_bytes: Vec<u8>,
        manifest_digest: String,
        blobs: std::collections::HashMap<String, Vec<u8>>,
    }

    fn build_mock_image(layers: &[(&str, &[u8])]) -> MockImageVersion {
        let mut blobs = std::collections::HashMap::new();
        let mut diff_ids = Vec::new();
        let mut layer_descs = Vec::new();

        for (file_path, content) in layers {
            let (raw_tar, diff_id) = build_single_file_tar(file_path, content);
            let (gz_tar, blob_digest) = gzip_bytes(&raw_tar);
            let size = gz_tar.len() as i64;
            blobs.insert(blob_digest.clone(), gz_tar);
            diff_ids.push(diff_id);
            layer_descs.push(serde_json::json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": blob_digest,
                "size": size,
            }));
        }

        let config_bytes = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "created": "2026-06-01T00:00:00Z",
            "config": {"Cmd": ["/bin/sh"]},
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
        }))
        .unwrap();
        let config_digest = sha256_digest_str(&config_bytes);
        let config_size = config_bytes.len() as i64;
        blobs.insert(config_digest.clone(), config_bytes);

        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_size,
            },
            "layers": layer_descs,
        }))
        .unwrap();
        let manifest_digest = sha256_digest_str(&manifest_bytes);

        MockImageVersion { manifest_bytes, manifest_digest, blobs }
    }

    /// Spawn a minimal HTTP/1.1 mock OCI registry server.
    async fn spawn_mock_registry(
        initial: MockImageVersion,
        stall_blob_digest: Option<String>,
    ) -> (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::Mutex<MockImageVersion>>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = std::sync::Arc::new(std::sync::Mutex::new(initial));
        let blob_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let state_srv = state.clone();
        let hits_srv = blob_hits.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let state = state_srv.clone();
                let hits = hits_srv.clone();
                let stall = stall_blob_digest.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let _method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");

                    if path == "/v2/" {
                        let resp =
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.contains("/manifests/") {
                        let (body, digest) = {
                            let guard = state.lock().unwrap();
                            (guard.manifest_bytes.clone(), guard.manifest_digest.clone())
                        };
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nDocker-Content-Digest: {digest}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(header.as_bytes()).await;
                        let _ = sock.write_all(&body).await;
                    } else if let Some((_, digest)) = path.split_once("/blobs/") {
                        let body = { state.lock().unwrap().blobs.get(digest).cloned() };
                        if body.as_deref() == Some(b"blob_unknown") {
                            let body = r#"{"errors":[{"code":"BLOB_UNKNOWN","message":"blob unknown to registry"}]}"#;
                            let response = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(response.as_bytes()).await;
                            return;
                        }
                        if body.as_deref() == Some(b"unavailable") {
                            let _=sock.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            return;
                        }
                        if let Some(body) = body {
                            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(header.as_bytes()).await;
                            if stall.as_deref() == Some(digest) && !body.is_empty() {
                                // Send 1 byte then stall until the client cancels/disconnects.
                                let _ = sock.write_all(&body[..1]).await;
                                let _ = sock.flush().await;
                                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                            } else {
                                let _ = sock.write_all(&body).await;
                            }
                        } else {
                            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                    } else {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        (addr, state, blob_hits, handle)
    }

    #[tokio::test]
    async fn remote_config_and_layers_respect_stream_and_image_budgets() {
        let root = tempfile::tempdir().unwrap();
        let store = ImageStore::new(root.path());
        store.ensure_store_dirs().unwrap();
        let mock = build_mock_image(&[("a", b"one"), ("b", b"two")]);
        let manifest: super::OciImageManifest =
            serde_json::from_slice(&mock.manifest_bytes).unwrap();
        let (addr, _, hits, server) = spawn_mock_registry(mock, None).await;
        let name = format!("{addr}/app:latest");
        let reference = name.parse().unwrap();
        let target = super::PullTarget { use_http: true, ..super::PullTarget::direct(name) };
        let (client, _) = ImageStore::build_target_client(&target, &reference).await.unwrap();
        let mut descriptor = manifest.config.clone();
        for size in [-1, super::MAX_CONFIG_BYTES + 1] {
            descriptor.size = size;
            assert!(super::download_config(&client, &reference, &descriptor, None).await.is_err());
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        descriptor.size = 1;
        let err = super::download_config(&client, &reference, &descriptor, None).await.unwrap_err();
        assert!(err.to_string().contains("exceeds declared size"), "{err}");
        let json =
            super::download_config(&client, &reference, &manifest.config, None).await.unwrap();
        let config = super::ImageConfig::parse(&json).unwrap();
        let mut budget = super::unpack::UnpackBudget::one_entry();
        for (index, layer) in manifest.layers.iter().enumerate() {
            let result = store
                .ensure_layer(
                    (&client, &reference),
                    layer,
                    &config.diff_ids[index],
                    None,
                    &mut budget,
                    &mut |_, _, _| {},
                )
                .await;
            if index == 0 {
                result.unwrap();
            } else {
                assert!(result.unwrap_err().to_string().contains("entry"));
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn pull_mutable_tag_updates_reuses_shared_layers_and_gcs_old_image() {
        let root = test_root("mutable-tag-update");
        let store = ImageStore::new(&root);

        let v1 = build_mock_image(&[("base.txt", b"shared-base"), ("v1.txt", b"version-1")]);
        let v1_digest = v1.manifest_digest.clone();
        let (addr, state, blob_hits, server) = spawn_mock_registry(v1, None).await;
        let host = addr.to_string();
        let image_ref = format!("{host}/demo/app:latest");

        let opts = super::PullOptions {
            targets: vec![super::PullTarget {
                use_http: true,
                ..super::PullTarget::direct(&image_ref)
            }],
            ..Default::default()
        };

        // 1. Initial pull downloads config + 2 layers = 3 blob requests.
        let pulled1 =
            store.pull_with_options(&image_ref, opts.clone(), |_, _, _| {}).await.unwrap();
        assert_eq!(pulled1.manifest_digest, v1_digest);
        assert_eq!(blob_hits.load(std::sync::atomic::Ordering::SeqCst), 3);

        // 2. Re-pull with unchanged digest checks manifest+config (1 blob hit for config)
        //    but downloads 0 layer blobs and reuses the local image immediately.
        blob_hits.store(0, std::sync::atomic::Ordering::SeqCst);
        let pulled2 =
            store.pull_with_options(&image_ref, opts.clone(), |_, _, _| {}).await.unwrap();
        assert_eq!(pulled2.manifest_digest, v1_digest);
        assert_eq!(blob_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Simulate an upgrade with the old zero-byte marker and a mounted diff.
        let marker = pulled2.layers[0].parent().unwrap().join(super::READY_MARKER);
        std::fs::write(&marker, b"").unwrap();
        let sentinel = pulled2.layers[0].join("keep");
        std::fs::write(&sentinel, b"").unwrap();
        assert!(store.load_cached(&image_ref).unwrap().is_some());
        store.pull_with_options(&image_ref, opts.clone(), |_, _, _| {}).await.unwrap();
        assert_eq!(std::fs::read_to_string(marker).unwrap(), pulled2.config.diff_ids[0]);
        assert!(sentinel.exists());

        // 3. Upstream updates `:latest` with same base layer + new v2 layer.
        let v2 = build_mock_image(&[("base.txt", b"shared-base"), ("v2.txt", b"version-2")]);
        let v2_digest = v2.manifest_digest.clone();
        assert_ne!(v1_digest, v2_digest);
        *state.lock().unwrap() = v2;
        blob_hits.store(0, std::sync::atomic::Ordering::SeqCst);

        let pulled3 =
            store.pull_with_options(&image_ref, opts.clone(), |_, _, _| {}).await.unwrap();
        assert_eq!(pulled3.manifest_digest, v2_digest);
        // Only config + the single new v2 layer fetched (base layer reused!).
        assert_eq!(blob_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(store.digest_for_reference(&image_ref).as_deref(), Some(v2_digest.as_str()));

        // Old v1 image is now dangling and reclaimed by dangling GC without affecting v2.
        let removed = store.gc(&HashSet::new(), false).await.unwrap();
        assert_eq!(removed, 1);
        let images = store.list().unwrap();
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].id, v2_digest);
        assert_eq!(images[0].layer_count, 2);

        server.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pull_cancellation_aborts_and_cleans_up_temp_blobs() {
        let root = test_root("cancel-pull");
        let store = ImageStore::new(&root);

        let img = build_mock_image(&[("big.bin", b"some-payload-bytes-for-cancel-test")]);
        let manifest_val: serde_json::Value = serde_json::from_slice(&img.manifest_bytes).unwrap();
        let layer_digest = manifest_val["layers"][0]["digest"].as_str().unwrap().to_string();

        let (addr, _state, _hits, server) = spawn_mock_registry(img, Some(layer_digest)).await;
        let host = addr.to_string();
        let image_ref = format!("{host}/demo/slow:latest");

        let cancel = tokio_util::sync::CancellationToken::new();
        let cancel_cb = cancel.clone();
        let opts = super::PullOptions {
            targets: vec![super::PullTarget {
                use_http: true,
                ..super::PullTarget::direct(&image_ref)
            }],
            cancel: Some(cancel),
            ..Default::default()
        };

        let result = store
            .pull_with_options(&image_ref, opts, move |_layer, current, _total| {
                if current.unwrap_or(0) > 0 {
                    cancel_cb.cancel();
                }
            })
            .await;

        assert!(matches!(result, Err(crate::error::ContainerError::Cancelled)));
        assert!(store.list().unwrap().is_empty());
        // Temp blob & staging dirs must be cleaned up by TempPathGuard.
        if store.tmp_dir().exists() {
            assert_eq!(std::fs::read_dir(store.tmp_dir()).unwrap().count(), 0);
        }
        if store.layers_dir().exists() {
            assert_eq!(std::fs::read_dir(store.layers_dir()).unwrap().count(), 0);
        }

        server.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn missing_mirror_layer_retries_only_the_same_manifest() {
        for (response, changed) in [(Some("blob_unknown"), false), (None, false), (None, true)] {
            let root = tempfile::tempdir().unwrap();
            let store = ImageStore::new(root.path());
            store.xattr_verified.store(true, std::sync::atomic::Ordering::Release);
            let image = || build_mock_image(&[("hello", b"world")]);
            let mut partial = image();
            partial.blobs.retain(|_, blob| {
                if !blob.starts_with(&[31, 139]) {
                    return true;
                }
                if let Some(body) = response {
                    *blob = body.as_bytes().to_vec();
                    return true;
                }
                false
            });
            let upstream_image =
                if changed { build_mock_image(&[("hello", b"new")]) } else { image() };
            let (mirror, _, _, mirror_task) = spawn_mock_registry(partial, None).await;
            let (upstream, _, hits, upstream_task) =
                spawn_mock_registry(upstream_image, None).await;
            let target = |addr, is_mirror| super::PullTarget {
                use_http: true,
                is_mirror,
                ..super::PullTarget::direct(format!("{addr}/team/app:latest"))
            };
            let options = super::PullOptions {
                targets: vec![target(mirror, true), target(upstream, false)],
                ..Default::default()
            };
            let reference = "registry.example.com/team/app";
            let result = store.pull_with_options(reference, options, |_, _, _| {}).await;
            mirror_task.abort();
            upstream_task.abort();
            if changed {
                assert!(result.unwrap_err().to_string().contains("manifest digest changed"));
                assert!(store.digest_for_reference(reference).is_none());
            } else {
                assert_eq!(result.unwrap().manifest_digest, image().manifest_digest);
                assert!(hits.load(std::sync::atomic::Ordering::Relaxed) > 0);
            }
        }
    }

    #[tokio::test]
    async fn direct_ignores_environment_and_retries_layer_transport() {
        if std::env::var_os("LANDSCAPE_PROXY_CHILD").is_none() {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            for key in
                ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]
            {
                cmd.env(key, "http://127.0.0.1:1");
            }
            assert!(
                cmd.env_remove("NO_PROXY")
                    .env_remove("no_proxy")
                    .env("LANDSCAPE_PROXY_CHILD", "1")
                    .arg("direct_ignores_environment_and_retries_layer_transport")
                    .status()
                    .unwrap()
                    .success()
            );
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let store = ImageStore::new(root.path());
        store.xattr_verified.store(true, std::sync::atomic::Ordering::Release);
        let image = || build_mock_image(&[("hello", b"world")]);
        let mut broken = image();
        let layer = broken.blobs.values_mut().find(|v| v.starts_with(&[31, 139])).unwrap();
        *layer = b"unavailable".to_vec();
        let (mirror, _, hits, _) = spawn_mock_registry(broken, None).await;
        let (upstream, _, _, _) = spawn_mock_registry(image(), None).await;
        let target = |addr, is_mirror| super::PullTarget {
            use_http: true,
            is_mirror,
            ..super::PullTarget::direct(format!("{addr}/team/app:latest"))
        };
        let options = super::PullOptions {
            targets: vec![target(mirror, true), target(upstream, false)],
            ..Default::default()
        };
        store
            .pull_with_options("registry.example.com/team/app", options, |_, _, _| {})
            .await
            .unwrap();
        assert!(hits.load(std::sync::atomic::Ordering::Relaxed) > 0);
    }

    #[tokio::test]
    async fn pull_falls_back_from_failing_mirror_and_stores_original_ref() {
        use landscape_common::system::container::ContainerRegistryRoute;

        let root = test_root("mirror-fallback");
        let store = ImageStore::new(&root);

        let img = build_mock_image(&[("hello.txt", b"from-upstream")]);
        let expected_digest = img.manifest_digest.clone();
        let (addr, _state, _hits, server) = spawn_mock_registry(img, None).await;
        let host = addr.to_string();
        let image_ref = format!("{host}/demo/mirror-test:1.0");

        // Bind an unused local port and immediately drop it so mirror connection refuses fast.
        let dead_port =
            std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let opts = super::PullOptions {
            targets: vec![
                super::PullTarget {
                    reference: format!("127.0.0.1:{dead_port}/demo/mirror-test:1.0"),
                    use_http: true,
                    accept_invalid_certs: false,
                    route: ContainerRegistryRoute::Direct,
                    auth: None,
                    is_mirror: true,
                },
                super::PullTarget {
                    reference: image_ref.clone(),
                    use_http: true,
                    accept_invalid_certs: false,
                    route: ContainerRegistryRoute::Direct,
                    auth: None,
                    is_mirror: false,
                },
            ],
            ..Default::default()
        };

        let pulled = store.pull_with_options(&image_ref, opts, |_, _, _| {}).await.unwrap();
        assert_eq!(pulled.manifest_digest, expected_digest);
        assert_eq!(pulled.reference, image_ref);
        assert_eq!(
            store.digest_for_reference(&image_ref).as_deref(),
            Some(expected_digest.as_str())
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pull_via_flow_route_uses_local_flow_proxy() {
        use landscape_common::system::container::ContainerRegistryRoute;

        let root = test_root("flow-proxy-pull");
        let store = ImageStore::new(&root);

        let img = build_mock_image(&[("flow.txt", b"via-flow-proxy")]);
        let expected_digest = img.manifest_digest.clone();
        let (addr, _state, _hits, server) = spawn_mock_registry(img, None).await;
        let host = addr.to_string();
        let image_ref = format!("{host}/demo/flow-test:1.0");

        let opts = super::PullOptions {
            targets: vec![super::PullTarget {
                reference: image_ref.clone(),
                use_http: true,
                accept_invalid_certs: false,
                route: ContainerRegistryRoute::Flow { flow_id: 1 },
                auth: None,
                is_mirror: false,
            }],
            ..Default::default()
        };

        let pulled = store.pull_with_options(&image_ref, opts, |_, _, _| {}).await.unwrap();
        assert_eq!(pulled.manifest_digest, expected_digest);
        assert_eq!(pulled.reference, image_ref);

        server.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn failed_multi_image_import_preserves_tags_and_verifies_legacy_layers() {
        let root = tempfile::tempdir().unwrap();
        let store = ImageStore::new(root.path());
        let (layer, diff) = build_single_file_tar("file", b"content");
        create_layer(&store, &diff);
        let sentinel = store.layer_diff_dir(&diff).join("keep");
        std::fs::write(&sentinel, b"").unwrap();
        let marker = store.layer_dir(&diff).join(super::READY_MARKER);
        let tag = "registry.example.com/app:latest";
        store.write_ref(tag, DIGEST_A).unwrap();
        let path = root.path().join("archive.tar");
        let config = |id: &str| {
            serde_json::to_vec(
                &serde_json::json!({"os":"linux","rootfs":{"type":"layers","diff_ids":[id]}}),
            )
            .unwrap()
        };
        let good = config(&diff);
        let bad = config(DIGEST_B);
        let manifest = serde_json::to_vec(&serde_json::json!([
            {"Config":"good.json","RepoTags":[tag],"Layers":["layer.tar"]},
            {"Config":"bad.json","RepoTags":["registry.example.com/other:latest"],"Layers":["layer.tar"]}
        ])).unwrap();
        let mut tar = tar::Builder::new(Vec::new());
        for (name, bytes) in [
            ("good.json", good),
            ("bad.json", bad),
            ("layer.tar", layer),
            ("manifest.json", manifest),
        ] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(bytes.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, name, &bytes[..]).unwrap();
        }
        std::fs::write(&path, tar.into_inner().unwrap()).unwrap();
        let err = store.import_tar(&path).await.unwrap_err();
        assert!(err.to_string().contains("diff_id"), "{err}");
        assert_eq!(store.read_ref(tag).unwrap().digest, DIGEST_A);
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), diff);
        assert!(sentinel.exists());
        std::fs::write(&marker, b"").unwrap();
        let blob = root.path().join("layer.tar");
        std::fs::write(&blob, build_single_file_tar("file", b"content").0).unwrap();
        assert!(
            store
                .import_layer_blob(
                    &diff,
                    &blob,
                    super::Compression::None,
                    DIGEST_B,
                    &mut super::unpack::UnpackBudget::archive()
                )
                .await
                .is_err()
        );
        assert!(std::fs::read(marker).unwrap().is_empty());
        assert!(sentinel.exists());
    }

    #[tokio::test]
    async fn import_docker_save_tar_and_gzip_archive() {
        let root = test_root("import-docker-save");
        let store = ImageStore::new(&root);

        let (layer_tar, diff_id) = build_single_file_tar("etc/greeting.txt", b"hello docker save");
        let config_bytes = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "created": "2026-04-10T08:30:00Z",
            "config": {"Cmd": ["/bin/sh"]},
            "rootfs": {"type": "layers", "diff_ids": [diff_id]},
        }))
        .unwrap();
        let manifest_json = serde_json::to_vec(&serde_json::json!([{
            "Config": "config.json",
            "RepoTags": ["offline-app:v1"],
            "Layers": ["blobs/layer0.tar"]
        }]))
        .unwrap();

        let mut outer_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut outer_tar);
            for (name, bytes) in [
                ("config.json", config_bytes.as_slice()),
                ("blobs/layer0.tar", layer_tar.as_slice()),
                ("manifest.json", manifest_json.as_slice()),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(bytes.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, name, bytes).unwrap();
            }
            builder.finish().unwrap();
        }

        // Write as gzip-compressed `.tar.gz` to also test outer compression detection.
        let (outer_gz, _) = gzip_bytes(&outer_tar);
        let tar_path = root.join("upload.tar.gz");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&tar_path, outer_gz).unwrap();

        let imported = store.import_tar(&tar_path).await.unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].layer_count, 1);
        assert_eq!(imported[0].architecture.as_deref(), Some("amd64"));
        assert_eq!(imported[0].os.as_deref(), Some("linux"));
        assert_eq!(imported[0].created.as_deref(), Some("2026-04-10T08:30:00Z"));
        assert!(imported[0].references.iter().any(|r| r == "docker.io/library/offline-app:v1"));

        let loaded = store.load_local("offline-app:v1").await.unwrap().unwrap();
        assert_eq!(loaded.layers.len(), 1);
        assert_eq!(
            std::fs::read_to_string(loaded.layers[0].join("etc/greeting.txt")).unwrap(),
            "hello docker save"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn import_oci_layout_tar_and_rejects_unrecognized_archive() {
        let root = test_root("import-oci-layout");
        let store = ImageStore::new(&root);

        let img = build_mock_image(&[("opt/data.txt", b"hello oci layout")]);
        let index_json = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": img.manifest_digest,
                "size": img.manifest_bytes.len(),
                "annotations": {
                    "org.opencontainers.image.ref.name": "ghcr.io/example/oci-app:2.0"
                }
            }]
        }))
        .unwrap();
        let oci_layout = br#"{"imageLayoutVersion":"1.0.0"}"#;

        let mut outer_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut outer_tar);
            let append = |builder: &mut tar::Builder<&mut Vec<u8>>, name: &str, data: &[u8]| {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, name, data).unwrap();
            };
            append(&mut builder, "oci-layout", oci_layout);
            append(&mut builder, "index.json", &index_json);
            let manifest_hex = img.manifest_digest.strip_prefix("sha256:").unwrap();
            append(&mut builder, &format!("blobs/sha256/{manifest_hex}"), &img.manifest_bytes);
            for (digest, bytes) in &img.blobs {
                let hex = digest.strip_prefix("sha256:").unwrap();
                append(&mut builder, &format!("blobs/sha256/{hex}"), bytes);
            }
            builder.finish().unwrap();
        }

        let oci_tar_path = root.join("oci.tar");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&oci_tar_path, outer_tar).unwrap();

        let imported = store.import_tar(&oci_tar_path).await.unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].id, img.manifest_digest);
        assert!(imported[0].references.iter().any(|r| r == "ghcr.io/example/oci-app:2.0"));

        let loaded = store.load_local("ghcr.io/example/oci-app:2.0").await.unwrap().unwrap();
        assert_eq!(
            std::fs::read_to_string(loaded.layers[0].join("opt/data.txt")).unwrap(),
            "hello oci layout"
        );

        // Unrecognized tar archive must be rejected cleanly.
        let (bad_tar, _) = build_single_file_tar("random.txt", b"not an image");
        let bad_path = root.join("bad.tar");
        std::fs::write(&bad_path, bad_tar).unwrap();
        assert!(matches!(
            store.import_tar(&bad_path).await,
            Err(crate::error::ContainerError::Unsupported(_))
        ));

        let _ = std::fs::remove_dir_all(&root);
    }
}
