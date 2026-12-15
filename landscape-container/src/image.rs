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
mod reference;
mod unpack;

use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use futures::TryStreamExt;
use landscape_common::system::container::ContainerImageSummary;
use oci_client::{
    Client, Reference,
    client::ClientConfig,
    manifest::{OciDescriptor, OciImageManifest},
    secrets::RegistryAuth,
};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use crate::error::{ContainerError, ContainerResult};

pub use config::{Compression, ImageConfig, PulledImage};
pub use reference::{normalise_reference, validate_image_reference};

use reference::{hash_reference, parse_content_digest};
use unpack::unpack_layer;

const READY_MARKER: &str = ".ready";
const DIFF_DIR: &str = "diff";
const MANIFEST_FILE: &str = "manifest.json";
const CONFIG_FILE: &str = "image-config.json";
const OVERLAY_WHITEOUT: &str = "trusted.overlay.whiteout";
const OVERLAY_OPAQUE: &str = "trusted.overlay.opaque";

/// Maximum compressed blob size accepted for a single image layer (2 GiB).
const MAX_LAYER_BLOB_BYTES: i64 = 2 * 1024 * 1024 * 1024;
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
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{seq}", std::process::id())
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

/// Content-addressed per-layer image store.
#[derive(Clone)]
pub struct ImageStore {
    root: PathBuf,
    /// Lazily initialized OCI registry client with explicit connect/read
    /// timeouts. Constructed on first uncached pull so environments without
    /// system CA certificates can still boot and run local images without
    /// panicking inside `oci_client::Client::new`.
    client: Arc<tokio::sync::OnceCell<Client>>,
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
            client: Arc::new(tokio::sync::OnceCell::new()),
            layer_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            maintenance: Arc::new(tokio::sync::RwLock::new(())),
            xattr_verified: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn registry_client(&self) -> ContainerResult<&Client> {
        self.client
            .get_or_try_init(|| async {
                let config = ClientConfig {
                    connect_timeout: Some(REGISTRY_CONNECT_TIMEOUT),
                    read_timeout: Some(REGISTRY_READ_TIMEOUT),
                    ..Default::default()
                };
                Client::try_from(config).map_err(|e| {
                    ContainerError::Runtime(format!(
                        "failed to initialize OCI registry client: {e}"
                    ))
                })
            })
            .await
    }

    /// Verify that the store filesystem can hold the overlayfs xattr markers
    /// this store produces (`trusted.overlay.*`).
    fn ensure_xattr_supported(&self) -> ContainerResult<()> {
        if self.xattr_verified.load(Ordering::Acquire) {
            return Ok(());
        }
        probe_xattr_support(&self.root).map_err(ContainerError::Unsupported)?;
        self.xattr_verified.store(true, Ordering::Release);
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

    fn read_layers(&self, manifest: &OciImageManifest) -> Vec<PathBuf> {
        manifest.layers.iter().map(|layer| self.layer_diff_dir(&layer.digest)).collect()
    }

    fn all_layers_ready(&self, manifest: &OciImageManifest) -> bool {
        manifest.layers.iter().all(|layer| self.layer_ready(&layer.digest))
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
        if !self.all_layers_ready(&manifest) {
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
        let _guard = self.maintenance.read().await;
        let store = self.clone();
        let ref_owned = reference_or_digest.to_string();
        tokio::task::spawn_blocking(move || store.load_local_sync(&ref_owned))
            .await
            .map_err(|_| ContainerError::Runtime("load_local task panicked".to_string()))?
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
        if !self.all_layers_ready(&manifest) {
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

    /// Pull (or reuse a cached copy of) `image_reference`.
    pub async fn pull(&self, image_reference: &str) -> ContainerResult<PulledImage> {
        self.pull_with_progress(image_reference, |_, _, _| {}).await
    }

    /// Pull (or reuse a cached copy of) `image_reference`, reporting per-layer
    /// download progress as `(layer_digest, current_bytes, total_bytes)`.
    ///
    /// Already-extracted layers are reported as complete and are not downloaded
    /// again, even if they belong to another image.
    pub async fn pull_with_progress<F>(
        &self,
        image_reference: &str,
        mut on_progress: F,
    ) -> ContainerResult<PulledImage>
    where
        F: FnMut(&str, Option<i64>, Option<i64>),
    {
        // Fail fast (before downloading) on filesystems that cannot hold the
        // overlayfs xattr markers used to encode layer deletions.
        self.ensure_xattr_supported()?;

        // Block `remove`/`gc` until this pull (including publishing) is done.
        let _pull_guard = self.maintenance.read().await;

        let reference_str = normalise_reference(image_reference);

        if let Some(cached) = self.load_cached(&reference_str)? {
            return Ok(cached);
        }

        let reference: Reference = reference_str
            .parse()
            .map_err(|e| ContainerError::Runtime(format!("invalid image reference: {e}")))?;

        let client = self.registry_client().await?;
        let (manifest, manifest_digest, config_json) = client
            .pull_manifest_and_config(&reference, &RegistryAuth::Anonymous)
            .await
            .map_err(|e| ContainerError::Runtime(format!("pull manifest failed: {e}")))?;

        // OCI image spec / Docker schema2 only. No legacy schema1 support.
        if manifest.schema_version != 2 {
            return Err(ContainerError::Unsupported(format!(
                "unsupported image manifest schemaVersion {} (only v2 is supported)",
                manifest.schema_version
            )));
        }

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

        create_private_dir_all(&self.root)?;
        create_private_dir_all(&self.images_dir())?;
        create_private_dir_all(&self.layers_dir())?;
        create_private_dir_all(&self.tmp_dir())?;
        create_private_dir_all(&self.root.join("refs"))?;

        let image_dir = self.image_dir(&manifest_digest);

        // Fast path: already pulled and all referenced layers are present.
        if image_dir.join(READY_MARKER).exists() {
            let existing = self.read_manifest(&image_dir)?;
            if self.all_layers_ready(&existing) {
                let layers = self.read_layers(&existing);
                self.write_ref(&reference_str, &manifest_digest)?;
                return Ok(PulledImage {
                    reference: reference_str,
                    manifest_digest,
                    config,
                    layers,
                });
            }
        }

        for (layer, diff_id) in manifest.layers.iter().zip(config.diff_ids.iter()) {
            self.ensure_layer(client, &reference, layer, diff_id, &mut on_progress).await?;
        }

        let layers = self.read_layers(&manifest);
        // Stage image metadata into a PID-tagged temp dir and publish via
        // atomic rename so concurrent cross-process GC never deletes an
        // in-progress image directory.
        let key = Self::digest_key(&manifest_digest);
        let tmp_image_dir = self.images_dir().join(format!("{key}.{}.tmp", unique_tmp_id()));
        let mut tmp_image_guard = TempPathGuard::dir(tmp_image_dir.clone());
        std::fs::create_dir_all(&tmp_image_dir)?;
        write_atomic(&tmp_image_dir.join(MANIFEST_FILE), &serde_json::to_vec(&manifest)?)?;
        write_atomic(&tmp_image_dir.join(CONFIG_FILE), config_json.as_bytes())?;
        write_atomic(&tmp_image_dir.join(READY_MARKER), b"")?;

        match std::fs::rename(&tmp_image_dir, &image_dir) {
            Ok(()) => {
                tmp_image_guard.disarm();
            }
            Err(error) => {
                if image_dir.join(READY_MARKER).exists() {
                    // Another process published the same manifest concurrently.
                } else {
                    return Err(error.into());
                }
            }
        }

        self.write_ref(&reference_str, &manifest_digest)?;

        Ok(PulledImage {
            reference: reference_str,
            manifest_digest,
            config,
            layers,
        })
    }

    fn write_ref(&self, reference: &str, manifest_digest: &str) -> ContainerResult<()> {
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
        client: &Client,
        reference: &Reference,
        layer: &OciDescriptor,
        expected_diff_id: &str,
        on_progress: &mut F,
    ) -> ContainerResult<()>
    where
        F: FnMut(&str, Option<i64>, Option<i64>),
    {
        let layer_id = layer.digest.as_str();
        if self.layer_ready(&layer.digest) {
            on_progress(layer_id, Some(layer.size), Some(layer.size));
            return Ok(());
        }

        let key = Self::digest_key(&layer.digest);
        let lock = self.layer_lock(&key).await;
        let result = {
            let _guard = lock.lock().await;

            // Another task may have finished this layer while we waited.
            if self.layer_ready(&layer.digest) {
                on_progress(layer_id, Some(layer.size), Some(layer.size));
                Ok(())
            } else {
                // Unique per attempt so concurrent processes never write into the same
                // temporary blob/directory. The final directory is published with a
                // single atomic `rename`.
                let tmp_id = unique_tmp_id();
                let final_dir = self.layer_dir(&layer.digest);
                let tmp_blob = self.tmp_dir().join(format!("{key}.{tmp_id}.blob"));
                let tmp_layer = self.layers_dir().join(format!("{key}.{tmp_id}.tmp"));
                let tmp_diff = tmp_layer.join(DIFF_DIR);

                let _blob_guard = TempPathGuard::file(tmp_blob.clone());
                let mut layer_guard = TempPathGuard::dir(tmp_layer.clone());

                let _ = std::fs::remove_file(&tmp_blob);
                let _ = std::fs::remove_dir_all(&tmp_layer);

                let compression = Compression::from_media_type(&layer.media_type)?;
                self.download_layer(client, reference, layer, &tmp_blob, on_progress).await?;

                let blob = tmp_blob.clone();
                let dest = tmp_diff.clone();
                let diff_id = expected_diff_id.to_string();
                tokio::task::spawn_blocking(move || {
                    unpack_layer(&blob, compression, &dest, Some(&diff_id))
                })
                .await
                .map_err(|_| ContainerError::Runtime("layer unpack task panicked".to_string()))??;

                std::fs::write(tmp_layer.join(READY_MARKER), b"")?;
                match std::fs::rename(&tmp_layer, &final_dir) {
                    Ok(()) => {
                        layer_guard.disarm();
                        Ok(())
                    }
                    // Another process may have published the same layer while we
                    // were extracting. If the published copy is ready, ours can be
                    // discarded; otherwise this is a genuine failure.
                    Err(error) => {
                        if self.layer_ready(&layer.digest) {
                            Ok(())
                        } else {
                            Err(error.into())
                        }
                    }
                }
            }
        };
        self.release_layer_lock(&key, lock).await;
        result
    }

    async fn download_layer<F>(
        &self,
        client: &Client,
        reference: &Reference,
        layer: &OciDescriptor,
        dest: &Path,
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
        let mut sized = client
            .pull_blob_stream(reference, layer)
            .await
            .map_err(|e| ContainerError::Runtime(format!("pull layer failed: {e}")))?;
        let total = sized.content_length.map(|v| v as i64).or(descriptor_total);

        let mut file = tokio::fs::File::create(dest).await?;
        let mut current: i64 = 0;
        on_progress(layer_id, Some(0), total);
        while let Some(chunk) = sized
            .stream
            .try_next()
            .await
            .map_err(|e| ContainerError::Runtime(format!("pull layer failed: {e}")))?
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
            let references = refs.get(&id).cloned().unwrap_or_default();
            images.push(ContainerImageSummary { id, references });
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

        let _guard = self.maintenance.write().await;
        if !allow(&manifest_digest).await? {
            return Ok(());
        }

        let store = self.clone();
        tokio::task::spawn_blocking(move || store.remove_sync(&manifest_digest))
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
        let _guard = self.maintenance.write().await;
        let keep = resolve_keep().await?;

        let store = self.clone();
        tokio::task::spawn_blocking(move || store.gc_sync(&keep, all_unused))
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
}
