//! OCI image pulling and a global, content-addressed **per-layer** store.
//!
//! Layout under `<store_root>/`:
//!
//! ```text
//! layers/sha256-<layer-digest>/      extracted layer diff, shared by every image
//!   .ready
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
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use futures::TryStreamExt;
use landscape_common::system::container::ContainerImageSummary;
use oci_client::{
    Client, Reference,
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
const MANIFEST_FILE: &str = "manifest.json";
const CONFIG_FILE: &str = "image-config.json";
const OVERLAY_WHITEOUT: &str = "trusted.overlay.whiteout";
const OVERLAY_OPAQUE: &str = "trusted.overlay.opaque";

/// Per-process sequence used to make transient paths unique, so concurrent
/// processes pulling the same layer never share a temp blob/directory.
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_id() -> String {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{seq}", std::process::id())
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
/// result (including the error text) is cached by the caller.
fn probe_xattr_support(root: &Path) -> Result<(), String> {
    std::fs::create_dir_all(root)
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
    /// In-process per-layer locks so concurrent pulls do not unpack the same
    /// layer twice.
    layer_locks: Arc<tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Serialises destructive maintenance against pulls. Pulls hold the read
    /// side for their whole duration; `remove`/`gc` take the write side, so
    /// deletes and GCs are mutually exclusive and never overlap a pull.
    maintenance: Arc<tokio::sync::RwLock<()>>,
    /// Cached result of the store-filesystem xattr capability probe. Layers are
    /// encoded with `trusted.overlay.*` xattrs, which require a filesystem that
    /// supports them and (for the `trusted.` namespace) CAP_SYS_ADMIN.
    xattr_support: Arc<OnceLock<Result<(), String>>>,
}

impl ImageStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            layer_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            maintenance: Arc::new(tokio::sync::RwLock::new(())),
            xattr_support: Arc::new(OnceLock::new()),
        }
    }

    /// Verify that the store filesystem can hold the overlayfs xattr markers
    /// this store produces (`trusted.overlay.*`).
    ///
    /// The probe runs at most once per store (the result is cached, including a
    /// failure) and is performed before a pull downloads any layer, so a missing
    /// capability surfaces as a clear error instead of a half-finished pull.
    fn ensure_xattr_supported(&self) -> ContainerResult<()> {
        match self.xattr_support.get_or_init(|| probe_xattr_support(&self.root)) {
            Ok(()) => Ok(()),
            Err(message) => Err(ContainerError::Unsupported(message.clone())),
        }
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

    fn layer_ready(&self, layer_digest: &str) -> bool {
        self.layer_dir(layer_digest).join(READY_MARKER).exists()
    }

    fn read_layers(&self, manifest: &OciImageManifest) -> Vec<PathBuf> {
        manifest.layers.iter().map(|layer| self.layer_dir(&layer.digest)).collect()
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
        let layers = self.read_layers(&manifest);
        if layers.iter().any(|dir| !dir.join(READY_MARKER).exists()) {
            return Ok(None);
        }

        Ok(Some(PulledImage {
            reference: reference.to_string(),
            manifest_digest: digest.to_string(),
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

        let client = Client::new(Default::default());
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

        if config.diff_ids.len() != manifest.layers.len() {
            return Err(ContainerError::Runtime(format!(
                "manifest has {} layers but image config has {} diff_ids",
                manifest.layers.len(),
                config.diff_ids.len()
            )));
        }

        let image_dir = self.image_dir(&manifest_digest);
        std::fs::create_dir_all(&image_dir)?;
        std::fs::create_dir_all(self.layers_dir())?;
        std::fs::create_dir_all(self.tmp_dir())?;

        // Fast path: already pulled and all referenced layers are present.
        if image_dir.join(READY_MARKER).exists() {
            let existing = self.read_manifest(&image_dir)?;
            let layers = self.read_layers(&existing);
            if layers.iter().all(|dir| dir.join(READY_MARKER).exists()) {
                self.write_ref(&reference_str, &manifest_digest)?;
                return Ok(PulledImage {
                    reference: reference_str,
                    manifest_digest,
                    config,
                    layers,
                });
            }
        }

        for layer in &manifest.layers {
            self.ensure_layer(&client, &reference, layer, &mut on_progress).await?;
        }

        let layers = self.read_layers(&manifest);
        write_atomic(&image_dir.join(MANIFEST_FILE), &serde_json::to_vec(&manifest)?)?;
        write_atomic(&image_dir.join(CONFIG_FILE), config_json.as_bytes())?;
        write_atomic(&image_dir.join(READY_MARKER), b"")?;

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
        let _guard = lock.lock().await;

        // Another task may have finished this layer while we waited.
        if self.layer_ready(&layer.digest) {
            on_progress(layer_id, Some(layer.size), Some(layer.size));
            return Ok(());
        }

        // Unique per attempt so concurrent processes never write into the same
        // temporary blob/directory. The final directory is published with a
        // single atomic `rename`.
        let tmp_id = unique_tmp_id();
        let final_dir = self.layer_dir(&layer.digest);
        let tmp_blob = self.tmp_dir().join(format!("{key}.{tmp_id}.blob"));
        let tmp_layer = self.layers_dir().join(format!("{key}.{tmp_id}.tmp"));

        let result = async {
            // Defensive: `create`/`create_dir_all` below tolerate leftovers,
            // which could otherwise mix stale content into the new layer.
            let _ = std::fs::remove_file(&tmp_blob);
            let _ = std::fs::remove_dir_all(&tmp_layer);

            self.download_layer(client, reference, layer, &tmp_blob, on_progress).await?;

            let blob = tmp_blob.clone();
            let dest = tmp_layer.clone();
            let compression = Compression::from_media_type(&layer.media_type);
            tokio::task::spawn_blocking(move || unpack_layer(&blob, compression, &dest))
                .await
                .map_err(|_| ContainerError::Runtime("layer unpack task panicked".to_string()))??;

            std::fs::write(tmp_layer.join(READY_MARKER), b"")?;
            match std::fs::rename(&tmp_layer, &final_dir) {
                Ok(()) => {}
                // Another process may have published the same layer while we
                // were extracting. If the published copy is ready, ours can be
                // discarded; otherwise this is a genuine failure.
                Err(error) => {
                    if self.layer_ready(&layer.digest) {
                        let _ = std::fs::remove_dir_all(&tmp_layer);
                    } else {
                        return Err(error.into());
                    }
                }
            }
            Ok::<(), ContainerError>(())
        }
        .await;

        let _ = std::fs::remove_file(&tmp_blob);
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&tmp_layer);
        }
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
            file.write_all(&chunk).await?;
            current += chunk.len() as i64;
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
            let entry = entry?;
            if !entry.file_type()?.is_dir() || !entry.path().join(READY_MARKER).exists() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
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
        // Only accept a real content digest: `remove` is destructive, so never
        // let an arbitrary API string reach the filesystem layout.
        let digest = parse_content_digest(manifest_digest).ok_or_else(|| {
            ContainerError::Unsupported(format!("invalid image digest: {manifest_digest}"))
        })?;
        let manifest_digest = digest.as_ref();

        let _guard = self.maintenance.write().await;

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
            std::fs::remove_dir_all(entry.path())?;
            removed += 1;
        }
        Ok(removed)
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
            if !is_dir || !entry.file_name().to_string_lossy().ends_with(".tmp") {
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
        let _guard = self.maintenance.write().await;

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
                // Incomplete images (failed/interrupted pulls) are unusable and
                // have no committed ref, so reclaim them regardless of `keep`.
                if !entry.path().join(READY_MARKER).exists() {
                    std::fs::remove_dir_all(entry.path())?;
                    removed += 1;
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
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
        std::fs::create_dir_all(&dir).unwrap();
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

        let removed = store.gc(&HashSet::new(), false).await.unwrap();
        assert_eq!(removed, 1);
        assert!(!incomplete.exists());
        assert!(!staging.exists());
        assert!(store.digest_for_reference("busybox:latest").is_some());
        let _ = std::fs::remove_dir_all(&root);
    }
}
