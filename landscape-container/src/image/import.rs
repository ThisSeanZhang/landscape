//! Offline OCI Image Layout and Docker `docker save` tar archive import.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use landscape_common::system::container::ContainerImageSummary;
use oci_client::Reference;
use oci_client::manifest::{
    IMAGE_CONFIG_MEDIA_TYPE, IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE, IMAGE_LAYER_GZIP_MEDIA_TYPE,
    IMAGE_LAYER_MEDIA_TYPE, IMAGE_MANIFEST_LIST_MEDIA_TYPE, OCI_IMAGE_INDEX_MEDIA_TYPE,
    OCI_IMAGE_MEDIA_TYPE, OciDescriptor, OciImageIndex, OciImageManifest,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::config::{Compression, ImageConfig};
use super::reference::{normalise_reference, parse_content_digest, validate_image_reference};
use super::{ImageStore, TempPathGuard, unique_tmp_id};
use crate::error::{ContainerError, ContainerResult};

/// Maximum total extracted bytes for an imported outer tar archive (4 GiB).
const MAX_IMPORT_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum total decompressed bytes read from the outer tar stream (payload + tar headers).
const MAX_IMPORT_STREAM_BYTES: u64 = MAX_IMPORT_ARCHIVE_BYTES + 256 * 1024 * 1024;
/// Maximum size of any JSON metadata file (`index.json`, `manifest.json`, config) (16 MiB).
const MAX_IMPORT_METADATA_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum size of any single GNU long-name/link (`L`/`K`) or PAX (`x`/`g`) tar
/// extension payload buffered in memory by the `tar` crate (1 MiB).
const MAX_TAR_EXTENSION_BYTES: u64 = 1024 * 1024;
/// Maximum number of entries in the outer tar archive.
const MAX_IMPORT_ARCHIVE_ENTRIES: usize = 50_000;
/// Maximum number of image manifests accepted from a single imported archive.
const MAX_IMPORT_MANIFESTS: usize = 64;
/// Maximum total layer descriptors processed across all manifests in an archive.
const MAX_IMPORT_TOTAL_LAYERS: usize = 256;
/// Maximum total tag/reference aliases accepted from a single imported archive.
const MAX_IMPORT_REFERENCES: usize = 256;
const LAYER_ZSTD_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+zstd";

fn parse_pax_size_override(payload: &[u8]) -> std::io::Result<Option<u64>> {
    let mut size = None;
    for ext in tar::PaxExtensions::new(payload) {
        let ext = ext?;
        if ext.key_bytes().starts_with(b"GNU.sparse") || ext.key_bytes() == b"SCHILY.realsize" {
            return Err(std::io::Error::other("unsupported sparse tar extension"));
        }
        if ext.key_bytes() == b"size" && size.is_none() {
            size = Some(
                ext.value()
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| std::io::Error::other("invalid PAX size"))?,
            );
        }
    }
    Ok(size)
}

/// Inspects 512-byte tar headers (including local PAX `size=` overrides) before
/// handing bytes to `tar::Archive` so oversized GNU `L`/`K` or PAX `x`/`g`
/// extension headers are rejected before the `tar` crate allocates memory to
/// buffer them.
pub(super) struct TarExtensionLimitReader<R> {
    inner: R,
    buffered: Vec<u8>,
    buf_pos: usize,
    remaining_data: u64,
    pending_pax_size: Option<u64>,
}

impl<R: Read> TarExtensionLimitReader<R> {
    pub(super) fn new(inner: R) -> Self {
        Self {
            inner,
            buffered: Vec::new(),
            buf_pos: 0,
            remaining_data: 0,
            pending_pax_size: None,
        }
    }

    pub(super) fn into_inner(self) -> R {
        self.inner
    }

    fn read_exact_or_eof(&mut self, target: &mut [u8]) -> std::io::Result<usize> {
        let mut filled = 0usize;
        while filled < target.len() {
            let n = self.inner.read(&mut target[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Ok(filled)
    }
}

impl<R: Read> Read for TarExtensionLimitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.buf_pos < self.buffered.len() {
            let avail = self.buffered.len() - self.buf_pos;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&self.buffered[self.buf_pos..self.buf_pos + n]);
            self.buf_pos += n;
            if self.buf_pos == self.buffered.len() {
                self.buffered.clear();
                self.buf_pos = 0;
            }
            return Ok(n);
        }
        if self.remaining_data > 0 {
            let cap = usize::try_from(self.remaining_data).unwrap_or(buf.len()).min(buf.len());
            let n = self.inner.read(&mut buf[..cap])?;
            if n == 0 {
                return Err(std::io::Error::other("truncated tar payload"));
            }
            self.remaining_data = self.remaining_data.saturating_sub(n as u64);
            return Ok(n);
        }

        // At a 512-byte tar header boundary: read the next block.
        let mut header = [0u8; 512];
        let filled = self.read_exact_or_eof(&mut header)?;
        if filled == 0 {
            return Ok(0);
        }

        if filled != 512 {
            return Err(std::io::Error::other("truncated tar header"));
        }
        if header.iter().any(|&b| b != 0) {
            let parsed = tar::Header::from_byte_slice(&header);
            let size = parsed.entry_size()?;
            let flag = parsed.entry_type().as_byte();
            if flag == b'S' {
                return Err(std::io::Error::other("unsupported sparse tar entry"));
            }
            if matches!(flag, b'L' | b'K' | b'x' | b'g') {
                if size > MAX_TAR_EXTENSION_BYTES {
                    return Err(std::io::Error::other("tar extension header exceeds maximum size"));
                }
                if parsed.as_gnu().is_none() && parsed.as_ustar().is_none() {
                    return Err(std::io::Error::other("unsupported tar extension framing"));
                }
                self.remaining_data = size.div_ceil(512) * 512;
                if flag == b'x' {
                    let mut ext = vec![0; self.remaining_data as usize];
                    self.inner.read_exact(&mut ext)?;
                    self.pending_pax_size = parse_pax_size_override(&ext[..size as usize])?;
                    self.remaining_data = 0;
                    self.buffered.extend_from_slice(&header);
                    self.buffered.extend_from_slice(&ext);
                    return self.read(buf);
                }
                if flag == b'g' {
                    self.pending_pax_size = None;
                }
            } else {
                self.remaining_data = self
                    .pending_pax_size
                    .take()
                    .unwrap_or(size)
                    .div_ceil(512)
                    .checked_mul(512)
                    .ok_or_else(|| std::io::Error::other("tar size overflow"))?;
            }
        }
        self.buffered.extend_from_slice(&header);
        let n = self.buffered.len().min(buf.len());
        buf[..n].copy_from_slice(&self.buffered[..n]);
        self.buf_pos = n;
        if self.buf_pos == self.buffered.len() {
            self.buffered.clear();
            self.buf_pos = 0;
        }
        Ok(n)
    }
}

struct BoundedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self { inner, remaining: max_bytes }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max = usize::try_from(self.remaining.saturating_add(1)).unwrap_or(buf.len());
        let cap = buf.len().min(max);
        let n = self.inner.read(&mut buf[..cap])?;
        if n as u64 > self.remaining {
            return Err(std::io::Error::other(format!(
                "imported archive stream exceeds maximum decompressed size ({MAX_IMPORT_STREAM_BYTES} bytes)"
            )));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn read_bounded_bytes(path: &Path, max_bytes: u64) -> ContainerResult<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(ContainerError::Unsupported(format!(
            "archive metadata file '{}' exceeds maximum size ({max_bytes} bytes)",
            path.display()
        )));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(ContainerError::Unsupported(format!(
            "archive metadata file '{}' exceeds maximum size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

fn read_bounded_string(path: &Path, max_bytes: u64) -> ContainerResult<String> {
    let bytes = read_bounded_bytes(path, max_bytes)?;
    String::from_utf8(bytes)
        .map_err(|e| ContainerError::Runtime(format!("invalid UTF-8 archive metadata: {e}")))
}

#[derive(Debug, Deserialize)]
struct DockerSaveManifestEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "RepoTags", default)]
    repo_tags: Option<Vec<String>>,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

/// Detect tar/blob compression from leading magic bytes.
pub(super) fn detect_compression(path: &Path) -> ContainerResult<Compression> {
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic)?;
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        Ok(Compression::Gzip)
    } else if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        Ok(Compression::Zstd)
    } else {
        Ok(Compression::None)
    }
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2 + 7);
    hex.push_str("sha256:");
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn sha256_file(path: &Path) -> ContainerResult<(String, i64)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2 + 7);
    hex.push_str("sha256:");
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    let size = i64::try_from(total)
        .map_err(|_| ContainerError::Unsupported("imported blob exceeds i64 size".to_string()))?;
    Ok((hex, size))
}

fn check_archive_path(path: &Path) -> ContainerResult<()> {
    if path.as_os_str().len() > 4096 || path.components().count() > 128 {
        return Err(ContainerError::Unsupported("archive path too long or deeply nested".into()));
    }
    Ok(())
}

fn charge_link(remaining: &mut usize, dest: &Path, target: &Path) -> ContainerResult<()> {
    *remaining = remaining
        .checked_sub(dest.as_os_str().len() + target.as_os_str().len())
        .ok_or_else(|| ContainerError::Unsupported("too much deferred link metadata".into()))?;
    Ok(())
}

fn sanitize_rel_path(path: &Path) -> ContainerResult<PathBuf> {
    check_archive_path(path)?;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(ContainerError::Unsupported(format!(
                    "refusing unsafe archive path: {}",
                    path.display()
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(ContainerError::Unsupported("empty archive entry path".to_string()));
    }
    Ok(out)
}

fn resolve_inside(root: &Path, raw_rel: &str) -> ContainerResult<PathBuf> {
    let rel = sanitize_rel_path(Path::new(raw_rel))?;
    let full = root.join(&rel);
    let canon_root = std::fs::canonicalize(root)?;
    let canon_target = std::fs::canonicalize(&full).map_err(|_| {
        ContainerError::Runtime(format!("missing referenced archive entry: {raw_rel}"))
    })?;
    if !canon_target.starts_with(&canon_root) {
        return Err(ContainerError::Unsupported(format!(
            "archive path escapes staging directory: {raw_rel}"
        )));
    }
    if !canon_target.is_file() {
        return Err(ContainerError::Unsupported(format!(
            "archive entry is not a regular file: {raw_rel}"
        )));
    }
    Ok(canon_target)
}

/// Safely unpack an outer OCI / Docker-save tar archive into `staging`.
fn extract_outer_archive(archive_path: &Path, staging: &Path) -> ContainerResult<()> {
    let compression = detect_compression(archive_path)?;
    let file = BufReader::new(std::fs::File::open(archive_path)?);
    let reader: Box<dyn Read> = match compression {
        Compression::None => Box::new(TarExtensionLimitReader::new(BoundedReader::new(
            file,
            MAX_IMPORT_STREAM_BYTES,
        ))),
        Compression::Gzip => Box::new(TarExtensionLimitReader::new(BoundedReader::new(
            flate2::read::MultiGzDecoder::new(file),
            MAX_IMPORT_STREAM_BYTES,
        ))),
        Compression::Zstd => Box::new(TarExtensionLimitReader::new(BoundedReader::new(
            zstd::stream::read::Decoder::new(file)?,
            MAX_IMPORT_STREAM_BYTES,
        ))),
    };

    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(false);
    archive.set_preserve_ownerships(false);
    archive.set_unpack_xattrs(false);

    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    let mut link_bytes = 16 * 1024 * 1024;
    let mut deferred_links: Vec<(PathBuf, PathBuf)> = Vec::new();

    for entry in archive.entries()? {
        entry_count += 1;
        if entry_count > MAX_IMPORT_ARCHIVE_ENTRIES {
            return Err(ContainerError::Unsupported(format!(
                "imported archive exceeds maximum entry count ({MAX_IMPORT_ARCHIVE_ENTRIES})"
            )));
        }
        let mut entry = entry?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry.path()?.into_owned();
        check_archive_path(&raw_path)?;

        // Skip top-level `.` directory entries.
        if raw_path == Path::new(".") || raw_path == Path::new("./") {
            continue;
        }
        let rel = sanitize_rel_path(&raw_path)?;
        let dest = staging.join(&rel);

        match entry_type {
            tar::EntryType::Directory => {
                std::fs::create_dir_all(&dest)?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let size = entry.size();
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > MAX_IMPORT_ARCHIVE_BYTES {
                    return Err(ContainerError::Unsupported(format!(
                        "imported archive exceeds maximum size ({MAX_IMPORT_ARCHIVE_BYTES} bytes)"
                    )));
                }
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut out = std::fs::File::create(&dest)?;
                std::io::copy(&mut entry, &mut out)?;
            }
            tar::EntryType::Link | tar::EntryType::Symlink => {
                // Docker save archives occasionally use intra-archive hardlinks or
                // symlinks between duplicate layers. Resolve safely inside staging.
                if let Some(link_name) = entry.link_name()? {
                    check_archive_path(&link_name)?;
                    let resolved_rel = if entry_type == tar::EntryType::Link {
                        sanitize_rel_path(&link_name)?
                    } else {
                        let base = rel.parent().unwrap_or_else(|| Path::new(""));
                        normalize_relative_join(base, &link_name)?
                    };
                    check_archive_path(&resolved_rel)?;
                    let target = staging.join(resolved_rel);
                    charge_link(&mut link_bytes, &dest, &target)?;
                    deferred_links.push((dest, target));
                }
            }
            tar::EntryType::XHeader
            | tar::EntryType::XGlobalHeader
            | tar::EntryType::GNULongName
            | tar::EntryType::GNULongLink => {}
            _ => {
                return Err(ContainerError::Unsupported(format!(
                    "refusing unsupported entry type in image archive: {}",
                    rel.display()
                )));
            }
        }
    }

    let canon_staging = std::fs::canonicalize(staging)?;
    for (dest, target) in deferred_links {
        let canon_target = std::fs::canonicalize(&target).map_err(|_| {
            ContainerError::Unsupported(format!(
                "dangling link in image archive: {}",
                dest.display()
            ))
        })?;
        if !canon_target.starts_with(&canon_staging) || !canon_target.is_file() {
            return Err(ContainerError::Unsupported(format!(
                "unsafe link target in image archive: {}",
                dest.display()
            )));
        }
        let target_size = canon_target.metadata()?.len();
        total_bytes = total_bytes.saturating_add(target_size);
        if total_bytes > MAX_IMPORT_ARCHIVE_BYTES {
            return Err(ContainerError::Unsupported(format!(
                "imported archive exceeds maximum size ({MAX_IMPORT_ARCHIVE_BYTES} bytes)"
            )));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(&canon_target, &dest)?;
    }

    Ok(())
}

fn normalize_relative_join(base: &Path, link: &Path) -> ContainerResult<PathBuf> {
    if link.is_absolute() {
        return Err(ContainerError::Unsupported(format!(
            "refusing absolute symlink in image archive: {}",
            link.display()
        )));
    }
    let mut stack: Vec<std::ffi::OsString> = base
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_os_string()),
            _ => None,
        })
        .collect();
    for comp in link.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => stack.push(p.to_os_string()),
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(ContainerError::Unsupported(format!(
                        "symlink escapes archive root: {}",
                        link.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ContainerError::Unsupported(format!(
                    "unsafe symlink in image archive: {}",
                    link.display()
                )));
            }
        }
    }
    if stack.is_empty() {
        return Err(ContainerError::Unsupported("empty symlink target".to_string()));
    }
    Ok(stack.into_iter().collect())
}

fn current_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        "riscv64" => "riscv64",
        other => other,
    }
}

fn oci_blob_path(staging: &Path, digest: &str) -> ContainerResult<PathBuf> {
    let parsed = parse_content_digest(digest)
        .ok_or_else(|| ContainerError::Unsupported(format!("invalid OCI digest: {digest}")))?;
    let rel = format!("blobs/{}/{}", parsed.algorithm(), parsed.digest());
    resolve_inside(staging, &rel)
}

fn sha256_file_cached(
    cache: &mut HashMap<PathBuf, (String, i64)>,
    path: &Path,
) -> ContainerResult<(String, i64)> {
    if let Some(entry) = cache.get(path) {
        return Ok(entry.clone());
    }
    let computed = sha256_file(path)?;
    cache.insert(path.to_path_buf(), computed.clone());
    Ok(computed)
}

fn verify_blob_digest_cached(
    cache: &mut HashMap<PathBuf, (String, i64)>,
    path: &Path,
    expected: &str,
) -> ContainerResult<()> {
    if !expected.starts_with("sha256:") {
        return Err(ContainerError::Unsupported(format!(
            "unsupported digest algorithm in archive: {expected}"
        )));
    }
    let (actual, _) = sha256_file_cached(cache, path)?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(ContainerError::Runtime(format!(
            "archive blob digest mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

/// Validate a tag/reference extracted from an imported archive.
///
/// Immutable `@sha256:...` digest references are accepted only when their
/// embedded digest matches one of `allowed_digests` (preventing a tampered
/// archive from poisoning the local cache for a pinned digest reference).
fn validate_import_alias(raw: &str, allowed_digests: &[&str]) -> ContainerResult<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "<none>:<none>" {
        return Ok(None);
    }
    validate_image_reference(trimmed)?;
    let normalized = normalise_reference(trimmed);
    let parsed: Reference = normalized
        .parse()
        .map_err(|e| ContainerError::Runtime(format!("invalid imported image reference: {e}")))?;
    if let Some(embedded_digest) = parsed.digest()
        && !allowed_digests.iter().any(|d| d.eq_ignore_ascii_case(embedded_digest))
    {
        return Err(ContainerError::Unsupported(format!(
            "imported reference '{normalized}' carries digest {embedded_digest} which does not match imported manifest"
        )));
    }
    Ok(Some(normalized))
}

fn extract_ref_from_annotations(
    annotations: Option<&BTreeMap<String, String>>,
    allowed_digests: &[&str],
) -> ContainerResult<Option<String>> {
    let Some(map) = annotations else {
        return Ok(None);
    };
    let Some(raw) = map
        .get("io.containerd.image.name")
        .or_else(|| map.get("org.opencontainers.image.ref.name"))
    else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    // Skip bare tag names without repo (e.g. `latest`) rather than creating
    // bogus `docker.io/library/latest:latest` refs.
    if !trimmed.contains(':') && !trimmed.contains('/') {
        return Ok(None);
    }
    validate_import_alias(trimmed, allowed_digests)
}

struct PreparedImportImage {
    manifest_digest: String,
    manifest: OciImageManifest,
    config_json: Arc<str>,
    layers: Vec<(String, PathBuf, Compression, String)>,
    references: Vec<String>,
}

#[derive(Default)]
struct MetadataBudget {
    configs: HashMap<String, Arc<str>>,
    used: usize,
}

impl MetadataBudget {
    fn charge(&mut self, bytes: usize) -> ContainerResult<()> {
        self.used = self.used.saturating_add(bytes);
        if self.used > 64 * 1024 * 1024 {
            return Err(ContainerError::Unsupported(
                "aggregate import metadata limit exceeded".into(),
            ));
        }
        Ok(())
    }
    fn config(&mut self, path: &Path, digest: &str) -> ContainerResult<Arc<str>> {
        if let Some(value) = self.configs.get(digest) {
            return Ok(value.clone());
        }
        let value = read_bounded_string(path, MAX_IMPORT_METADATA_BYTES)?;
        self.charge(value.len())?;
        let value: Arc<str> = value.into();
        self.configs.insert(digest.into(), value.clone());
        Ok(value)
    }
}

/// Import one or more images from an OCI Image Layout or Docker `docker save`
/// tar archive (plain, gzip, or zstd).
pub(super) async fn import_tar_archive(
    store: &ImageStore,
    archive_path: &Path,
) -> ContainerResult<Vec<ContainerImageSummary>> {
    static IMPORT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let permit = IMPORT.acquire().await.expect("static import semaphore stays open");
    // Keep the permit and staging guards alive if the caller goes away
    // while a blocking extraction is still running.
    let store = store.clone();
    let path = archive_path.to_owned();
    tokio::spawn(async move {
        let _permit = permit;
        import_serialized(&store, &path).await
    })
    .await
    .map_err(|_| ContainerError::Runtime("import task panicked".into()))?
}

async fn import_serialized(
    store: &ImageStore,
    archive_path: &Path,
) -> ContainerResult<Vec<ContainerImageSummary>> {
    let mut budget = super::unpack::UnpackBudget::archive();
    store.ensure_xattr_supported()?;
    let _pull_guard = store.maintenance.read().await;
    store.ensure_store_dirs()?;

    let staging_dir = {
        let mut created = None;
        for _ in 0..16 {
            let candidate = store.tmp_dir().join(format!("import.{}.tmp", unique_tmp_id()));
            match std::fs::create_dir(&candidate) {
                Ok(()) => {
                    created = Some(candidate);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        created.ok_or_else(|| {
            ContainerError::Runtime("failed to allocate unique import staging directory".into())
        })?
    };
    let _staging_guard = TempPathGuard::dir(staging_dir.clone());

    let archive_owned = archive_path.to_path_buf();
    let staging_clone = staging_dir.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        extract_outer_archive(&archive_owned, &staging_clone)?;
        let is_oci = staging_clone.join("oci-layout").is_file()
            && staging_clone.join("index.json").is_file();
        let is_docker_save = staging_clone.join("manifest.json").is_file();
        if is_oci {
            prepare_oci_layout(&staging_clone)
        } else if is_docker_save {
            prepare_docker_save(&staging_clone)
        } else {
            Err(ContainerError::Unsupported(
                "unrecognized image archive: expected OCI layout (oci-layout + index.json) or Docker save (manifest.json)"
                    .to_string(),
            ))
        }
    })
    .await
    .map_err(|_| ContainerError::Runtime("archive preparation task panicked".to_string()))??;

    if prepared.is_empty() {
        return Err(ContainerError::Runtime("no images found in archive".to_string()));
    }

    let mut imported_digests = Vec::new();
    let mut updates = Vec::new();
    let mut seen_refs: HashMap<String, String> = HashMap::new();
    for item in prepared {
        for reference in &item.references {
            if let Some(prev) = seen_refs.get(reference) {
                if prev != &item.manifest_digest {
                    return Err(ContainerError::Unsupported(format!(
                        "archive maps reference '{reference}' to conflicting image digests"
                    )));
                }
            } else {
                seen_refs.insert(reference.clone(), item.manifest_digest.clone());
            }
        }
        for (layer_digest, blob_path, compression, diff_id) in item.layers {
            store
                .import_layer_blob(&layer_digest, &blob_path, compression, &diff_id, &mut budget)
                .await?;
        }
        store.publish_image_metadata(&item.manifest_digest, &item.manifest, &item.config_json)?;
        for reference in item.references {
            updates.push((reference, item.manifest_digest.clone()));
        }
        if !imported_digests.contains(&item.manifest_digest) {
            imported_digests.push(item.manifest_digest);
        }
    }

    // Publish tags only after every image has passed verification.
    store.commit_refs(updates)?;
    let store_clone = store.clone();
    let summaries = tokio::task::spawn_blocking(move || {
        let all = store_clone.list()?;
        let mut out = Vec::new();
        for digest in imported_digests {
            if let Some(summary) = all.iter().find(|item| item.id == digest) {
                out.push(summary.clone());
            }
        }
        Ok::<Vec<ContainerImageSummary>, ContainerError>(out)
    })
    .await
    .map_err(|_| ContainerError::Runtime("image list task panicked".to_string()))??;

    Ok(summaries)
}

fn prepare_oci_layout(staging: &Path) -> ContainerResult<Vec<PreparedImportImage>> {
    let index_bytes = read_bounded_bytes(&staging.join("index.json"), MAX_IMPORT_METADATA_BYTES)?;
    let index: OciImageIndex = serde_json::from_slice(&index_bytes)
        .map_err(|e| ContainerError::Runtime(format!("invalid OCI index.json: {e}")))?;

    if index.manifests.len() > MAX_IMPORT_MANIFESTS {
        return Err(ContainerError::Unsupported(format!(
            "imported archive exceeds maximum manifest count ({MAX_IMPORT_MANIFESTS})"
        )));
    }

    let mut hash_cache: HashMap<PathBuf, (String, i64)> = HashMap::new();
    let mut metadata = MetadataBudget::default();
    metadata.charge(index_bytes.len())?;
    let mut total_layers = 0usize;
    let mut prepared = Vec::with_capacity(index.manifests.len());

    for entry in &index.manifests {
        let resolved_digest = resolve_oci_manifest_digest(staging, entry, &mut hash_cache)?;
        let ref_name = extract_ref_from_annotations(
            entry.annotations.as_ref(),
            &[entry.digest.as_str(), resolved_digest.as_str()],
        )?;
        let manifest_path = oci_blob_path(staging, &resolved_digest)?;
        verify_blob_digest_cached(&mut hash_cache, &manifest_path, &resolved_digest)?;

        let manifest_bytes = read_bounded_bytes(&manifest_path, MAX_IMPORT_METADATA_BYTES)?;
        metadata.charge(manifest_bytes.len())?;
        let manifest: OciImageManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ContainerError::Runtime(format!("invalid OCI manifest: {e}")))?;
        if manifest.schema_version != 2 {
            return Err(ContainerError::Unsupported(format!(
                "unsupported OCI manifest schemaVersion {}",
                manifest.schema_version
            )));
        }

        let config_path = oci_blob_path(staging, &manifest.config.digest)?;
        verify_blob_digest_cached(&mut hash_cache, &config_path, &manifest.config.digest)?;
        let config_json = metadata.config(&config_path, &manifest.config.digest)?;
        let config = ImageConfig::parse(&config_json)?;
        // Each prepared layer retains its own diff_id even for shared configs.
        if config
            .diff_ids
            .iter()
            .any(|id| !id.starts_with("sha256:") || parse_content_digest(id).is_none())
        {
            return Err(ContainerError::Unsupported("invalid archive layer diff_id".into()));
        }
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

        total_layers = total_layers.saturating_add(manifest.layers.len());
        if total_layers > MAX_IMPORT_TOTAL_LAYERS {
            return Err(ContainerError::Unsupported(format!(
                "imported archive exceeds maximum layer count ({MAX_IMPORT_TOTAL_LAYERS})"
            )));
        }

        let mut layers = Vec::with_capacity(manifest.layers.len());
        for (layer, diff_id) in manifest.layers.iter().zip(config.diff_ids.iter()) {
            let blob_path = oci_blob_path(staging, &layer.digest)?;
            verify_blob_digest_cached(&mut hash_cache, &blob_path, &layer.digest)?;
            let compression = Compression::from_media_type(&layer.media_type)
                .or_else(|_| detect_compression(&blob_path))?;
            layers.push((layer.digest.clone(), blob_path, compression, diff_id.clone()));
        }

        prepared.push(PreparedImportImage {
            manifest_digest: resolved_digest,
            manifest,
            config_json,
            layers,
            references: ref_name.into_iter().collect(),
        });
    }
    Ok(prepared)
}

fn resolve_oci_manifest_digest(
    staging: &Path,
    entry: &oci_client::manifest::ImageIndexEntry,
    hash_cache: &mut HashMap<PathBuf, (String, i64)>,
) -> ContainerResult<String> {
    if entry.media_type != OCI_IMAGE_INDEX_MEDIA_TYPE
        && entry.media_type != IMAGE_MANIFEST_LIST_MEDIA_TYPE
    {
        return Ok(entry.digest.clone());
    }

    let nested_path = oci_blob_path(staging, &entry.digest)?;
    verify_blob_digest_cached(hash_cache, &nested_path, &entry.digest)?;
    let nested: OciImageIndex =
        serde_json::from_slice(&read_bounded_bytes(&nested_path, MAX_IMPORT_METADATA_BYTES)?)
            .map_err(|e| ContainerError::Runtime(format!("invalid nested OCI index: {e}")))?;

    let target_arch = current_oci_arch();
    if nested.manifests.is_empty() {
        return Err(ContainerError::Runtime("empty nested OCI image index".to_string()));
    }
    let chosen = nested
        .manifests
        .iter()
        .find(|m| {
            m.platform.as_ref().is_some_and(|p| {
                p.os.to_string().eq_ignore_ascii_case("linux")
                    && p.architecture.to_string().eq_ignore_ascii_case(target_arch)
            })
        })
        .ok_or_else(|| {
            ContainerError::Unsupported(format!(
                "no compatible linux/{target_arch} image found in multi-platform OCI index"
            ))
        })?;

    Ok(chosen.digest.clone())
}

fn prepare_docker_save(staging: &Path) -> ContainerResult<Vec<PreparedImportImage>> {
    let raw = read_bounded_bytes(&staging.join("manifest.json"), MAX_IMPORT_METADATA_BYTES)?;
    let entries: Vec<DockerSaveManifestEntry> = serde_json::from_slice(&raw)
        .map_err(|e| ContainerError::Runtime(format!("invalid docker-save manifest.json: {e}")))?;

    if entries.len() > MAX_IMPORT_MANIFESTS {
        return Err(ContainerError::Unsupported(format!(
            "imported archive exceeds maximum manifest count ({MAX_IMPORT_MANIFESTS})"
        )));
    }

    let mut hash_cache: HashMap<PathBuf, (String, i64)> = HashMap::new();
    let mut metadata = MetadataBudget::default();
    metadata.charge(raw.len())?;
    let mut total_layers = 0usize;
    let mut total_references = 0usize;
    let mut prepared = Vec::with_capacity(entries.len());

    for entry in entries {
        let config_path = resolve_inside(staging, &entry.config)?;
        let (config_digest, config_size) = sha256_file_cached(&mut hash_cache, &config_path)?;
        let config_json = metadata.config(&config_path, &config_digest)?;
        let config = ImageConfig::parse(&config_json)?;
        // Each prepared layer retains its own diff_id even for shared configs.
        if config
            .diff_ids
            .iter()
            .any(|id| !id.starts_with("sha256:") || parse_content_digest(id).is_none())
        {
            return Err(ContainerError::Unsupported("invalid archive layer diff_id".into()));
        }
        if !config.os.is_empty() && !config.os.eq_ignore_ascii_case("linux") {
            return Err(ContainerError::Unsupported(format!(
                "unsupported image OS '{}' (only linux is supported)",
                config.os
            )));
        }
        if config.diff_ids.len() != entry.layers.len() {
            return Err(ContainerError::Runtime(format!(
                "docker-save entry has {} layers but image config has {} diff_ids",
                entry.layers.len(),
                config.diff_ids.len()
            )));
        }

        total_layers = total_layers.saturating_add(entry.layers.len());
        if total_layers > MAX_IMPORT_TOTAL_LAYERS {
            return Err(ContainerError::Unsupported(format!(
                "imported archive exceeds maximum layer count ({MAX_IMPORT_TOTAL_LAYERS})"
            )));
        }

        let mut layer_descriptors = Vec::with_capacity(entry.layers.len());
        let mut layers = Vec::with_capacity(entry.layers.len());
        for (layer_rel, diff_id) in entry.layers.iter().zip(config.diff_ids.iter()) {
            let blob_path = resolve_inside(staging, layer_rel)?;
            let compression = detect_compression(&blob_path)?;
            let (layer_digest, layer_size) = sha256_file_cached(&mut hash_cache, &blob_path)?;
            layers.push((layer_digest.clone(), blob_path, compression, diff_id.clone()));

            let media_type = match compression {
                Compression::None => IMAGE_LAYER_MEDIA_TYPE,
                Compression::Gzip => IMAGE_LAYER_GZIP_MEDIA_TYPE,
                Compression::Zstd => LAYER_ZSTD_MEDIA_TYPE,
            };
            layer_descriptors.push(OciDescriptor {
                media_type: media_type.to_string(),
                digest: layer_digest,
                size: layer_size,
                urls: None,
                annotations: None,
                ..Default::default()
            });
        }

        // Suppress unused-import warning if docker gzip media type isn't needed directly.
        let _ = IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE;

        let manifest = OciImageManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MEDIA_TYPE.to_string()),
            config: OciDescriptor {
                media_type: IMAGE_CONFIG_MEDIA_TYPE.to_string(),
                digest: config_digest,
                size: config_size,
                urls: None,
                annotations: None,
                ..Default::default()
            },
            layers: layer_descriptors,
            subject: None,
            artifact_type: None,
            annotations: None,
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        metadata.charge(manifest_bytes.len())?;
        let manifest_digest = sha256_bytes(&manifest_bytes);

        let mut references = Vec::new();
        let mut seen_entry_refs = HashSet::new();
        if let Some(tags) = entry.repo_tags {
            total_references = total_references.saturating_add(tags.len());
            if total_references > MAX_IMPORT_REFERENCES {
                return Err(ContainerError::Unsupported(format!(
                    "imported archive exceeds maximum tag count ({MAX_IMPORT_REFERENCES})"
                )));
            }
            for tag in tags {
                if let Some(normalized) = validate_import_alias(&tag, &[manifest_digest.as_str()])?
                    && seen_entry_refs.insert(normalized.clone())
                {
                    references.push(normalized);
                }
            }
        }

        prepared.push(PreparedImportImage {
            manifest_digest,
            manifest,
            config_json,
            layers,
            references,
        });
    }

    Ok(prepared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_archive_paths_and_deferred_links() {
        assert!(check_archive_path(Path::new(&"x".repeat(4097))).is_err());
        assert!(check_archive_path(Path::new(&"d/".repeat(129))).is_err());
        let mut bytes = 8;
        charge_link(&mut bytes, Path::new("abcd"), Path::new("efgh")).unwrap();
        assert!(charge_link(&mut bytes, Path::new("a"), Path::new("b")).is_err());
    }

    #[test]
    fn configs_share_storage_and_budget() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(temp.path(), "{}").unwrap();
        let mut budget = MetadataBudget::default();
        let a = budget.config(temp.path(), "digest").unwrap();
        assert!(Arc::ptr_eq(&a, &budget.config(temp.path(), "digest").unwrap()));
        assert_eq!(budget.used, 2);
        assert!(budget.charge(64 * 1024 * 1024).is_err());
    }

    #[test]
    fn tar_extension_limit_rejects_oversized_pax_and_gnu_headers() {
        for flag in *b"LKxgS" {
            for field in [b"4000001\0junk", b"\t4000001  \0x"] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_path("extension").unwrap();
                hdr.set_entry_type(tar::EntryType::new(flag));
                hdr.as_mut_bytes()[124..136].copy_from_slice(field);
                hdr.set_cksum();
                let size = hdr.entry_size().unwrap();
                assert!(size > MAX_TAR_EXTENSION_BYTES);
                let mut bytes = hdr.as_bytes().to_vec();
                bytes.resize(512 + size.div_ceil(512) as usize * 512 + 1024, 0);
                let mut archive = tar::Archive::new(TarExtensionLimitReader::new(bytes.as_slice()));
                let err = archive.entries().unwrap().next().unwrap().err().unwrap();
                assert!(
                    err.to_string().contains(if flag == b'S' { "sparse" } else { "exceeds" }),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn tar_extension_limit_tracks_pax_size_overrides() {
        // Construct: PAX header (`size=1024`) + regular entry claiming header size 0
        // with 1024 bytes of data + oversized GNU LongName header right after it.
        let mut stream = Vec::new();

        let pax_rec = b"13 size=1024\n";
        let mut pax_hdr = *tar::Header::new_ustar().as_bytes();
        pax_hdr[156] = b'x';
        pax_hdr[124..136].copy_from_slice(format!("{:011o}\0", pax_rec.len()).as_bytes());
        let mut checked = tar::Header::new_ustar();
        checked.as_mut_bytes().copy_from_slice(&pax_hdr);
        checked.set_cksum();
        stream.extend_from_slice(checked.as_bytes());
        let mut pax_block = [0u8; 512];
        pax_block[..pax_rec.len()].copy_from_slice(pax_rec);
        stream.extend_from_slice(&pax_block);

        // Regular entry with ustar size 0 (overridden by PAX size=1024).
        let mut reg_hdr = *tar::Header::new_ustar().as_bytes();
        reg_hdr[156] = b'0';
        reg_hdr[124..136].copy_from_slice(b"00000000000\0");
        let mut checked = tar::Header::new_ustar();
        checked.as_mut_bytes().copy_from_slice(&reg_hdr);
        checked.set_cksum();
        stream.extend_from_slice(checked.as_bytes());
        stream.extend_from_slice(&[b'X'; 1024]);

        // Subsequent oversized PAX header must still be caught at the exact header boundary.
        let mut bad_hdr = *tar::Header::new_ustar().as_bytes();
        bad_hdr[156] = b'x';
        bad_hdr[124..136].copy_from_slice(format!("{:011o}\0", 10 * 1024 * 1024).as_bytes());
        let mut checked = tar::Header::new_ustar();
        checked.as_mut_bytes().copy_from_slice(&bad_hdr);
        checked.set_cksum();
        stream.extend_from_slice(checked.as_bytes());

        let mut reader = TarExtensionLimitReader::new(std::io::Cursor::new(stream));
        let mut sink = Vec::new();
        let err =
            reader.read_to_end(&mut sink).expect_err("oversized header after PAX entry must fail");
        assert!(err.to_string().contains("tar extension header exceeds"));

        assert!(parse_pax_size_override(b"6 bad\n13 size=1024\n").is_err());
        assert!(parse_pax_size_override(b"12 size=bad\n13 size=1024\n").is_err());
        assert_eq!(parse_pax_size_override(b"13 size=1024\n13 size=2048\n").unwrap(), Some(1024));
    }

    #[test]
    fn import_alias_rejects_mismatched_immutable_digest() {
        let real = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let fake = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        assert!(validate_import_alias(&format!("alpine@{real}"), &[real]).unwrap().is_some());
        assert!(validate_import_alias(&format!("alpine@{fake}"), &[real]).is_err());
        assert_eq!(
            validate_import_alias("alpine:3.20", &[real]).unwrap().as_deref(),
            Some("docker.io/library/alpine:3.20")
        );
    }
}
