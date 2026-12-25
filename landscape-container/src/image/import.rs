//! Offline OCI Image Layout and Docker `docker save` tar archive import.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};

use landscape_common::system::container::ContainerImageSummary;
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
/// Maximum number of entries in the outer tar archive.
const MAX_IMPORT_ARCHIVE_ENTRIES: usize = 50_000;
const LAYER_ZSTD_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+zstd";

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

fn sanitize_rel_path(path: &Path) -> ContainerResult<PathBuf> {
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
    std::fs::create_dir_all(staging)?;
    let compression = detect_compression(archive_path)?;
    let file = BufReader::new(std::fs::File::open(archive_path)?);
    let reader: Box<dyn Read> = match compression {
        Compression::None => Box::new(file),
        Compression::Gzip => Box::new(flate2::read::MultiGzDecoder::new(file)),
        Compression::Zstd => Box::new(zstd::stream::read::Decoder::new(file)?),
    };

    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(false);
    archive.set_preserve_ownerships(false);
    archive.set_unpack_xattrs(false);

    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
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
                    let resolved_rel = if entry_type == tar::EntryType::Link {
                        sanitize_rel_path(&link_name)?
                    } else {
                        let base = rel.parent().unwrap_or_else(|| Path::new(""));
                        normalize_relative_join(base, &link_name)?
                    };
                    deferred_links.push((dest, staging.join(resolved_rel)));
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

fn verify_blob_digest(path: &Path, expected: &str) -> ContainerResult<()> {
    if !expected.starts_with("sha256:") {
        return Err(ContainerError::Unsupported(format!(
            "unsupported digest algorithm in archive: {expected}"
        )));
    }
    let (actual, _) = sha256_file(path)?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(ContainerError::Runtime(format!(
            "archive blob digest mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

fn extract_ref_from_annotations(annotations: Option<&BTreeMap<String, String>>) -> Option<String> {
    let map = annotations?;
    let raw = map
        .get("io.containerd.image.name")
        .or_else(|| map.get("org.opencontainers.image.ref.name"))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Validate as a proper reference; bare tag names without repo (e.g. `latest`)
    // are skipped rather than creating bogus `docker.io/library/latest:latest` refs
    // unless they look like an image name with a tag or slash.
    if !trimmed.contains(':') && !trimmed.contains('/') {
        return None;
    }
    validate_image_reference(trimmed).ok()?;
    Some(normalise_reference(trimmed))
}

/// Import one or more images from an OCI Image Layout or Docker `docker save`
/// tar archive (plain, gzip, or zstd).
pub(super) async fn import_tar_archive(
    store: &ImageStore,
    archive_path: &Path,
) -> ContainerResult<Vec<ContainerImageSummary>> {
    store.ensure_xattr_supported()?;
    let _pull_guard = store.maintenance.read().await;
    store.ensure_store_dirs()?;

    let staging_dir = store.tmp_dir().join(format!("import-{}.tmp", unique_tmp_id()));
    let _staging_guard = TempPathGuard::dir(staging_dir.clone());

    let archive_owned = archive_path.to_path_buf();
    let staging_clone = staging_dir.clone();
    tokio::task::spawn_blocking(move || extract_outer_archive(&archive_owned, &staging_clone))
        .await
        .map_err(|_| ContainerError::Runtime("archive extraction task panicked".to_string()))??;

    let is_oci =
        staging_dir.join("oci-layout").is_file() && staging_dir.join("index.json").is_file();
    let is_docker_save = staging_dir.join("manifest.json").is_file();

    let imported_digests = if is_oci {
        import_oci_layout(store, &staging_dir).await?
    } else if is_docker_save {
        import_docker_save(store, &staging_dir).await?
    } else {
        return Err(ContainerError::Unsupported(
            "unrecognized image archive: expected OCI layout (oci-layout + index.json) or Docker save (manifest.json)"
                .to_string(),
        ));
    };

    if imported_digests.is_empty() {
        return Err(ContainerError::Runtime("no images found in archive".to_string()));
    }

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

async fn import_oci_layout(store: &ImageStore, staging: &Path) -> ContainerResult<Vec<String>> {
    let index_bytes = std::fs::read(staging.join("index.json"))?;
    let index: OciImageIndex = serde_json::from_slice(&index_bytes)
        .map_err(|e| ContainerError::Runtime(format!("invalid OCI index.json: {e}")))?;

    let mut imported = Vec::new();
    for entry in &index.manifests {
        let ref_name = extract_ref_from_annotations(entry.annotations.as_ref());
        let resolved_digest = resolve_oci_manifest_digest(staging, entry)?;
        let manifest_path = oci_blob_path(staging, &resolved_digest)?;
        verify_blob_digest(&manifest_path, &resolved_digest)?;

        let manifest_bytes = std::fs::read(&manifest_path)?;
        let manifest: OciImageManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| ContainerError::Runtime(format!("invalid OCI manifest: {e}")))?;
        if manifest.schema_version != 2 {
            return Err(ContainerError::Unsupported(format!(
                "unsupported OCI manifest schemaVersion {}",
                manifest.schema_version
            )));
        }

        let config_path = oci_blob_path(staging, &manifest.config.digest)?;
        verify_blob_digest(&config_path, &manifest.config.digest)?;
        let config_json = std::fs::read_to_string(&config_path)?;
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

        for (layer, diff_id) in manifest.layers.iter().zip(config.diff_ids.iter()) {
            let blob_path = oci_blob_path(staging, &layer.digest)?;
            verify_blob_digest(&blob_path, &layer.digest)?;
            let compression = Compression::from_media_type(&layer.media_type)
                .or_else(|_| detect_compression(&blob_path))?;
            store.import_layer_blob(&layer.digest, &blob_path, compression, diff_id).await?;
        }

        store.publish_image_metadata(&resolved_digest, &manifest, &config_json)?;
        if let Some(reference) = ref_name {
            store.write_ref(&reference, &resolved_digest)?;
        }
        if !imported.contains(&resolved_digest) {
            imported.push(resolved_digest);
        }
    }
    Ok(imported)
}

fn resolve_oci_manifest_digest(
    staging: &Path,
    entry: &oci_client::manifest::ImageIndexEntry,
) -> ContainerResult<String> {
    if entry.media_type != OCI_IMAGE_INDEX_MEDIA_TYPE
        && entry.media_type != IMAGE_MANIFEST_LIST_MEDIA_TYPE
    {
        return Ok(entry.digest.clone());
    }

    let nested_path = oci_blob_path(staging, &entry.digest)?;
    verify_blob_digest(&nested_path, &entry.digest)?;
    let nested: OciImageIndex = serde_json::from_slice(&std::fs::read(&nested_path)?)
        .map_err(|e| ContainerError::Runtime(format!("invalid nested OCI index: {e}")))?;

    let target_arch = current_oci_arch();
    let chosen = nested
        .manifests
        .iter()
        .find(|m| {
            m.platform.as_ref().is_some_and(|p| {
                p.os.to_string().eq_ignore_ascii_case("linux")
                    && p.architecture.to_string().eq_ignore_ascii_case(target_arch)
            })
        })
        .or_else(|| {
            nested.manifests.iter().find(|m| {
                m.platform.as_ref().is_some_and(|p| p.os.to_string().eq_ignore_ascii_case("linux"))
            })
        })
        .or_else(|| nested.manifests.first())
        .ok_or_else(|| ContainerError::Runtime("empty nested OCI image index".to_string()))?;

    Ok(chosen.digest.clone())
}

async fn import_docker_save(store: &ImageStore, staging: &Path) -> ContainerResult<Vec<String>> {
    let raw = std::fs::read(staging.join("manifest.json"))?;
    let entries: Vec<DockerSaveManifestEntry> = serde_json::from_slice(&raw)
        .map_err(|e| ContainerError::Runtime(format!("invalid docker-save manifest.json: {e}")))?;

    let mut imported = Vec::new();
    for entry in entries {
        let config_path = resolve_inside(staging, &entry.config)?;
        let config_bytes = std::fs::read(&config_path)?;
        let config_json = String::from_utf8(config_bytes.clone())
            .map_err(|e| ContainerError::Runtime(format!("invalid UTF-8 image config: {e}")))?;
        let config = ImageConfig::parse(&config_json)?;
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

        let config_digest = sha256_bytes(&config_bytes);
        let config_size = i64::try_from(config_bytes.len())
            .map_err(|_| ContainerError::Unsupported("config exceeds i64 size".to_string()))?;

        let mut layer_descriptors = Vec::with_capacity(entry.layers.len());
        for (layer_rel, diff_id) in entry.layers.iter().zip(config.diff_ids.iter()) {
            let blob_path = resolve_inside(staging, layer_rel)?;
            let compression = detect_compression(&blob_path)?;
            let (layer_digest, layer_size) = sha256_file(&blob_path)?;
            store.import_layer_blob(&layer_digest, &blob_path, compression, diff_id).await?;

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
        let manifest_digest = sha256_bytes(&manifest_bytes);

        store.publish_image_metadata(&manifest_digest, &manifest, &config_json)?;

        if let Some(tags) = entry.repo_tags {
            for tag in tags {
                let tag = tag.trim();
                if tag.is_empty() || tag == "<none>:<none>" {
                    continue;
                }
                if validate_image_reference(tag).is_ok() {
                    let normalized = normalise_reference(tag);
                    store.write_ref(&normalized, &manifest_digest)?;
                }
            }
        }

        if !imported.contains(&manifest_digest) {
            imported.push(manifest_digest);
        }
    }

    Ok(imported)
}
