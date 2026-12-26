//! Image config parsing and the owned types exposed by the image module.

use std::collections::HashMap;
use std::path::PathBuf;

use serde::Deserialize;

use crate::error::{ContainerError, ContainerResult};

/// Compression of a layer blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip,
    Zstd,
}

impl Compression {
    pub(super) fn from_media_type(media_type: &str) -> ContainerResult<Self> {
        let mt = media_type.to_ascii_lowercase();
        if mt.ends_with("+zstd") || mt.ends_with(".tar.zstd") {
            Ok(Compression::Zstd)
        } else if mt.ends_with("+gzip") || mt.ends_with(".tar.gzip") {
            Ok(Compression::Gzip)
        } else if mt.ends_with(".tar") || mt.ends_with("+tar") {
            Ok(Compression::None)
        } else {
            Err(ContainerError::Unsupported(format!(
                "unsupported image layer mediaType: {media_type}"
            )))
        }
    }
}

/// The subset of the OCI image config that this crate needs to run an image.
///
/// This is intentionally an owned, stable type so the public API does not
/// expose `oci-client` (or `oci-spec`) internals.
#[derive(Debug, Clone, Default)]
pub struct ImageConfig {
    /// CPU architecture the image was built for, e.g. `amd64`.
    pub architecture: String,
    /// Operating system the image was built for, e.g. `linux`.
    pub os: String,
    /// Creation timestamp (RFC 3339) recorded in the OCI image config, if present.
    pub created: Option<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    /// `VAR=value` pairs, already in image order.
    pub env: Vec<String>,
    pub user: Option<String>,
    pub working_dir: Option<String>,
    pub labels: HashMap<String, String>,
    /// Uncompressed layer digests (`DiffIDs`), in OCI order.
    pub diff_ids: Vec<String>,
}

/// Raw shape of the image config JSON. Kept private; only `ImageConfig` is
/// part of the public surface.
#[derive(Debug, Default, Deserialize)]
struct RawImageConfig {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    config: Option<RawContainerConfig>,
    #[serde(default)]
    rootfs: RawRootFs,
}

#[derive(Debug, Default, Deserialize)]
struct RawRootFs {
    #[serde(default, rename = "type")]
    fs_type: String,
    #[serde(default)]
    diff_ids: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawContainerConfig {
    #[serde(default, alias = "user")]
    user: Option<String>,
    #[serde(default, alias = "env")]
    env: Option<Vec<String>>,
    #[serde(default, alias = "cmd")]
    cmd: Option<Vec<String>>,
    #[serde(default, alias = "entrypoint")]
    entrypoint: Option<Vec<String>>,
    #[serde(default, alias = "workingdir", alias = "working_dir")]
    working_dir: Option<String>,
    #[serde(default, alias = "labels")]
    labels: Option<HashMap<String, String>>,
}

impl ImageConfig {
    pub(super) fn parse(json: &str) -> ContainerResult<Self> {
        let raw: RawImageConfig = serde_json::from_str(json)
            .map_err(|e| ContainerError::Runtime(format!("invalid image config: {e}")))?;
        if !raw.rootfs.fs_type.is_empty() && raw.rootfs.fs_type != "layers" {
            return Err(ContainerError::Unsupported(format!(
                "unsupported image rootfs.type: {}",
                raw.rootfs.fs_type
            )));
        }
        let container = raw.config.unwrap_or_default();
        let created = raw.created.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        Ok(Self {
            architecture: raw.architecture,
            os: raw.os,
            created,
            entrypoint: container.entrypoint.unwrap_or_default(),
            cmd: container.cmd.unwrap_or_default(),
            env: container.env.unwrap_or_default(),
            user: container.user,
            working_dir: container.working_dir,
            labels: container.labels.unwrap_or_default(),
            diff_ids: raw.rootfs.diff_ids,
        })
    }
}

/// A fully pulled image: parsed config plus the ordered extracted layers.
#[derive(Debug, Clone)]
pub struct PulledImage {
    /// Normalised reference that was requested, e.g. `docker.io/library/busybox:latest`.
    pub reference: String,
    /// Content digest of the image manifest (`sha256:...`).
    pub manifest_digest: String,
    /// Parsed registry image config (entrypoint/cmd/env/user/...).
    pub config: ImageConfig,
    /// Extracted layer directories in OCI order, i.e. base first, top last.
    pub layers: Vec<PathBuf>,
}

impl PulledImage {
    pub fn entrypoint(&self) -> &[String] {
        &self.config.entrypoint
    }

    pub fn cmd(&self) -> &[String] {
        &self.config.cmd
    }

    pub fn env(&self) -> &[String] {
        &self.config.env
    }

    pub fn user(&self) -> Option<&str> {
        self.config.user.as_deref()
    }

    pub fn working_dir(&self) -> Option<&str> {
        self.config.working_dir.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::ImageConfig;

    #[test]
    fn parses_image_config_without_leaking_registry_types() {
        let json = r#"{
            "architecture": "amd64",
            "os": "linux",
            "created": "2026-01-02T03:04:05Z",
            "config": {
                "Entrypoint": ["/bin/sh"],
                "Cmd": ["-c", "echo hi"],
                "Env": ["PATH=/usr/bin"],
                "User": "1000:1000",
                "WorkingDir": "/work",
                "Labels": {"a": "b"}
            },
            "rootfs": {"type": "layers", "diff_ids": ["sha256:aaa"]}
        }"#;
        let config = ImageConfig::parse(json).unwrap();
        assert_eq!(config.architecture, "amd64");
        assert_eq!(config.os, "linux");
        assert_eq!(config.created.as_deref(), Some("2026-01-02T03:04:05Z"));
        assert_eq!(config.entrypoint, vec!["/bin/sh"]);
        assert_eq!(config.cmd, vec!["-c", "echo hi"]);
        assert_eq!(config.env, vec!["PATH=/usr/bin"]);
        assert_eq!(config.user.as_deref(), Some("1000:1000"));
        assert_eq!(config.working_dir.as_deref(), Some("/work"));
        assert_eq!(config.labels.get("a").map(String::as_str), Some("b"));
        assert_eq!(config.diff_ids, vec!["sha256:aaa"]);
    }

    #[test]
    fn parses_empty_image_config() {
        let config = ImageConfig::parse(r#"{"rootfs": {"diff_ids": []}}"#).unwrap();
        assert!(config.entrypoint.is_empty());
        assert!(config.cmd.is_empty());
        assert!(config.env.is_empty());
        assert!(config.user.is_none());
        assert!(config.labels.is_empty());
    }
}
