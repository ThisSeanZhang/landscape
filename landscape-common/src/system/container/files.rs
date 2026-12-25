//! Shared API types for read-only container filesystem browsing and preview.

use serde::{Deserialize, Serialize};

/// Type of a container filesystem entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ContainerFileKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// Layer or mount source that provided a filesystem entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ContainerFileOrigin {
    /// Read-only image layer.
    Image,
    /// Container persistent writable overlay (`upper/`).
    Upper,
    /// Configured host bind mount.
    Mount,
    /// Deleted entry recorded in the writable overlay (`changes_only` view).
    Whiteout,
}

/// One entry inside a container directory listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerFileEntry {
    pub name: String,
    /// Canonical container-absolute path (e.g. `/etc/hosts`).
    pub path: String,
    pub kind: ContainerFileKind,
    pub origin: ContainerFileOrigin,
    pub size: u64,
    /// Unix file permission bits (lower 12 bits, e.g. `0o755`).
    pub mode: u32,
    /// Last modification time (RFC 3339), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub modified_at: Option<String>,
    /// Raw symlink target when `kind == Symlink`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub symlink_target: Option<String>,
}

/// Directory listing response for a container path.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerFileListResp {
    /// Canonical container directory path (e.g. `/` or `/etc`).
    pub path: String,
    /// True when the listing was capped at the server maximum entry count.
    #[serde(default)]
    pub truncated: bool,
    pub entries: Vec<ContainerFileEntry>,
}

/// Content presentation mode for a container file preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ContainerFilePreviewKind {
    Text,
    Image,
    Binary,
}

/// Read-only preview payload for a regular file inside a container.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerFilePreviewResp {
    pub path: String,
    pub name: String,
    pub origin: ContainerFileOrigin,
    pub size: u64,
    pub mime: String,
    pub preview_kind: ContainerFilePreviewKind,
    /// True when the returned preview content was capped below the full file size.
    #[serde(default)]
    pub truncated: bool,
    /// UTF-8 text body when `preview_kind == Text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub text: Option<String>,
    /// Base64-encoded bytes when `preview_kind == Image`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub base64: Option<String>,
}
