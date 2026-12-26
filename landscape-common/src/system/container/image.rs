//! Container image API types (pull requests, tasks, metadata and websocket events).

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A container that references a local image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerImageContainerRef {
    pub id: Uuid,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub display_name: Option<String>,
}

/// A locally stored image.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerImageSummary {
    /// Manifest digest, e.g. `sha256:...`.
    pub id: String,
    /// References (tags) currently pointing at this image.
    #[serde(default)]
    pub references: Vec<String>,
    /// Compressed image size in bytes (manifest config + layers).
    #[serde(default)]
    pub size_bytes: u64,
    /// Number of filesystem layers in the image manifest.
    #[serde(default)]
    pub layer_count: u32,
    /// Target CPU architecture (e.g. `amd64`, `arm64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub architecture: Option<String>,
    /// Target operating system (e.g. `linux`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub os: Option<String>,
    /// Image creation timestamp from the OCI config (RFC 3339), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub created: Option<String>,
    /// Containers currently referencing this image.
    #[serde(default)]
    pub used_by: Vec<ContainerImageContainerRef>,
}

/// Optional registry basic authentication credentials for a single pull request.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerRegistryAuth {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for ContainerRegistryAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContainerRegistryAuth")
            .field("username", &self.username)
            .field("password", &"******")
            .finish()
    }
}

/// Request to pull (or update) an image from a registry.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerImagePullReq {
    pub image_name: String,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true, nullable = true))]
    pub tag: Option<String>,
    /// Optional ID of a configured `ContainerRegistry` source to pull from.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub registry_id: Option<Uuid>,
    /// When true, bypass all configured mirrors and pull directly from upstream.
    #[serde(default)]
    pub direct: bool,
    /// Optional per-request basic auth credentials (never persisted; overrides saved source credentials).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub auth: Option<ContainerRegistryAuth>,
}

/// One in-flight/last image pull task.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerImageTask {
    pub id: Uuid,
    pub image_name: String,
    pub complete: bool,
    /// True when the task was cancelled before completion.
    #[serde(default)]
    pub cancelled: bool,
    /// Manifest digest, populated once the manifest has been resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub digest: Option<String>,
    /// Populated when the pull finished with an error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub error: Option<String>,
    pub layers: HashMap<String, ContainerImageTaskItem>,
}

/// Per-layer progress of an image pull.
#[derive(Default, Clone, Serialize, Deserialize, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerImageTaskItem {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub current: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub total: Option<i64>,
}

/// Progress event streamed over the task websocket.
#[derive(Clone, Serialize, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerImageEvent {
    pub task_id: Uuid,
    pub image_name: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub current: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub total: Option<i64>,
    /// True on the terminal event for this task.
    #[serde(default)]
    pub complete: bool,
    /// True on the terminal event when the task was cancelled.
    #[serde(default)]
    pub cancelled: bool,
    /// Populated on the terminal event when the pull failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::ContainerRegistryAuth;

    #[test]
    fn registry_auth_debug_redacts_password() {
        let auth = ContainerRegistryAuth {
            username: "alice".to_string(),
            password: "top-secret-password".to_string(),
        };
        let debug = format!("{auth:?}");
        assert!(debug.contains("alice"));
        assert!(!debug.contains("top-secret-password"));
        assert!(debug.contains("******"));
    }
}
