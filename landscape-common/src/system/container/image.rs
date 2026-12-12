//! Container image API types (pull requests, tasks and websocket events).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A locally stored image.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerImageSummary {
    /// Manifest digest, e.g. `sha256:...`.
    pub id: String,
    /// References (tags) currently pointing at this image.
    #[serde(default)]
    pub references: Vec<String>,
}

/// Request to pull an image from a registry.
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerImagePullReq {
    pub image_name: String,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true, nullable = true))]
    pub tag: Option<String>,
}

/// One in-flight/last image pull task.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerImageTask {
    pub id: Uuid,
    pub image_name: String,
    pub complete: bool,
    /// Manifest digest, populated once the manifest has been resolved.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub digest: Option<String>,
    /// Populated when the pull finished with an error.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub error: Option<String>,
    pub layers: HashMap<String, ContainerImageTaskItem>,
}

/// Per-layer progress of an image pull.
#[derive(Default, Clone, Serialize, Deserialize, Debug)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerImageTaskItem {
    pub id: String,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub current: Option<i64>,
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
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub current: Option<i64>,
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub total: Option<i64>,
    /// True on the terminal event for this task.
    #[serde(default)]
    pub complete: bool,
    /// Populated on the terminal event when the pull failed.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub error: Option<String>,
}
