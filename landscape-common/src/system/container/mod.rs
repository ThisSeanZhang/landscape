//! Shared, serializable types for the native container subsystem.
//!
//! This module describes the persisted container/network configuration.
//! Keeping these types here lets the HTTP layer, config store and database
//! consume them without pulling in runtime dependencies.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

pub mod error;
pub mod image;
pub mod network;
pub mod store;

pub use error::ContainerApiError;
pub use image::{
    ContainerImageEvent, ContainerImagePullReq, ContainerImageSummary, ContainerImageTask,
    ContainerImageTaskItem,
};
pub use network::{ContainerNetworkConfig, ContainerNetworkMode};
pub use store::{Container, ContainerNetwork};

/// Directory (under the Landscape home path) holding the native container
/// image store (`images/`, `layers/`, `refs/`, `tmp/`).
pub const LANDSCAPE_CONTAINER_DIR_NAME: &str = "container";

/// Restart behaviour of a managed container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum RestartPolicy {
    #[default]
    No,
    Always,
    OnFailure,
}

/// A bind mount injected into the container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MountSpec {
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub readonly: bool,
}

fn default_true() -> bool {
    true
}

/// Per-container security policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerSecurity {
    /// Explicit user to run as: a host user name, `uid`, or `uid:gid`.
    ///
    /// When unset, the image's non-root `User` is honoured, otherwise the
    /// dedicated `landscape-app` account is used (falling back to the numeric
    /// `65532:65532` if the installer has not created the account yet).
    #[serde(default)]
    pub run_as: Option<String>,

    /// Allow running as uid 0. Defaults to false (use `landscape-app`).
    #[serde(default)]
    pub run_as_root: bool,

    /// Mount the container root filesystem read-only.
    #[serde(default)]
    pub readonly_rootfs: bool,

    /// Prevent privilege escalation through setuid/setgid binaries.
    #[serde(default = "default_true")]
    pub no_new_privileges: bool,

    /// Extra capabilities added on top of the profile base set.
    #[serde(default)]
    pub cap_add: Vec<String>,

    /// Capabilities removed from the profile base set.
    #[serde(default)]
    pub cap_drop: Vec<String>,
}

impl Default for ContainerSecurity {
    fn default() -> Self {
        Self {
            run_as: None,
            run_as_root: false,
            readonly_rootfs: false,
            no_new_privileges: true,
            cap_add: Vec::new(),
            cap_drop: Vec::new(),
        }
    }
}

/// User-facing declaration of a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerConfig {
    pub name: String,
    /// OCI image reference, e.g. `docker.io/library/busybox:latest`.
    pub image: String,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub restart: RestartPolicy,
    #[serde(default)]
    pub security: ContainerSecurity,
    /// Max bytes of captured stdout/stderr to keep. `None` uses the 5 MiB
    /// default; `Some(0)` disables capture (inherit Landscape stdio).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub log_max_bytes: Option<u64>,
}
