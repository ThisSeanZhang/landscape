//! Shared, serializable types for the native container subsystem.
//!
//! This module describes the persisted container/network configuration.
//! Keeping these types here lets the HTTP layer, config store and database
//! consume them without pulling in runtime dependencies.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

pub mod error;
pub mod files;
pub mod flow_edge;
pub mod image;
pub mod network;
pub mod registry;
pub mod store;

pub use error::ContainerApiError;
pub use files::{
    ContainerFileEntry, ContainerFileKind, ContainerFileListResp, ContainerFileOrigin,
    ContainerFilePreviewKind, ContainerFilePreviewResp,
};
pub use flow_edge::{ContainerFlowEdgeConfig, ContainerFlowEdgeMode};
pub use image::{
    ContainerImageContainerRef, ContainerImageEvent, ContainerImagePullReq, ContainerImageSummary,
    ContainerImageTask, ContainerImageTaskItem, ContainerRegistryAuth,
};
pub use network::{ContainerNetworkConfig, ContainerNetworkMode};
pub use registry::{
    ContainerRegistry, ContainerRegistryKind, ContainerRegistryRoute, parse_registry_endpoint,
    validate_proxy_url, validate_registry_host,
};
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
    /// Create the host source directory automatically if it does not exist.
    #[serde(default)]
    pub create_source: bool,
}

/// An in-memory tmpfs mount inside the container (useful with `readonly_rootfs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TmpfsMountSpec {
    pub target: String,
    /// Optional size limit in bytes (e.g. `67108864` for 64 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub size_bytes: Option<u64>,
    /// Optional octal permission mode (e.g. `"1777"` or `"0755"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub mode: Option<String>,
    /// Mount with `noexec`.
    #[serde(default)]
    pub noexec: bool,
}

fn default_true() -> bool {
    true
}

/// Default per-container PIDs limit to guard routers against fork bombs.
pub const DEFAULT_PIDS_LIMIT: i64 = 512;

fn default_pids_limit() -> Option<i64> {
    Some(DEFAULT_PIDS_LIMIT)
}

/// Per-container cgroup v2 resource limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerResources {
    /// Hard memory limit in bytes (`memory.max`). `None` leaves memory uncapped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub memory_limit_bytes: Option<u64>,

    /// Total memory + swap limit in bytes. Must be `>= memory_limit_bytes` when both are set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub memory_swap_bytes: Option<u64>,

    /// CPU quota in millicores (1000 = 1 full CPU core, mapped to `cpu.max`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub cpu_quota_millicores: Option<u32>,

    /// Maximum number of processes/threads (`pids.max`). Defaults to 512.
    #[serde(default = "default_pids_limit")]
    pub pids_limit: Option<i64>,
}

impl Default for ContainerResources {
    fn default() -> Self {
        Self {
            memory_limit_bytes: None,
            memory_swap_bytes: None,
            cpu_quota_millicores: None,
            pids_limit: default_pids_limit(),
        }
    }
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
    pub entrypoint: Option<Vec<String>>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    /// Optional custom tmpfs mounts (e.g. `/tmp`, `/run`).
    #[serde(default)]
    pub tmpfs: Vec<TmpfsMountSpec>,
    /// Custom container hostname (defaults to container `name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub hostname: Option<String>,
    /// Custom working directory inside the container (must be absolute; defaults to image `WorkingDir` or `/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub working_dir: Option<String>,
    /// Custom `/dev/shm` size in bytes (defaults to 64 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub shm_size_bytes: Option<u64>,
    /// Bind-mount host `/etc/localtime` read-only into the container when present.
    #[serde(default)]
    pub sync_timezone: bool,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub restart: RestartPolicy,
    #[serde(default)]
    pub security: ContainerSecurity,
    #[serde(default)]
    pub resources: ContainerResources,
    /// Max bytes per rotated log file (up to 3 files kept on disk). `None` uses
    /// the 5 MiB default; `Some(0)` disables capture (redirect stdout/stderr to
    /// `/dev/null`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub log_max_bytes: Option<u64>,
    /// Optional host-injected Flow egress TC configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub flow_edge: Option<ContainerFlowEdgeConfig>,
    /// Enable IPv6 RA/SLAAC support on the container's `eth0` interface
    /// (`accept_ra = 2`, `autoconf = 1`) so it can receive PD/ULA addresses
    /// from a host LANv6 service attached to the container bridge.
    #[serde(default)]
    pub enable_ipv6: bool,
}

/// Live lifecycle status of a managed native container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ContainerRunStatus {
    #[default]
    Stopped,
    Creating,
    Created,
    Running,
    Restarting,
    Paused,
}

/// Runtime state snapshot returned alongside persisted container configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerRuntimeState {
    pub status: ContainerRunStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub pid: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub created: Option<String>,
    /// Number of automatic supervisor restarts since the last manual start.
    #[serde(default)]
    pub restart_count: u32,
    /// Exit code from the most recent process exit, if observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub last_exit_code: Option<i32>,
    /// Most recent start/restart failure message, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub last_error: Option<String>,
    /// RFC 3339 timestamp of the next scheduled supervisor restart while `status == restarting`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub next_restart_at: Option<String>,
    /// True when the running container's configuration or image digest differs
    /// from the current persisted configuration / local image tag.
    #[serde(default)]
    pub needs_restart: bool,
    /// Manifest digest of the image currently running in this container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub running_image_digest: Option<String>,
}

#[cfg(test)]
#[test]
fn container_runtime_omits_absent_response_fields() {
    let value = serde_json::to_value(ContainerRuntimeState::default()).unwrap();
    assert!(value.get("last_exit_code").is_none());
    assert!(value.get("next_restart_at").is_none());
    assert!(value.get("pid").is_none());
}

/// Combined persisted configuration + live runtime state of a managed container.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerDetail {
    pub container: Container,
    pub runtime: ContainerRuntimeState,
}

/// Captured container stdout/stderr log payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerLogsResp {
    pub logs: String,
}

/// Live network state inspected from inside the container's network namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerInspectNetwork {
    /// Host-side veth interface name (e.g. `ldv-a1b2c3d4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub host_veth: Option<String>,
    /// Managed container bridge name when `network_mode == Bridge`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub bridge_name: Option<String>,
    /// Managed container network display name when `network_mode == Bridge`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub network_name: Option<String>,
    /// Live MAC address of `eth0` inside the container netns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub mac: Option<String>,
    /// Live IPv4 addresses (CIDR notation, e.g. `10.199.0.10/24`) on `eth0`.
    #[serde(default)]
    pub ipv4_addrs: Vec<String>,
    /// Live IPv6 addresses (CIDR notation, e.g. `fd00::1/64`) on `eth0`.
    #[serde(default)]
    pub ipv6_addrs: Vec<String>,
    /// Default IPv4 gateway inside the container netns, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub ipv4_gateway: Option<String>,
    /// Default IPv6 gateway inside the container netns, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub ipv6_gateway: Option<String>,
}

/// Live cgroup v2 resource usage snapshot of a running container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerInspectResources {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub memory_current_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub memory_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub pids_current: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub pids_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub cpu_usage_usec: Option<u64>,
}

/// Detailed live inspection snapshot of a managed native container.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerInspect {
    pub container: Container,
    pub runtime: ContainerRuntimeState,
    pub network: ContainerInspectNetwork,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub resources: Option<ContainerInspectResources>,
    pub flow_edge_active: bool,
    /// Disk usage of the container's persistent writable overlay (`upper/`) in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub upper_size_bytes: Option<u64>,
}
