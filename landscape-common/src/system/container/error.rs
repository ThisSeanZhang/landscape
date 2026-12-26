//! HTTP/API-level errors for the native container subsystem.
//!
//! Runtime-level failures from `landscape-container` are mapped into these
//! variants by the service layer; only these carry API ids/status codes.

use crate::LdApiError;
use crate::database::ConfigId;

#[derive(Debug, thiserror::Error, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum ContainerApiError {
    #[error("container runtime is not available")]
    #[api_error(id = "container.runtime_unavailable", status = 503)]
    RuntimeUnavailable,

    #[error("platform is not supported")]
    #[api_error(id = "container.platform_unsupported", status = 400)]
    PlatformUnsupported,

    #[error("invalid container configuration")]
    #[api_error(id = "container.invalid_config", status = 400)]
    InvalidConfig,

    #[error("mount source '{path}' contains a symbolic link. Use a canonical host path{hint}")]
    #[api_error(id = "container.mount_source_symlink", status = 422)]
    MountSourceSymlink { path: String, hint: String },

    #[error("container not found")]
    #[api_error(id = "container.not_found", status = 404)]
    NotFound,

    #[error("create container failed")]
    #[api_error(id = "container.create_failed", status = 500)]
    CreateFailed,

    #[error("start container failed")]
    #[api_error(id = "container.start_failed", status = 500)]
    StartFailed,

    #[error("stop container failed")]
    #[api_error(id = "container.stop_failed", status = 500)]
    StopFailed,

    #[error("remove container failed")]
    #[api_error(id = "container.remove_failed", status = 500)]
    RemoveFailed,

    #[error("list containers failed")]
    #[api_error(id = "container.list_failed", status = 500)]
    ListFailed,

    #[error("pull image failed")]
    #[api_error(id = "container.image_pull_failed", status = 500)]
    PullImageFailed,

    #[error("too many concurrent image pull tasks, try again later")]
    #[api_error(id = "container.too_many_tasks", status = 429)]
    TooManyTasks,

    #[error("image pull task not found")]
    #[api_error(id = "container.image_task_not_found", status = 404)]
    ImageTaskNotFound,

    #[error("import image failed")]
    #[api_error(id = "container.image_import_failed", status = 400)]
    ImportImageFailed,

    #[error("image not found")]
    #[api_error(id = "container.image_not_found", status = 404)]
    ImageNotFound,

    #[error("image is still referenced by containers")]
    #[api_error(id = "container.image_in_use", status = 409)]
    ImageInUse,

    #[error("list images failed")]
    #[api_error(id = "container.image_list_failed", status = 500)]
    ListImagesFailed,

    #[error("delete image failed")]
    #[api_error(id = "container.image_delete_failed", status = 500)]
    DeleteImageFailed,

    #[error("list networks failed")]
    #[api_error(id = "container.network_list_failed", status = 500)]
    ListNetworksFailed,

    #[error("container network operation failed")]
    #[api_error(id = "container.network_failed", status = 500)]
    NetworkFailed,

    #[error("container network is still referenced by containers")]
    #[api_error(id = "container.network_in_use", status = 409)]
    NetworkInUse,

    #[error("container network '{0}' not found")]
    #[api_error(id = "container.network_not_found", status = 404)]
    NetworkNotFound(ConfigId),

    #[error("bridge network mode requires a network id")]
    #[api_error(id = "container.network_id_required", status = 422)]
    NetworkIdRequired,

    #[error("network id is only allowed in bridge network mode")]
    #[api_error(id = "container.network_id_not_allowed", status = 422)]
    NetworkIdNotAllowed,

    #[error("container name '{0}' already exists")]
    #[api_error(id = "container.name_already_exists", status = 409)]
    NameAlreadyExists(String),

    #[error("container network name '{0}' already exists")]
    #[api_error(id = "container.network_name_already_exists", status = 409)]
    NetworkNameAlreadyExists(String),

    #[error("container bridge '{0}' is already in use")]
    #[api_error(id = "container.bridge_name_already_exists", status = 409)]
    BridgeNameAlreadyExists(String),

    #[error("container file or directory not found")]
    #[api_error(id = "container.file_not_found", status = 404)]
    FileNotFound,

    #[error("cannot access container file")]
    #[api_error(id = "container.file_access_failed", status = 400)]
    FileAccessFailed,

    #[error("container registry '{0}' not found")]
    #[api_error(id = "container.registry_not_found", status = 404)]
    RegistryNotFound(ConfigId),

    #[error("container registry name '{0}' already exists")]
    #[api_error(id = "container.registry_name_already_exists", status = 409)]
    RegistryNameAlreadyExists(String),

    #[error("container registry operation failed")]
    #[api_error(id = "container.registry_failed", status = 500)]
    RegistryFailed,
}
