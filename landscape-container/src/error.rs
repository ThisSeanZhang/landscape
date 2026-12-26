use thiserror::Error;

#[derive(Debug, Error)]
pub enum ContainerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("runtime error: {0}")]
    Runtime(String),

    #[error("unsupported: {0}")]
    Unsupported(String),

    #[error("mount source '{path}' contains a symbolic link. Use a canonical host path{hint}")]
    MountSourceSymlink { path: String, hint: String },

    #[error("user not found: {0}")]
    UserNotFound(String),

    #[error("transient registry layer fetch error: {0}")]
    LayerTransport(String),

    #[error("operation cancelled")]
    Cancelled,
}

pub type ContainerResult<T> = Result<T, ContainerError>;
