//! Native container primitives for Landscape.
//!
//! This crate sits *below* the service layer and provides the full native
//! stack: the OCI image pipeline, OCI bundle assembly and the embedded
//! libcontainer (youki core) runtime backend. It is included as an optional
//! dependency by the `landscape` service.
//!
//! Images are pulled from a registry and stored as a global, content-addressed
//! set of per-layer directories so layers are shared between images instead of
//! being merged into one rootfs per image.
//!
//! Platform & format baseline:
//! - Images are OCI image spec / Docker schema2 only (including zstd layers);
//!   legacy Docker schema1 manifests are rejected.
//! - Deletions are encoded as overlayfs whiteouts so layers can be stacked by
//!   the runtime without being re-merged.

pub mod error;
mod rootfs;
pub mod user;

pub mod bundle;
pub mod files;
pub mod image;
pub mod network;
pub mod runtime;

pub use error::{ContainerError, ContainerResult};
pub use network::{AttachedNetwork, NetworkAttachment};
pub use runtime::{
    ContainerRuntime, ContainerRuntimePhase, ContainerRuntimeSnapshot, StartedContainer,
};
pub use user::UserIdentity;
