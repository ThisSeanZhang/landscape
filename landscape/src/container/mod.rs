//! Native container runtime service.
//!
//! Owns the content-addressed image store and the in-flight image pull task
//! manager. Higher layers (webserver) call into this service for image
//! list/pull/delete; container configuration persistence lives in
//! `landscape-common`.

use std::collections::HashSet;
use std::path::PathBuf;

use landscape_common::database::store::ConfigStore;
use landscape_common::system::container::{
    ContainerImageSummary, LANDSCAPE_CONTAINER_DIR_NAME, error::ContainerApiError,
};
use landscape_container::image::ImageStore;
use landscape_database::container::repository::ContainerRepository;

pub mod image;

use image::ContainerImagePullManager;

#[derive(Clone)]
pub struct LandscapeContainerService {
    image_store: ImageStore,
    /// Desired-state container configs, used to reject deleting an image that a
    /// configured container still references.
    container_store: ContainerRepository,
    pub pull_manager: ContainerImagePullManager,
}

impl LandscapeContainerService {
    pub fn new(home_path: PathBuf, container_store: ContainerRepository) -> Self {
        Self {
            image_store: ImageStore::new(home_path.join(LANDSCAPE_CONTAINER_DIR_NAME)),
            container_store,
            pull_manager: ContainerImagePullManager::new(),
        }
    }

    pub fn image_store(&self) -> &ImageStore {
        &self.image_store
    }

    pub fn list_images(&self) -> Result<Vec<ContainerImageSummary>, ContainerApiError> {
        self.image_store.list().map_err(|error| {
            tracing::error!("failed to list container images: {error}");
            ContainerApiError::ListImagesFailed
        })
    }

    /// Remove an image by tag/reference **or** manifest ID.
    ///
    /// Both inputs are resolved through the store's validated reference/digest
    /// lookup before touching the filesystem, so a raw API string can never
    /// become a path component. Deleting an image that is still referenced by a
    /// configured container is rejected with [`ContainerApiError::ImageInUse`].
    pub async fn remove_image(&self, reference_or_id: &str) -> Result<(), ContainerApiError> {
        let digest = self
            .image_store
            .digest_for_reference(reference_or_id)
            .ok_or(ContainerApiError::ImageNotFound)?;

        if self.image_is_referenced(&digest).await? {
            return Err(ContainerApiError::ImageInUse);
        }

        self.image_store.remove(&digest).await.map_err(|error| {
            tracing::error!("failed to remove container image {digest}: {error}");
            ContainerApiError::DeleteImageFailed
        })
    }

    /// Explicit image GC. Never runs implicitly from [`Self::remove_image`].
    ///
    /// `all_unused = false` only removes orphaned images with no ref tag;
    /// `true` also removes tagged images that no configured container uses.
    /// Images referenced by container configs are always kept. Shared layers
    /// are not touched.
    pub async fn gc_images(&self, all_unused: bool) -> Result<usize, ContainerApiError> {
        let containers = self.container_store.list().await.map_err(|error| {
            tracing::error!("failed to list container configs before image gc: {error}");
            ContainerApiError::ListFailed
        })?;

        let mut keep = HashSet::new();
        for container in containers {
            if let Some(digest) = self.image_store.digest_for_reference(&container.config.image) {
                keep.insert(digest);
            }
        }

        self.image_store.gc(&keep, all_unused).await.map_err(|error| {
            tracing::error!("container image gc failed: {error}");
            ContainerApiError::DeleteImageFailed
        })
    }

    async fn image_is_referenced(&self, manifest_digest: &str) -> Result<bool, ContainerApiError> {
        let containers = self.container_store.list().await.map_err(|error| {
            tracing::error!("failed to list container configs before image delete: {error}");
            ContainerApiError::ListFailed
        })?;

        Ok(containers.iter().any(|container| {
            self.image_store.digest_for_reference(&container.config.image).as_deref()
                == Some(manifest_digest)
        }))
    }
}
