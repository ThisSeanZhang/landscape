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

    pub async fn list_images(&self) -> Result<Vec<ContainerImageSummary>, ContainerApiError> {
        let store = self.image_store.clone();
        tokio::task::spawn_blocking(move || store.list())
            .await
            .map_err(|_| ContainerApiError::ListImagesFailed)?
            .map_err(|error| {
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
        let store = self.image_store.clone();
        let ref_owned = reference_or_id.to_string();
        let digest = tokio::task::spawn_blocking(move || store.digest_for_reference(&ref_owned))
            .await
            .map_err(|_| ContainerApiError::DeleteImageFailed)?
            .ok_or(ContainerApiError::ImageNotFound)?;

        enum RemoveErr {
            Api(ContainerApiError),
            Store(landscape_container::ContainerError),
        }
        impl From<landscape_container::ContainerError> for RemoveErr {
            fn from(err: landscape_container::ContainerError) -> Self {
                Self::Store(err)
            }
        }

        let this = self.clone();
        let result: Result<(), RemoveErr> = self
            .image_store
            .remove_if(&digest, |resolved_digest| {
                let resolved_digest = resolved_digest.to_string();
                async move {
                    if this.image_is_referenced(&resolved_digest).await.map_err(RemoveErr::Api)? {
                        return Err(RemoveErr::Api(ContainerApiError::ImageInUse));
                    }
                    Ok(true)
                }
            })
            .await;

        result.map_err(|err| match err {
            RemoveErr::Api(api) => api,
            RemoveErr::Store(error) => {
                tracing::error!("failed to remove container image {digest}: {error}");
                ContainerApiError::DeleteImageFailed
            }
        })
    }

    /// Explicit image GC. Never runs implicitly from [`Self::remove_image`].
    ///
    /// `all_unused = false` only removes orphaned images with no ref tag;
    /// `true` also removes tagged images that no configured container uses.
    /// Images referenced by container configs are always kept. Shared layers
    /// are not touched.
    pub async fn gc_images(&self, all_unused: bool) -> Result<usize, ContainerApiError> {
        enum GcErr {
            Api(ContainerApiError),
            Store(landscape_container::ContainerError),
        }
        impl From<landscape_container::ContainerError> for GcErr {
            fn from(err: landscape_container::ContainerError) -> Self {
                Self::Store(err)
            }
        }

        let this = self.clone();
        let result: Result<usize, GcErr> = self
            .image_store
            .gc_with_keep_resolver(all_unused, move || async move {
                let containers = this.container_store.list().await.map_err(|error| {
                    tracing::error!("failed to list container configs before image gc: {error}");
                    GcErr::Api(ContainerApiError::ListFailed)
                })?;

                let store = this.image_store.clone();
                let keep = tokio::task::spawn_blocking(move || {
                    let mut keep = HashSet::new();
                    for container in containers {
                        if let Some(digest) = store.digest_for_reference(&container.config.image) {
                            keep.insert(digest);
                        }
                    }
                    keep
                })
                .await
                .map_err(|_| GcErr::Api(ContainerApiError::DeleteImageFailed))?;

                Ok(keep)
            })
            .await;

        result.map_err(|err| match err {
            GcErr::Api(api) => api,
            GcErr::Store(error) => {
                tracing::error!("container image gc failed: {error}");
                ContainerApiError::DeleteImageFailed
            }
        })
    }

    async fn image_is_referenced(&self, manifest_digest: &str) -> Result<bool, ContainerApiError> {
        let containers = self.container_store.list().await.map_err(|error| {
            tracing::error!("failed to list container configs before image delete: {error}");
            ContainerApiError::ListFailed
        })?;

        let store = self.image_store.clone();
        let target = manifest_digest.to_string();
        tokio::task::spawn_blocking(move || {
            containers.iter().any(|container| {
                store.digest_for_reference(&container.config.image).as_deref()
                    == Some(target.as_str())
            })
        })
        .await
        .map_err(|_| ContainerApiError::ListFailed)
    }
}
