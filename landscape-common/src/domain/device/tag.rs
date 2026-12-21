use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::EnrolledDeviceConfigError;
use crate::database::{
    ServiceConfigError, repository::LandscapeDBStore, validator::ValidatableConfig,
};
use crate::utils::{id::gen_database_uuid, time::get_f64_timestamp};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceTag {
    pub id: Uuid,
    pub name: String,
    pub color: String,
    pub update_at: f64,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreateDeviceTag {
    pub name: String,
    pub color: String,
}

impl DeviceTag {
    pub fn new(name: String, color: String) -> Self {
        Self {
            id: gen_database_uuid(),
            name,
            color,
            update_at: get_f64_timestamp(),
        }
    }

    pub fn name_key(&self) -> String {
        self.name.trim().to_lowercase()
    }
}

impl LandscapeDBStore<Uuid> for DeviceTag {
    fn get_id(&self) -> Uuid {
        self.id
    }
    fn get_update_at(&self) -> f64 {
        self.update_at
    }
    fn set_update_at(&mut self, ts: f64) {
        self.update_at = ts;
    }
}

impl ValidatableConfig for DeviceTag {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.name.trim().is_empty() {
            return Err(EnrolledDeviceConfigError::EmptyTagName.into());
        }
        if !self
            .color
            .strip_prefix('#')
            .is_some_and(|hex| hex.len() == 6 && hex.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(EnrolledDeviceConfigError::InvalidTagColor.into());
        }
        Ok(())
    }
}
