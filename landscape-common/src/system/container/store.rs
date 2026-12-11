//! Persisted (database) models for the native container subsystem.
//!
//! These are the **desired state** rows. Runtime state (netns/veth/routes) is
//! derived by the reconciler and never persisted.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::database::repository::LandscapeDBStore;
use crate::system::container::{ContainerConfig, ContainerNetworkConfig, ContainerNetworkMode};
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

fn default_true() -> bool {
    true
}

/// A managed container bridge network.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ContainerNetwork {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_true")]
    pub enable: bool,
    pub bridge_name: String,
    pub gateway: String,
    pub prefix: u8,
    #[serde(default)]
    pub remark: String,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl ContainerNetwork {
    pub fn bridge_config(&self) -> ContainerNetworkConfig {
        ContainerNetworkConfig {
            name: self.name.clone(),
            bridge_name: self.bridge_name.clone(),
            gateway: self.gateway.clone(),
            prefix: self.prefix,
        }
    }
}

impl LandscapeDBStore<Uuid> for ContainerNetwork {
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

/// A managed container.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Container {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Container spec: name/image/args/env/mounts/security/restart/labels.
    pub config: ContainerConfig,
    #[serde(default)]
    pub network_mode: ContainerNetworkMode,
    /// Referenced bridge network id (only for `bridge` mode).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub network_id: Option<Uuid>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub ipv4: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub host_ipv4: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub mac: Option<String>,
    #[serde(default)]
    pub remark: String,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

impl LandscapeDBStore<Uuid> for Container {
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

crate::impl_trivial_validatable!(ContainerNetwork);
crate::impl_trivial_validatable!(Container);
