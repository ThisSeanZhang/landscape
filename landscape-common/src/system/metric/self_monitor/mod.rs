//! Router-process self-monitor shared types and configuration.

pub mod api;
pub mod config;
pub mod error;
pub mod memory;

pub use api::MemHistoryResponse;
pub use config::{
    GetSelfMonitorConfigResponse, LandscapeSelfMonitorConfig, SelfMonitorRuntimeConfig,
    UpdateSelfMonitorConfigRequest,
};
pub use error::SelfMonitorConfigError;
