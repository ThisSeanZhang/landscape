pub mod api;
pub mod config;
pub mod runtime;

pub use api::{
    GetDnsCacheConfigResponse, GetDohConfigResponse, UpdateDnsCacheConfigRequest,
    UpdateDohConfigRequest,
};
pub use config::{DnsCacheConfig, DnsConfig, DohConfig};
pub use runtime::{DnsCacheRuntimeConfig, DohRuntimeConfig};
