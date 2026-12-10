pub mod config;
pub mod error;

pub use config::{
    DiffservMode, MAX_EGRESS_KBPS, MAX_MPU, OVERHEAD_MAX, OVERHEAD_MIN, WanLinkShaperConfig,
};
