use landscape_macro::LdApiError;

use crate::database::ConfigId;

/// Pure WAN-link shaper configuration/validation error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum WanShaperConfigError {
    #[error("WAN link shaper '{0}' not found")]
    #[api_error(id = "wan_shaper.not_found", status = 404)]
    NotFound(ConfigId),

    #[error("Referenced WAN link '{link_id}' does not exist")]
    #[api_error(id = "wan_shaper.unknown_reference", status = 422)]
    UnknownReference { link_id: ConfigId },

    #[error("WAN link '{link_id}' already has a shaper configured")]
    #[api_error(id = "wan_shaper.duplicate_link", status = 422)]
    DuplicateLink { link_id: ConfigId },

    #[error("egress_kbps ({value}) must be between 1 and {max} when enabled")]
    #[api_error(id = "wan_shaper.invalid_egress_kbps", status = 422)]
    InvalidEgressKbps { value: u32, max: u32 },

    #[error("overhead ({value}) must be within -32768..=32767")]
    #[api_error(id = "wan_shaper.invalid_overhead", status = 422)]
    InvalidOverhead { value: i32 },

    #[error("mpu ({value}) must be at most 1500")]
    #[api_error(id = "wan_shaper.invalid_mpu", status = 422)]
    InvalidMpu { value: u16 },
}
