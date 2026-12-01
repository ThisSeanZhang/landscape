use landscape_macro::LdApiError;

/// Pure Wi-Fi service configuration validation error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum WifiConfigError {
    #[error("Wi-Fi config must not be empty when enabled")]
    #[api_error(id = "wifi.empty_config", status = 422)]
    EmptyConfig,

    #[error("Wi-Fi config length ({len}) exceeds {max}")]
    #[api_error(id = "wifi.config_too_long", status = 422)]
    ConfigTooLong { len: usize, max: usize },
}
