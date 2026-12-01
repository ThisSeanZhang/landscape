use landscape_macro::LdApiError;

#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum SelfMonitorConfigError {
    #[error("self-monitor retention_days must be at least one")]
    #[api_error(id = "self_monitor.invalid_retention", status = 422)]
    InvalidRetention,
}
