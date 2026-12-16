use landscape_macro::LdApiError;

#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum UiConfigError {
    #[error("Invalid dashboard layout: {reason}")]
    #[api_error(id = "dashboard.invalid_layout", status = 400)]
    InvalidDashboardLayout { reason: &'static str },
}
