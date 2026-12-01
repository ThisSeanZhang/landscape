use landscape_macro::LdApiError;

#[derive(Debug, thiserror::Error, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum PasswordChangeError {
    #[error("Administrator password is managed by the startup arguments or environment")]
    #[api_error(id = "auth.password_managed_externally", status = 409)]
    ManagedExternally,

    #[error("Current password is incorrect")]
    #[api_error(id = "auth.current_password_incorrect", status = 400)]
    CurrentPasswordIncorrect,

    #[error("New password does not meet complexity requirements")]
    #[api_error(id = "auth.password_too_weak", status = 400)]
    PasswordTooWeak,

    #[error("New password and confirm password do not match")]
    #[api_error(id = "auth.password_mismatch", status = 400)]
    PasswordMismatch,

    #[error("New password cannot be the same as current password")]
    #[api_error(id = "auth.password_same_as_old", status = 400)]
    SamePassword,
}
