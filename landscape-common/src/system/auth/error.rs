use landscape_macro::LdApiError;

#[derive(Debug, thiserror::Error, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum AuthError {
    #[error("Missing Authorization header")]
    #[api_error(id = "auth.missing_header", status = 401)]
    MissingAuthorizationHeader,

    #[error("Invalid Authorization header format")]
    #[api_error(id = "auth.invalid_format", status = 401)]
    InvalidAuthorizationHeaderFormat,

    #[error("Invalid token")]
    #[api_error(id = "auth.invalid_token", status = 401)]
    InvalidToken,

    #[error("Unauthorized user")]
    #[api_error(id = "auth.unauthorized", status = 401)]
    UnauthorizedUser,

    #[error("Change your password before continuing")]
    #[api_error(id = "auth.password_change_required", status = 403)]
    PasswordChangeRequired,

    #[error("Invalid username or password")]
    #[api_error(id = "auth.invalid_credentials", status = 401)]
    InvalidUsernameOrPassword,

    #[error("User account is disabled")]
    #[api_error(id = "auth.user_disabled", status = 401)]
    UserDisabled,

    #[error("Too many login attempts, please try again later")]
    #[api_error(id = "auth.too_many_attempts", status = 429)]
    TooManyAttempts,

    #[error("Token creation failed")]
    #[api_error(id = "auth.token_creation_failed", status = 500)]
    JwtCreationFailed,

    #[error("Password hashing failed")]
    #[api_error(id = "auth.password_hash_failed", status = 500)]
    PasswordHashFailed,

    #[error("Authentication service temporarily unavailable")]
    #[api_error(id = "auth.service_unavailable", status = 503)]
    ServiceUnavailable,

    #[error("Initial administrator setup is not available")]
    #[api_error(id = "auth.init_not_available", status = 404)]
    InitNotAvailable,

    #[error("Invalid username")]
    #[api_error(id = "auth.invalid_username", status = 400)]
    InvalidUsername,

    #[error("Invalid display nickname")]
    #[api_error(id = "auth.invalid_nickname", status = 400)]
    InvalidNickname,

    #[error(transparent)]
    #[api_error(transparent)]
    Password(#[from] PasswordChangeError),
}

#[derive(Debug, thiserror::Error, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum PasswordChangeError {
    #[error("Sign in with temporary credentials to reset a local administrator password")]
    #[api_error(id = "auth.temporary_login_required", status = 403)]
    TemporaryLoginRequired,

    #[error("The temporary password is incorrect")]
    #[api_error(id = "auth.temporary_password_incorrect", status = 400)]
    TemporaryPasswordIncorrect,

    #[error("The selected local administrator is no longer available")]
    #[api_error(id = "auth.reset_target_unavailable", status = 409)]
    ResetTargetUnavailable,

    #[error("Administrator password is managed by the startup arguments or environment")]
    #[api_error(id = "auth.password_managed_externally", status = 409)]
    ManagedExternally,

    #[error("Current password is incorrect")]
    #[api_error(id = "auth.current_password_incorrect", status = 400)]
    CurrentPasswordIncorrect,

    #[error("New password does not meet complexity requirements")]
    #[api_error(id = "auth.password_too_weak", status = 400)]
    PasswordTooWeak,

    #[error("Password exceeds maximum length")]
    #[api_error(id = "auth.password_too_long", status = 400)]
    PasswordTooLong,

    #[error("New password and confirm password do not match")]
    #[api_error(id = "auth.password_mismatch", status = 400)]
    PasswordMismatch,

    #[error("New password cannot be the same as current password")]
    #[api_error(id = "auth.password_same_as_old", status = 400)]
    SamePassword,
}

#[derive(Debug, thiserror::Error, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum UserConfigError {
    #[error("Invalid username '{0}'")]
    #[api_error(id = "auth.invalid_username", status = 400)]
    InvalidUsername(String),

    #[error("Invalid display nickname")]
    #[api_error(id = "auth.invalid_nickname", status = 400)]
    InvalidNickname,

    #[error("Invalid password hash format")]
    #[api_error(id = "auth.invalid_password_hash", status = 400)]
    InvalidPasswordHash,

    #[error("Invalid token version")]
    #[api_error(id = "auth.invalid_token_version", status = 400)]
    InvalidTokenVersion,

    #[error("Username '{0}' already exists")]
    #[api_error(id = "auth.username_already_exists", status = 409)]
    UsernameAlreadyExists(String),

    #[error("Duplicate user ID '{0}'")]
    #[api_error(id = "auth.duplicate_user_id", status = 409)]
    DuplicateUserId(uuid::Uuid),

    #[error("Imported users must include at least one active super administrator")]
    #[api_error(id = "auth.no_active_super_admin", status = 400)]
    NoActiveSuperAdmin,
}

#[derive(Debug, thiserror::Error, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum SystemSettingError {
    #[error("Invalid system setting key '{0}'")]
    #[api_error(id = "system_setting.invalid_key", status = 400)]
    InvalidKey(String),

    #[error("Duplicate system setting key '{0}'")]
    #[api_error(id = "system_setting.duplicate_key", status = 409)]
    DuplicateKey(String),

    #[error("Invalid version for system setting '{0}'")]
    #[api_error(id = "system_setting.invalid_version", status = 400)]
    InvalidVersion(String),

    #[error("System setting '{0}' contains null values which cannot be serialized to TOML")]
    #[api_error(id = "system_setting.null_value_unsupported", status = 400)]
    NullValueUnsupported(String),

    #[error("Invalid auth.bootstrap setting payload")]
    #[api_error(id = "system_setting.invalid_bootstrap_state", status = 400)]
    InvalidBootstrapState,
}
