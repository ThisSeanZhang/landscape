use landscape_macro::LdApiError;

use crate::database::ConfigId;
use crate::database::error::DbError;

/// Pure certificate configuration/request error.
///
/// Covers not-found lookups and configuration validation. Carries no runtime
/// or storage dependency so it can be aggregated into shared config errors
/// without a type cycle through `DbError`.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum CertConfigError {
    #[error("Certificate account '{0}' not found")]
    #[api_error(id = "cert.account_not_found", status = 404)]
    AccountNotFound(ConfigId),

    #[error("Certificate '{0}' not found")]
    #[api_error(id = "cert.cert_not_found", status = 404)]
    CertNotFound(ConfigId),

    #[error("DNS provider profile '{0}' not found")]
    #[api_error(id = "cert.provider_profile_not_found", status = 404)]
    DnsProviderProfileNotFound(ConfigId),

    #[error("Provider does not support staging environment")]
    #[api_error(id = "cert.staging_not_supported", status = 400)]
    StagingNotSupported,

    #[error("Cannot change ACME account while certificate is valid; revoke it first")]
    #[api_error(id = "cert.acme_account_change_requires_revocation", status = 409)]
    AcmeAccountChangeRequiresRevocation,
}

/// Certificate runtime/ACME service error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum CertServiceError {
    #[error("ACME registration failed: {0}")]
    #[api_error(id = "cert.registration_failed", status = 500)]
    RegistrationFailed(String),

    #[error("ACME deactivation failed: {0}")]
    #[api_error(id = "cert.deactivation_failed", status = 500)]
    DeactivationFailed(String),

    #[error("ACME account verification failed: {0}")]
    #[api_error(id = "cert.verification_failed", status = 500)]
    VerificationFailed(String),

    #[error("Operation not allowed in current status: {0}")]
    #[api_error(id = "cert.invalid_status_transition", status = 409)]
    InvalidStatusTransition(String),

    #[error("Cannot mutate account while active/renewable certificates exist: {0}")]
    #[api_error(id = "cert.account_has_active_certificates", status = 409)]
    AccountHasActiveCertificates(String),

    #[error("Certificate issuance failed: {0}")]
    #[api_error(id = "cert.issuance_failed", status = 500)]
    IssuanceFailed(String),

    #[error("Certificate revocation failed: {0}")]
    #[api_error(id = "cert.revocation_failed", status = 500)]
    RevocationFailed(String),

    #[error("DNS challenge setup failed: {0}")]
    #[api_error(id = "cert.dns_challenge_failed", status = 500)]
    DnsChallengeSetupFailed(String),
}

/// Application-layer certificate error.
#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum CertError {
    #[error(transparent)]
    #[api_error(transparent)]
    Config(#[from] CertConfigError),
    #[error(transparent)]
    #[api_error(transparent)]
    Service(#[from] CertServiceError),
    #[error(transparent)]
    #[api_error(transparent)]
    Database(#[from] DbError),
}
