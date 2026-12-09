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

    #[error("Cannot mutate account while active/renewable certificates exist: {0}")]
    #[api_error(id = "cert.account_has_active_certificates", status = 409)]
    AccountHasActiveCertificates(String),

    #[error("Certificate requires at least one domain")]
    #[api_error(id = "cert.empty_domains", status = 422)]
    EmptyDomains,

    #[error("Generated certificate validity_days must be greater than zero")]
    #[api_error(id = "cert.zero_validity_days", status = 422)]
    ZeroValidityDays,

    #[error("Generated certificate validity is out of supported range")]
    #[api_error(id = "cert.validity_out_of_range", status = 422)]
    ValidityOutOfRange,

    #[error("Certificate domain validation failed: {0}")]
    #[api_error(id = "cert.invalid_domain", status = 422)]
    InvalidDomain(String),

    #[error("Manual certificate and private key must be provided together")]
    #[api_error(id = "cert.incomplete_manual_pair", status = 422)]
    IncompleteManualPair,

    #[error("Manual certificate is not valid yet")]
    #[api_error(id = "cert.manual_not_yet_valid", status = 422)]
    ManualNotYetValid,

    #[error("Manual certificate is expired")]
    #[api_error(id = "cert.manual_expired", status = 422)]
    ManualExpired,

    #[error("Manual certificate and private key validation failed: {0}")]
    #[api_error(id = "cert.invalid_manual_key_pair", status = 422)]
    InvalidManualKeyPair(String),

    #[error("API TLS certificate domain conflict: {0}")]
    #[api_error(id = "cert.for_api_domain_conflict", status = 409)]
    ForApiDomainConflict(String),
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
    Database(DbError),
}

impl From<DbError> for CertError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::Validation(crate::database::ServiceConfigError::Cert(config_err)) => {
                Self::Config(config_err)
            }
            other => Self::Database(other),
        }
    }
}
