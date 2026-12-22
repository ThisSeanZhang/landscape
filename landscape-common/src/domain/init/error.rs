use landscape_macro::LdApiError;

use crate::domain::gateway::GatewayRuleConfigError;
use crate::error::LdApiErrorInfo;

/// The index belongs in the diagnostic, while clients localize the original
/// gateway error using its status, ID and arguments.
#[derive(Debug, thiserror::Error)]
#[error("gateway_rules[{index}]: {}", source.to_public_message())]
pub struct GatewayRuleImportError {
    pub index: usize,
    pub source: GatewayRuleConfigError,
}

impl LdApiErrorInfo for GatewayRuleImportError {
    fn error_id(&self) -> &'static str {
        self.source.error_id()
    }

    fn http_status_code(&self) -> u16 {
        self.source.http_status_code()
    }

    fn error_args(&self) -> serde_json::Value {
        self.source.error_args()
    }
}

#[derive(thiserror::Error, Debug, LdApiError)]
#[api_error(crate_path = "crate")]
pub enum InitConfigError {
    #[error(transparent)]
    #[api_error(transparent)]
    Database(crate::database::error::DbError),

    #[error(transparent)]
    #[api_error(transparent)]
    Gateway(#[from] GatewayRuleConfigError),

    #[error(transparent)]
    #[api_error(transparent)]
    GatewayRuleAt(GatewayRuleImportError),

    #[error("Failed to serialize the exported configuration")]
    #[api_error(id = "init_config.export_serialization_failed", status = 500)]
    ExportSerialization,

    #[error("Init config file not found in upload")]
    #[api_error(id = "init_config.file_not_found", status = 400)]
    FileNotFound,

    #[error("Init config file read error")]
    #[api_error(id = "init_config.file_read_error", status = 400)]
    FileReadError,

    #[error("Invalid init config: {reason}")]
    #[api_error(id = "init_config.invalid", status = 400)]
    Invalid { reason: String },

    #[error(
        "Init config version mismatch: file version {file_version}, current version {current_version}"
    )]
    #[api_error(id = "init_config.version_mismatch", status = 409)]
    VersionMismatch { file_version: String, current_version: String },
}

impl From<(Option<usize>, GatewayRuleConfigError)> for InitConfigError {
    fn from((index, source): (Option<usize>, GatewayRuleConfigError)) -> Self {
        match index {
            Some(index) => Self::GatewayRuleAt(GatewayRuleImportError { index, source }),
            None => Self::Gateway(source),
        }
    }
}

impl From<crate::database::error::DbError> for InitConfigError {
    fn from(err: crate::database::error::DbError) -> Self {
        match err {
            crate::database::error::DbError::Validation(
                crate::database::ServiceConfigError::Gateway(rule_err),
            ) => Self::Gateway(rule_err),
            other => Self::Database(other),
        }
    }
}
