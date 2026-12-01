use std::fmt;

use serde::{Deserialize, Serialize};

use crate::database::ServiceConfigError;
use crate::domain::wan::link::WanLinkConfigError;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum PPPoEPlugin {
    #[default]
    RpPppoe,
    Pppoe,
}

impl fmt::Display for PPPoEPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PPPoEPlugin::RpPppoe => write!(f, "rp-pppoe.so"),
            PPPoEPlugin::Pppoe => write!(f, "pppoe.so"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PPPDConfig {
    pub default_route: bool,
    pub peer_id: String,
    pub password: String,
    pub ac: Option<String>,
    #[serde(default)]
    pub plugin: PPPoEPlugin,
}

impl PPPDConfig {
    pub fn validate(&self) -> Result<(), ServiceConfigError> {
        const MAX_LEN: usize = 256;
        fn check(
            field: &'static str,
            val: &str,
            allow_empty: bool,
        ) -> Result<(), ServiceConfigError> {
            if !allow_empty && val.is_empty() {
                return Err(WanLinkConfigError::EmptyPppField { field }.into());
            }
            if val.len() > MAX_LEN {
                return Err(WanLinkConfigError::PppFieldTooLong { field, max_len: MAX_LEN }.into());
            }
            if val.contains('\n') || val.contains('\r') || val.contains('"') {
                return Err(WanLinkConfigError::PppFieldForbiddenChars { field }.into());
            }
            Ok(())
        }
        check("peer_id", &self.peer_id, false)?;
        check("password", &self.password, false)?;
        if let Some(ac) = &self.ac
            && !ac.trim().is_empty()
        {
            check("ac", ac, true)?;
        }
        Ok(())
    }
}
