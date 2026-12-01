use serde::{Deserialize, Serialize};

use super::error::PasswordChangeError;

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
    pub confirm_password: String,
}

impl ChangePasswordRequest {
    pub fn validate(&self, current: &str) -> Result<(), PasswordChangeError> {
        use subtle::ConstantTimeEq;
        if self.current_password.is_empty()
            || !bool::from(self.current_password.as_bytes().ct_eq(current.as_bytes()))
        {
            return Err(PasswordChangeError::CurrentPasswordIncorrect);
        }
        if self.new_password != self.confirm_password {
            return Err(PasswordChangeError::PasswordMismatch);
        }
        let password = self.new_password.as_bytes();
        if password.len() < 8
            || !password.iter().any(u8::is_ascii_lowercase)
            || !password.iter().any(u8::is_ascii_uppercase)
            || !password.iter().any(u8::is_ascii_digit)
        {
            return Err(PasswordChangeError::PasswordTooWeak);
        }
        if self.new_password == self.current_password {
            return Err(PasswordChangeError::SamePassword);
        }
        Ok(())
    }
}
