use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use rand::RngExt;

use super::error::{AuthError, PasswordChangeError};

/// Ambiguity-free alphabets for generated initial admin passwords.
const LOWER_CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyz";
const UPPER_CHARS: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ";
const DIGIT_CHARS: &[u8] = b"23456789";
const ALL_CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";

const SIGNING_SECRET_LENGTH: usize = 64;

/// Byte limit for newly configured passwords. Legacy TOML passwords had no such limit.
pub const MAX_PASSWORD_BYTES: usize = 256;

/// Upper/lower bounds for Argon2id PHC cost parameters accepted during import/verification
/// to enforce minimum work and align with the router's aggregate memory budget (4 * 64 MiB <= 256 MiB).
const MIN_ARGON2_M_COST_KIB: u32 = 8_192; // 8 MiB
const MAX_ARGON2_M_COST_KIB: u32 = 65_536; // 64 MiB
const MIN_ARGON2_T_COST: u32 = 1;
const MAX_ARGON2_T_COST: u32 = 10;
const MIN_ARGON2_P_COST: u32 = 1;
const MAX_ARGON2_P_COST: u32 = 4;
const MIN_ARGON2_SALT_LEN: usize = 8;
const MAX_ARGON2_SALT_LEN: usize = 64;

/// Hash a plaintext password with Argon2id (PHC string format `$argon2id$v=19$...`).
pub fn hash_password(password: &str) -> Result<String, AuthError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(PasswordChangeError::PasswordTooLong.into());
    }
    hash_legacy_password(password)
}

/// Preserve the full password when migrating an existing TOML credential.
pub fn hash_legacy_password(password: &str) -> Result<String, AuthError> {
    Argon2::default().hash_password(password.as_bytes()).map(|hash| hash.to_string()).map_err(|e| {
        tracing::error!("failed to hash password with argon2id: {e}");
        AuthError::PasswordHashFailed
    })
}

/// Login and rotation can verify a legacy password even after a backup restore.
/// HTTP callers bound the size of the entire request body.
pub fn verify_password(password: &str, password_hash: &str) -> bool {
    if !is_valid_password_hash(password_hash) {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(password_hash) else {
        return false;
    };
    Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok()
}

/// Check whether `password_hash` is a complete, valid Argon2id v19 PHC string
/// with bounded work parameters (requires Argon2id, explicit v=19, valid salt/hash
/// lengths, and router-safe cost bounds).
pub fn is_valid_password_hash(password_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(password_hash) else {
        return false;
    };
    if Algorithm::try_from(parsed.algorithm.as_str()) != Ok(Algorithm::Argon2id) {
        return false;
    }
    let Some(version) = parsed.version else {
        return false;
    };
    if Version::try_from(version) != Ok(Version::V0x13) {
        return false;
    }
    let Some(salt) = &parsed.salt else {
        return false;
    };
    if !(MIN_ARGON2_SALT_LEN..=MAX_ARGON2_SALT_LEN).contains(&salt.len()) {
        return false;
    }
    let Some(hash) = &parsed.hash else {
        return false;
    };
    if !(Params::MIN_OUTPUT_LEN..=64).contains(&hash.len()) {
        return false;
    }
    let Ok(params) = Params::try_from(&parsed) else {
        return false;
    };
    (MIN_ARGON2_M_COST_KIB..=MAX_ARGON2_M_COST_KIB).contains(&params.m_cost())
        && (MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&params.t_cost())
        && (MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&params.p_cost())
}

/// Enforce password complexity rules: 8..=256 UTF-8 bytes with ASCII lowercase,
/// uppercase, and digit characters.
pub fn validate_password_complexity(password: &str) -> Result<(), PasswordChangeError> {
    let bytes = password.as_bytes();
    if bytes.len() > MAX_PASSWORD_BYTES {
        return Err(PasswordChangeError::PasswordTooLong);
    }
    if bytes.len() < 8
        || !bytes.iter().any(u8::is_ascii_lowercase)
        || !bytes.iter().any(u8::is_ascii_uppercase)
        || !bytes.iter().any(u8::is_ascii_digit)
    {
        return Err(PasswordChangeError::PasswordTooWeak);
    }
    Ok(())
}

/// Validate a login username (1..=64 chars, no leading/trailing whitespace or control chars).
pub fn validate_username(username: &str) -> Result<(), AuthError> {
    if username.is_empty()
        || username.chars().count() > 64
        || username.trim() != username
        || username.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AuthError::InvalidUsername);
    }
    Ok(())
}

/// Normalize and validate a display nickname (<= 64 chars, no control chars).
/// Empty or whitespace-only values fall back to `DEFAULT_ADMIN_NICKNAME`.
pub fn normalize_nickname(nickname: Option<&str>) -> Result<String, AuthError> {
    let normalized = nickname.map(str::trim).unwrap_or("");
    if normalized.is_empty() {
        return Ok(crate::DEFAULT_ADMIN_NICKNAME.to_string());
    }
    if normalized.chars().count() > 64 || normalized.chars().any(char::is_control) {
        return Err(AuthError::InvalidNickname);
    }
    Ok(normalized.to_string())
}

/// Generate a strong human-readable random password formatted as `xxxx-xxxx-xxxx-xxxx`
/// that is guaranteed to satisfy [`validate_password_complexity`].
pub fn generate_random_password() -> String {
    let mut rng = rand::rng();
    let mut chars = Vec::with_capacity(16);
    chars.push(LOWER_CHARS[rng.random_range(0..LOWER_CHARS.len())] as char);
    chars.push(UPPER_CHARS[rng.random_range(0..UPPER_CHARS.len())] as char);
    chars.push(DIGIT_CHARS[rng.random_range(0..DIGIT_CHARS.len())] as char);
    while chars.len() < 16 {
        chars.push(ALL_CHARS[rng.random_range(0..ALL_CHARS.len())] as char);
    }
    // Fisher-Yates shuffle
    for i in (1..chars.len()).rev() {
        let j = rng.random_range(0..=i);
        chars.swap(i, j);
    }
    let mut out = String::with_capacity(19);
    for (idx, ch) in chars.into_iter().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            out.push('-');
        }
        out.push(ch);
    }
    out
}

/// Generate a high-entropy signing secret for JWT HMAC signing keys.
pub fn generate_signing_secret() -> String {
    rand::rng()
        .sample_iter(rand::distr::Alphanumeric)
        .take(SIGNING_SECRET_LENGTH)
        .map(char::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_roundtrip() {
        let hash = hash_password("Landscape123").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(is_valid_password_hash(&hash));
        assert!(verify_password("Landscape123", &hash));
        assert!(!verify_password("WrongPass123", &hash));
    }

    #[test]
    fn rejects_malformed_hashless_and_high_cost_phc_strings() {
        for bad in [
            "",
            "$argon2",
            "$argon2foo$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=19456,t=2,p=1",
            "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=4194304,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=19456,t=100,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=19456,t=2,p=64$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=99$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2i$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2d$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=4096,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=131072,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=19456,t=2,p=1$AAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AA",
        ] {
            assert!(!is_valid_password_hash(bad), "should reject: {bad}");
            assert!(!verify_password("Landscape123", bad));
        }
    }

    #[test]
    fn rejects_oversized_passwords() {
        let huge = format!("Aa1{}", "x".repeat(MAX_PASSWORD_BYTES));
        assert!(matches!(
            validate_password_complexity(&huge),
            Err(PasswordChangeError::PasswordTooLong)
        ));
        assert!(hash_password(&huge).is_err());
    }

    #[test]
    fn generated_passwords_satisfy_complexity_and_format() {
        for _ in 0..20 {
            let pwd = generate_random_password();
            assert_eq!(pwd.len(), 19);
            assert_eq!(pwd.matches('-').count(), 3);
            assert!(validate_password_complexity(&pwd).is_ok(), "weak password: {pwd}");
        }
    }

    #[test]
    fn rejects_invalid_usernames_and_nicknames() {
        assert!(validate_username("root").is_ok());
        assert!(validate_username(&"🌲".repeat(64)).is_ok());
        assert!(validate_username(&"树".repeat(65)).is_err());
        assert!(validate_username("ops_admin-1").is_ok());
        assert!(validate_username("").is_err());
        assert!(validate_username(" root").is_err());
        assert!(validate_username("has space").is_err());
        assert!(validate_username(&"a".repeat(65)).is_err());

        assert_eq!(normalize_nickname(None).unwrap(), crate::DEFAULT_ADMIN_NICKNAME);
        assert_eq!(normalize_nickname(Some("  ")).unwrap(), crate::DEFAULT_ADMIN_NICKNAME);
        assert_eq!(normalize_nickname(Some(" Ops Admin ")).unwrap(), "Ops Admin");
        assert!(normalize_nickname(Some(&"a".repeat(65))).is_err());
        assert!(normalize_nickname(Some("bad\nname")).is_err());
    }
}
