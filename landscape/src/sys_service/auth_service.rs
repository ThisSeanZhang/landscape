use std::collections::HashMap;
use std::fs::{OpenOptions as StdOpenOptions, Permissions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use landscape_common::database::error::DbError;
use landscape_common::database::repository::LandscapeDBStore;
use landscape_common::database::store::ConfigStore;
use landscape_common::system::auth::password::{
    MAX_PASSWORD_BYTES, generate_random_password, generate_signing_secret, hash_legacy_password,
    hash_password, validate_password_complexity, validate_username, verify_password,
};
use landscape_common::system::auth::{
    AUTH_BOOTSTRAP_SETTING_KEY, AuthBootstrapSource, AuthBootstrapState, AuthError, AuthMode,
    AuthResetTarget, AuthRuntimeConfig, AuthSessionInfo, AuthSigningKey, ChangePasswordRequest,
    InitAdminRequest, JWT_SIGNING_KEY_PURPOSE, LoginResult, PasswordChangeError,
    ResetLocalPasswordRequest, UserAccount,
};
use landscape_common::system::config::{ConfigUpdateError, config_toml_diagnostic};
use landscape_common::utils::time::get_f64_timestamp;
use landscape_common::{
    DEFAULT_ADMIN_NICKNAME, DEFAULT_ADMIN_USERNAME, LANDSCAPE_INITIAL_ADMIN_PASSWORD_FILE_NAME,
    LANDSCAPE_SYS_TOKEN_FILE_ANME, LEGACY_ADMIN_PASSWORD,
};
use landscape_database::provider::LandscapeDBServiceProvider;
use landscape_database::user::repository::CliResetTxOutcome;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

/// Lifetime in seconds for an unrestricted local login.
pub const DEFAULT_EXPIRE_TIME: usize = 7 * 24 * 60 * 60;
/// Temporary recovery and mandatory password changes keep the one-hour lifetime.
const SHORT_LOGIN_EXPIRE_TIME: usize = 60 * 60;
const LOGIN_REFRESH_INTERVAL: usize = 30 * 60;
pub const SYS_TOKEN_EXPIRE_TIME: usize = 60 * 60 * 24 * 365 * 30;
const SNAPSHOT_TTL: Duration = Duration::from_secs(2);
const MAX_STALE_SNAPSHOT_AGE: Duration = Duration::from_secs(30);

/// Bound concurrent Argon2id operations (each up to 64 MiB -> <= 256 MiB total)
/// to prevent single/multi-IP burst OOM or `spawn_blocking` starvation on routers.
const MAX_CONCURRENT_ARGON2: usize = 4;
const ARGON2_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

static ARGON2_SEMAPHORE: std::sync::LazyLock<Arc<Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_ARGON2)));

/// Pre-computed dummy Argon2id PHC string used to equalize timing when a login
/// username does not exist.
const DUMMY_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Authenticated caller identity injected into request extensions.
#[derive(Clone, Debug)]
pub struct AuthContext {
    pub user_id: Uuid,
    pub username: String,
    pub nickname: String,
    pub is_super_admin: bool,
    pub token_version: i64,
    pub exp: usize,
    pub startup_override: bool,
    pub must_change_password: bool,
    signing_key_id: Uuid,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtClaims {
    /// User UUID
    sub: String,
    /// User token_version at issuance (0 is reserved for ephemeral startup overrides)
    ver: i64,
    /// Expiration (Unix timestamp seconds)
    exp: usize,
    /// True for machine-local `landscape_api_token`
    #[serde(default)]
    sys: bool,
}

impl JwtClaims {
    fn should_refresh(&self, now: usize, lifetime: usize) -> bool {
        // Keep the renewal cadence independent of the login lifetime. This also
        // renews an unexpired one-hour local token on the first request after upgrade.
        !self.sys && self.exp.saturating_sub(now) < lifetime.saturating_sub(LOGIN_REFRESH_INTERVAL)
    }
}

#[derive(Clone, Debug)]
struct AuthSnapshot {
    users_by_id: HashMap<Uuid, UserAccount>,
    signing_keys: Vec<AuthSigningKey>,
    active_signing_key: AuthSigningKey,
    loaded_at: Instant,
}

#[derive(Clone, Debug)]
struct StartupOverrideCredential {
    user_id: Uuid,
    username: String,
    nickname: String,
    password: String,
    /// Fresh per-boot ephemeral signing key (never persisted to SQLite), so
    /// restarting with a different `--pass` invalidates all previous override tokens.
    signing_key: AuthSigningKey,
}

#[derive(Clone)]
pub struct AuthService {
    home_path: PathBuf,
    password_dir: PathBuf,
    store: LandscapeDBServiceProvider,
    runtime_auth: AuthRuntimeConfig,
    startup_override: Option<StartupOverrideCredential>,
    snapshot: Arc<ArcSwap<AuthSnapshot>>,
    need_web_init: Arc<AtomicBool>,
    write_lock: Arc<Mutex<()>>,
    refresh_lock: Arc<Mutex<()>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialAdminPasswordRecord {
    pub username: Option<String>,
    pub token_version: Option<i64>,
    pub password: String,
}

impl InitialAdminPasswordRecord {
    /// A different database can have the same initial username and token version.
    pub async fn matches_enabled_user(&self, users: &[UserAccount]) -> Result<bool, AuthError> {
        let Some(user) = users.iter().find(|user| {
            !user.is_disabled
                && self.username.as_deref() == Some(&user.username)
                && self.token_version == Some(user.token_version)
        }) else {
            return Ok(false);
        };
        verify_password_blocking(self.password.clone(), user.password_hash.clone()).await
    }
}

#[derive(Debug, Clone)]
pub struct CliPasswordResetResult {
    pub username: String,
    pub nickname: String,
    pub created: bool,
    pub generated_password: Option<String>,
    pub initial_password_path: PathBuf,
    pub token_version: i64,
    pub startup_override_active: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthCliError {
    #[error(transparent)]
    Database(#[from] DbError),
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Password(#[from] PasswordChangeError),
    #[error("User '{0}' not found")]
    UserNotFound(String),
    #[error("{0}")]
    InvalidUsage(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

async fn run_bounded_blocking<F, T>(semaphore: Arc<Semaphore>, f: F) -> Result<T, AuthError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let permit = tokio::time::timeout(ARGON2_ACQUIRE_TIMEOUT, semaphore.acquire_owned())
        .await
        .map_err(|_| AuthError::TooManyAttempts)?
        .map_err(|_| AuthError::PasswordHashFailed)?;
    // Move the owned permit into the blocking closure so cancelling the awaiting
    // HTTP request future does NOT release the concurrency slot before Argon2 finishes.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|e| {
        tracing::error!("argon2 blocking task panicked: {e}");
        AuthError::PasswordHashFailed
    })
}

async fn hash_password_blocking(password: String) -> Result<String, AuthError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(PasswordChangeError::PasswordTooLong.into());
    }
    run_bounded_blocking(ARGON2_SEMAPHORE.clone(), move || hash_password(&password)).await?
}

async fn hash_legacy_password_blocking(password: String) -> Result<String, AuthError> {
    run_bounded_blocking(ARGON2_SEMAPHORE.clone(), move || hash_legacy_password(&password)).await?
}

async fn verify_password_blocking(
    password: String,
    password_hash: String,
) -> Result<bool, AuthError> {
    run_bounded_blocking(ARGON2_SEMAPHORE.clone(), move || {
        verify_password(&password, &password_hash)
    })
    .await
}

/// Serialize first-boot discovery and migrations with CLI provisioning. This
/// lock is always taken before the narrower credential lock, never after it.
pub struct StartupLock {
    _lock: CredentialFileLock,
}

impl StartupLock {
    pub async fn acquire(home_path: &Path) -> std::io::Result<Self> {
        let path = home_path.join(".auth_startup.lock");
        let lock = CredentialFileLock::open(path, true).await?;
        Ok(Self { _lock: lock })
    }
}

/// Cross-process advisory file lock (`flock(LOCK_EX)`) serializing all mutations
/// to `initial_admin_password` and `landscape_api_token`.
///
/// Lock ordering invariant: ALWAYS acquire `CredentialFileLock` BEFORE starting a
/// SQLite write transaction, so daemon and CLI processes never deadlock and file
/// mutations/rollbacks never interleave out of order.
pub struct CredentialFileLock {
    _file: std::fs::File,
}

impl CredentialFileLock {
    pub async fn acquire(home_path: &Path) -> Result<Self, std::io::Error> {
        Self::open(home_path.join(".auth_credentials.lock"), true).await
    }

    async fn open(path: PathBuf, create: bool) -> std::io::Result<Self> {
        tokio::task::spawn_blocking(move || Self::acquire_blocking(&path, create))
            .await
            .map_err(|e| std::io::Error::other(format!("credential lock task panicked: {e}")))?
    }

    /// Inspection must not create the home directory or a lock on an untouched device.
    pub async fn acquire_existing(home_path: &Path) -> std::io::Result<Option<Self>> {
        match Self::open(home_path.join(".auth_credentials.lock"), false).await {
            Ok(lock) => Ok(Some(lock)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn acquire_blocking(lock_path: &Path, create: bool) -> Result<Self, std::io::Error> {
        if create && let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = StdOpenOptions::new();
        options.read(true).write(create).create(create);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(lock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::io::AsRawFd;
            if create {
                let _ = file.set_permissions(Permissions::from_mode(0o600));
            }
            let fd = file.as_raw_fd();
            loop {
                let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }
        Ok(Self { _file: file })
    }
}

/// Preserve the default installation's password path. Custom databases in
/// the same home can have identical usernames and versions, so give each
/// canonical database path its own directory.
pub fn initial_password_dir(home: &Path, database: &Path) -> std::io::Result<PathBuf> {
    let database = database.canonicalize()?;
    let default = home.join(landscape_common::LANDSCAPE_DB_SQLITE_NAME);
    if default.try_exists()? && database == default.canonicalize()? {
        return Ok(home.to_path_buf());
    }
    use base64::Engine;
    let id = Sha256::digest(database.as_os_str().as_encoded_bytes());
    Ok(home.join(".auth").join(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id)))
}

pub async fn database_password_dir(
    home: &Path,
    store: &LandscapeDBServiceProvider,
) -> Result<PathBuf, DbError> {
    match store.sqlite_main_file().await? {
        Some(path) => Ok(initial_password_dir(home, &path)?),
        None => Ok(home.to_path_buf()),
    }
}

pub fn initial_admin_password_path(home_path: &Path) -> PathBuf {
    home_path.join(LANDSCAPE_INITIAL_ADMIN_PASSWORD_FILE_NAME)
}

pub fn read_initial_admin_password_record(
    home_path: &Path,
) -> Result<Option<InitialAdminPasswordRecord>, std::io::Error> {
    let path = initial_admin_password_path(home_path);
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let trimmed = content.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let mut username = None;
            let mut token_version = None;
            let mut password = None;
            for line in trimmed.lines() {
                if let Some(val) = line.strip_prefix("username=") {
                    let v = val.trim();
                    if !v.is_empty() {
                        username = Some(v.to_string());
                    }
                } else if let Some(val) = line.strip_prefix("token_version=") {
                    if let Ok(v) = val.trim().parse::<i64>() {
                        token_version = Some(v);
                    }
                } else if let Some(val) = line.strip_prefix("password=") {
                    let v = val.trim();
                    if !v.is_empty() {
                        password = Some(v.to_string());
                    }
                }
            }
            if let Some(password) = password {
                Ok(Some(InitialAdminPasswordRecord { username, token_version, password }))
            } else {
                // Backward-compatible fallback for plain single-line password files
                Ok(Some(InitialAdminPasswordRecord {
                    username: None,
                    token_version: None,
                    password: trimmed.to_string(),
                }))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn read_initial_admin_password(home_path: &Path) -> Result<Option<String>, std::io::Error> {
    Ok(read_initial_admin_password_record(home_path)?.map(|r| r.password))
}

pub fn write_initial_admin_password(
    home_path: &Path,
    username: &str,
    token_version: i64,
    password: &str,
) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(home_path)?;
    let path = initial_admin_password_path(home_path);
    let content =
        format!("username={username}\ntoken_version={token_version}\npassword={password}\n");
    write_secret_file(&path, &content, 0o600)
}

pub fn remove_initial_admin_password(home_path: &Path) -> Result<(), std::io::Error> {
    let path = initial_admin_password_path(home_path);
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Remove `initial_admin_password` only when it belongs to `username` and was not
/// written for a newer `token_version` (preventing a WebUI password change from
/// deleting a newer concurrently generated CLI initial password).
/// Callers must hold [`CredentialFileLock`] across this operation.
fn remove_initial_admin_password_for_user_version_locked(
    home_path: &Path,
    username: &str,
    max_token_version: i64,
) -> Result<(), std::io::Error> {
    if let Some(record) = read_initial_admin_password_record(home_path)?
        && record.username.as_deref().is_none_or(|owner| owner == username)
        && record.token_version.is_none_or(|ver| ver <= max_token_version)
    {
        remove_initial_admin_password(home_path)?;
    }
    Ok(())
}

/// Inspect an existing `landscape_api_token` file to detect whether it was minted by
/// an ephemeral `--pass` startup override (`ver == 0`), so CLI password resets do not
/// clobber an active startup-override daemon's system token.
fn existing_sys_token_is_startup_override(token: &str) -> bool {
    let mut parts = token.trim().split('.');
    let (_header, Some(payload_b64), Some(_sig)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    use base64::Engine;
    let Ok(payload_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload_b64)
    else {
        return false;
    };
    serde_json::from_slice::<JwtClaims>(&payload_bytes)
        .map(|claims| claims.ver == 0)
        .unwrap_or(false)
}

fn read_optional_file_bytes(path: &Path) -> Result<Option<Vec<u8>>, std::io::Error> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn restore_secret_file(path: &Path, previous: Option<&[u8]>, mode: u32) {
    match previous {
        Some(bytes) => {
            if let Ok(text) = std::str::from_utf8(bytes) {
                let _ = write_secret_file(path, text, mode);
            }
        }
        None => {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn write_secret_file(path: &Path, content: &str, mode: u32) -> Result<(), std::io::Error> {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("secret");
    let tmp_path =
        path.with_file_name(format!(".{file_name}.tmp.{}.{}", std::process::id(), Uuid::new_v4()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut options = StdOpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        let mut file = options.open(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(Permissions::from_mode(mode))?;
        }
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn create_jwt(
    signing_key: &AuthSigningKey,
    user_id: Uuid,
    token_version: i64,
    expiration_secs: usize,
    sys: bool,
) -> Result<String, AuthError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::JwtCreationFailed)?
        .as_secs() as usize;
    let claims = JwtClaims {
        sub: user_id.to_string(),
        ver: token_version,
        exp: now.saturating_add(expiration_secs),
        sys,
    };
    encode(&Header::default(), &claims, &EncodingKey::from_secret(signing_key.secret.as_bytes()))
        .map_err(|e| {
            tracing::error!("failed to encode JWT: {e}");
            AuthError::JwtCreationFailed
        })
}

fn write_sys_token_file(
    home_path: &Path,
    signing_key: &AuthSigningKey,
    user_id: Uuid,
    token_version: i64,
) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(home_path)?;
    let token_path = home_path.join(LANDSCAPE_SYS_TOKEN_FILE_ANME);
    let token = create_jwt(signing_key, user_id, token_version, SYS_TOKEN_EXPIRE_TIME, true)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    write_secret_file(&token_path, &token, 0o400)
}

/// Read the raw settings for operations that must distinguish absent credentials
/// from configuration errors the regular startup loader can recover from.
pub fn read_auth_config(home_path: &Path) -> Result<toml::Table, DbError> {
    let path = home_path.join(landscape_common::LAND_CONFIG);
    // Treat a dangling configuration symlink as a read error.
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(toml::Table::new()),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    if !path.metadata()?.is_file() {
        return Err(DbError::Internal(format!(
            "Expected a configuration file at {}",
            path.display()
        )));
    }
    let raw = std::fs::read_to_string(&path)?;
    toml::from_str(&raw).map_err(|e| {
        DbError::Internal(format!(
            "{} in {}. Correct the file before continuing.",
            config_toml_diagnostic(&raw, e.span()),
            path.display()
        ))
    })
}

fn preferred_initial_username(runtime_auth: &AuthRuntimeConfig) -> String {
    if runtime_auth.admin_user_overridden && !runtime_auth.admin_pass_overridden {
        if validate_username(&runtime_auth.admin_user).is_ok() {
            return runtime_auth.admin_user.clone();
        }
        tracing::warn!(
            username = %runtime_auth.admin_user,
            "configured CLI/env admin_user is invalid; falling back to default '{DEFAULT_ADMIN_USERNAME}'"
        );
    }
    if let Some(file_user) = &runtime_auth.file_admin_user {
        if validate_username(file_user).is_ok() {
            return file_user.clone();
        }
        tracing::warn!(
            username = %file_user,
            "configured landscape.toml auth.admin_user is invalid; falling back to default '{DEFAULT_ADMIN_USERNAME}'"
        );
    }
    DEFAULT_ADMIN_USERNAME.to_string()
}

async fn load_snapshot(store: &LandscapeDBServiceProvider) -> Result<AuthSnapshot, DbError> {
    let (active_signing_key, signing_keys, users) =
        store.load_auth_snapshot(JWT_SIGNING_KEY_PURPOSE, generate_signing_secret).await?;
    let users_by_id = users.into_iter().map(|u| (u.id, u)).collect();
    Ok(AuthSnapshot {
        users_by_id,
        signing_keys,
        active_signing_key,
        loaded_at: Instant::now(),
    })
}

impl AuthSnapshot {
    fn verify_signature(&self, token: &str) -> Result<(JwtClaims, Uuid), AuthError> {
        self.signing_keys
            .iter()
            .find_map(|key| {
                decode::<JwtClaims>(
                    token,
                    &DecodingKey::from_secret(key.secret.as_bytes()),
                    &Validation::default(),
                )
                .ok()
                .map(|data| (data.claims, key.id))
            })
            .ok_or(AuthError::InvalidToken)
    }
}

impl AuthService {
    fn validate_startup_override(runtime_auth: &AuthRuntimeConfig) -> Result<(), DbError> {
        if runtime_auth.admin_pass_overridden {
            if runtime_auth.admin_pass.is_empty() {
                return Err(DbError::Internal(
                    "startup --pass / LANDSCAPE_ADMIN_PASS must not be empty".into(),
                ));
            }
            if runtime_auth.admin_pass.len() > MAX_PASSWORD_BYTES {
                return Err(DbError::Internal(format!(
                    "startup --pass / LANDSCAPE_ADMIN_PASS exceeds maximum length of {MAX_PASSWORD_BYTES} bytes"
                )));
            }
            if runtime_auth.admin_user_overridden
                && validate_username(&runtime_auth.admin_user).is_err()
            {
                return Err(DbError::Internal(format!(
                    "startup --user / LANDSCAPE_ADMIN_USER '{}' is invalid",
                    runtime_auth.admin_user
                )));
            }
        }

        Ok(())
    }

    /// Resolve precisely the login active on the first upgrade. Subsequent
    /// startup overrides are only used for temporary access and recovery.
    pub async fn legacy_admin(
        home_path: &Path,
        runtime_auth: &AuthRuntimeConfig,
    ) -> Result<Option<(UserAccount, AuthBootstrapState)>, DbError> {
        Self::validate_startup_override(runtime_auth)?;
        let source = if runtime_auth.admin_pass_overridden {
            AuthBootstrapSource::StartupOverride
        } else if runtime_auth.admin_pass.is_empty() {
            // An explicitly empty password cannot be used to confirm rotation.
            return Ok(None);
        } else if runtime_auth.file_admin_pass.is_some() {
            AuthBootstrapSource::Toml
        } else if runtime_auth.allow_web_init {
            return Ok(None);
        } else {
            // The normal loader tolerates unreadable or malformed settings.
            // Never silently turn that fallback into a persisted public password.
            let document = read_auth_config(home_path)?;
            if document
                .get("auth")
                .is_some_and(|auth| !auth.is_table() || auth.get("admin_pass").is_some())
            {
                return Err(DbError::Internal(
                    "Check [auth].admin_pass before migrating the administrator".into(),
                ));
            }
            AuthBootstrapSource::LegacyDefault
        };
        let username = if runtime_auth.admin_user_overridden && runtime_auth.admin_pass_overridden {
            runtime_auth.admin_user.clone()
        } else {
            preferred_initial_username(runtime_auth)
        };
        let hash = hash_legacy_password_blocking(runtime_auth.admin_pass.clone())
            .await
            .map_err(|e| DbError::Internal(e.to_string()))?;
        let user = UserAccount::new_super_admin(
            username,
            DEFAULT_ADMIN_NICKNAME.to_string(),
            hash,
            runtime_auth.admin_pass == LEGACY_ADMIN_PASSWORD,
        );
        Ok(Some((user, AuthBootstrapState::new(source))))
    }

    /// Provision permanent users independently of the optional per-boot login.
    /// Reject invalid overrides before provisioning. Only normal boots load
    /// persistent signing keys or advertise WebUI setup.
    pub async fn bootstrap(
        home_path: PathBuf,
        runtime_auth: AuthRuntimeConfig,
        store: LandscapeDBServiceProvider,
    ) -> Result<Self, DbError> {
        Self::validate_startup_override(&runtime_auth)?;

        let password_dir = database_password_dir(&home_path, &store).await?;
        let need_web_init =
            Self::provision_admin(&home_path, &password_dir, &runtime_auth, &store).await?;
        let (snapshot, startup_override) = if runtime_auth.admin_pass_overridden {
            let (user_id, username, nickname) = if runtime_auth.admin_user_overridden {
                let uname = runtime_auth.admin_user.clone();
                if let Some(existing) = store.user_store().find_by_username(&uname).await? {
                    (
                        existing.id,
                        existing.username.clone(),
                        existing.display_nickname().to_string(),
                    )
                } else {
                    (Uuid::new_v4(), uname, DEFAULT_ADMIN_NICKNAME.to_string())
                }
            } else if let Some(existing) = store.user_store().find_first_super_admin().await? {
                (existing.id, existing.username.clone(), existing.display_nickname().to_string())
            } else {
                (
                    Uuid::new_v4(),
                    preferred_initial_username(&runtime_auth),
                    DEFAULT_ADMIN_NICKNAME.to_string(),
                )
            };

            tracing::info!(
                username = %username,
                "Using temporary administrator login for this run (--pass / LANDSCAPE_ADMIN_PASS)"
            );
            let ephemeral_key =
                AuthSigningKey::new_active("startup_override", generate_signing_secret());
            let ephemeral_snapshot = AuthSnapshot {
                users_by_id: HashMap::new(),
                signing_keys: vec![ephemeral_key.clone()],
                active_signing_key: ephemeral_key.clone(),
                loaded_at: Instant::now(),
            };
            let credential = StartupOverrideCredential {
                user_id,
                username,
                nickname,
                password: runtime_auth.admin_pass.clone(),
                signing_key: ephemeral_key,
            };
            (ephemeral_snapshot, Some(credential))
        } else {
            (load_snapshot(&store).await?, None)
        };

        Ok(Self {
            home_path,
            password_dir,
            store,
            runtime_auth,
            startup_override,
            snapshot: Arc::new(ArcSwap::from_pointee(snapshot)),
            need_web_init: Arc::new(AtomicBool::new(need_web_init)),
            write_lock: Arc::new(Mutex::new(())),
            refresh_lock: Arc::new(Mutex::new(())),
        })
    }

    async fn provision_admin(
        home_path: &Path,
        password_dir: &Path,
        runtime_auth: &AuthRuntimeConfig,
        store: &LandscapeDBServiceProvider,
    ) -> Result<bool, DbError> {
        let bootstrap_setting = store.get_system_setting(AUTH_BOOTSTRAP_SETTING_KEY).await?;
        let mut need_web_init = false;

        let existing_count = store.user_store().count().await?;
        if existing_count > 0 {
            if bootstrap_setting.is_none() {
                store
                    .upsert_system_setting_typed(
                        AUTH_BOOTSTRAP_SETTING_KEY,
                        &AuthBootstrapState::new(AuthBootstrapSource::Import),
                    )
                    .await?;
            }
        } else if bootstrap_setting.is_none()
            && let Some(file_pass) = runtime_auth.file_admin_pass.clone()
            && !file_pass.is_empty()
        {
            // Atomic one-time read-only migration from landscape.toml [auth].
            // landscape.toml is never modified so rolling back to 0.29.2 still works.
            let username = preferred_initial_username(runtime_auth);
            let must_change_password = file_pass == LEGACY_ADMIN_PASSWORD;
            let hash = hash_legacy_password_blocking(file_pass)
                .await
                .map_err(|e| DbError::Internal(e.to_string()))?;
            let user = UserAccount::new_super_admin(
                username.clone(),
                DEFAULT_ADMIN_NICKNAME.to_string(),
                hash,
                must_change_password,
            );
            let _cred_lock = CredentialFileLock::acquire(home_path).await?;
            let inserted = store
                .insert_initial_admin_if_empty(
                    user,
                    AuthBootstrapState::new(AuthBootstrapSource::Toml),
                    || Ok(()),
                )
                .await?;
            if inserted {
                if let Err(e) = remove_initial_admin_password(password_dir) {
                    tracing::warn!(
                        "failed to remove stale initial_admin_password after landscape.toml migration: {e}"
                    );
                }
                tracing::info!(
                    username = %username,
                    "Migrated administrator account from landscape.toml into SQLite (landscape.toml left untouched)"
                );
            }
        } else if runtime_auth.allow_web_init {
            let _cred_lock = CredentialFileLock::acquire(home_path).await?;
            if !runtime_auth.admin_pass_overridden && store.user_store().count().await? == 0 {
                need_web_init = true;
                if let Err(e) = remove_initial_admin_password(password_dir) {
                    tracing::warn!("failed to remove stale initial_admin_password file: {e}");
                }
                tracing::info!(
                    "No administrator user exists and allow_web_init is enabled; visit the WebUI to initialize the administrator account, or run `landscape auth reset-password`."
                );
            }
        } else {
            let username = preferred_initial_username(runtime_auth);
            let initial_password = generate_random_password();
            let hash = hash_password_blocking(initial_password.clone())
                .await
                .map_err(|e| DbError::Internal(e.to_string()))?;
            let user = UserAccount::new_super_admin(
                username.clone(),
                DEFAULT_ADMIN_NICKNAME.to_string(),
                hash,
                true,
            );
            let _cred_lock = CredentialFileLock::acquire(home_path).await?;
            let initial_path = initial_admin_password_path(password_dir);
            let previous_file = read_optional_file_bytes(&initial_path)?;
            let mut file_written = false;
            let inserted = store
                .insert_initial_admin_if_empty(
                    user,
                    AuthBootstrapState::new(AuthBootstrapSource::Generated),
                    || {
                        write_initial_admin_password(
                            password_dir,
                            &username,
                            1,
                            &initial_password,
                        )?;
                        file_written = true;
                        Ok(())
                    },
                )
                .await;
            match inserted {
                Ok(true) => {
                    tracing::warn!(
                        username = %username,
                        "Generated random initial password for administrator '{username}'. Run `landscape auth info` to view it."
                    );
                }
                Ok(false) => {
                    // Another initializer won the cross-process race before `before_commit`.
                }
                Err(e) => {
                    if file_written {
                        restore_secret_file(&initial_path, previous_file.as_deref(), 0o600);
                    }
                    return Err(e);
                }
            }
        }
        Ok(need_web_init)
    }

    pub fn allow_web_init(&self) -> bool {
        self.runtime_auth.allow_web_init
    }

    pub fn need_web_init(&self) -> bool {
        self.need_web_init.load(Ordering::Acquire)
    }

    /// Check current web-init status, refreshing if a CLI command initialized a user
    /// while the server was waiting for initial WebUI setup.
    pub async fn check_need_web_init(&self) -> bool {
        if !self.need_web_init.load(Ordering::Acquire) {
            return false;
        }
        if let Ok(snap) = self.snapshot_with_ttl().await
            && !snap.users_by_id.is_empty()
        {
            if self.need_web_init.swap(false, Ordering::AcqRel) {
                self.output_sys_token().await;
            }
            return false;
        }
        self.need_web_init.load(Ordering::Acquire)
    }

    /// A CLI reset can complete within the cached snapshot's TTL. Check the database
    /// before extracting a setup request while the route is still mounted.
    pub async fn is_web_init_available(&self) -> Result<bool, DbError> {
        if !self.need_web_init() {
            return Ok(false);
        }
        if self.store.user_store().count().await? > 0 {
            self.need_web_init.store(false, Ordering::Release);
            return Ok(false);
        }
        Ok(self.need_web_init())
    }

    async fn snapshot_with_ttl(&self) -> Result<Arc<AuthSnapshot>, DbError> {
        let current = self.snapshot.load_full();
        if current.loaded_at.elapsed() < SNAPSHOT_TTL {
            return Ok(current);
        }
        let _guard = self.refresh_lock.lock().await;
        let current = self.snapshot.load_full();
        if current.loaded_at.elapsed() < SNAPSHOT_TTL {
            return Ok(current);
        }
        let fresh = Arc::new(load_snapshot(&self.store).await?);
        let transitioned =
            !fresh.users_by_id.is_empty() && self.need_web_init.swap(false, Ordering::AcqRel);
        self.snapshot.store(fresh.clone());
        drop(_guard);
        if transitioned {
            self.output_sys_token().await;
        }
        Ok(fresh)
    }

    async fn force_refresh_snapshot(&self) -> Result<Arc<AuthSnapshot>, DbError> {
        let _guard = self.refresh_lock.lock().await;
        let fresh = Arc::new(load_snapshot(&self.store).await?);
        if !fresh.users_by_id.is_empty() {
            self.need_web_init.store(false, Ordering::Release);
        }
        self.snapshot.store(fresh.clone());
        Ok(fresh)
    }

    pub async fn output_sys_token(&self) {
        let Ok(_cred_lock) = CredentialFileLock::acquire(&self.home_path).await else {
            tracing::error!("failed to acquire credential file lock for landscape_api_token");
            return;
        };
        self.output_sys_token_locked().await;
    }

    async fn output_sys_token_locked(&self) {
        if let Some(ov) = &self.startup_override {
            if let Err(e) = write_sys_token_file(&self.home_path, &ov.signing_key, ov.user_id, 0) {
                tracing::error!("failed to write landscape_api_token: {e}");
            }
            return;
        }

        // Refresh snapshot under the credential lock so we always publish the latest
        // super-admin token_version; abort publication on refresh error rather than
        // risking overwriting a newer CLI token with stale cached credentials.
        let snap = match self.force_refresh_snapshot().await {
            Ok(fresh) => fresh,
            Err(e) => {
                tracing::error!(
                    "aborting landscape_api_token publication after snapshot refresh failure: {e}"
                );
                return;
            }
        };
        let super_admin = snap
            .users_by_id
            .values()
            .filter(|u| u.is_super_admin && !u.is_disabled)
            .min_by(|a, b| a.created_at.total_cmp(&b.created_at))
            .cloned();

        let Some(user) = super_admin else {
            let token_path = self.home_path.join(LANDSCAPE_SYS_TOKEN_FILE_ANME);
            let _ = std::fs::remove_file(token_path);
            return;
        };

        if let Err(e) = write_sys_token_file(
            &self.home_path,
            &snap.active_signing_key,
            user.id,
            user.token_version,
        ) {
            tracing::error!("failed to write landscape_api_token: {e}");
        }
    }

    pub async fn login(&self, username: &str, password: &str) -> Result<LoginResult, AuthError> {
        if username.is_empty() || username.len() > 256 || username.chars().count() > 64 {
            return Err(AuthError::InvalidUsernameOrPassword);
        }

        if let Some(ov) = &self.startup_override {
            let user_ok = username.as_bytes().ct_eq(ov.username.as_bytes());
            let pass_ok = password.as_bytes().ct_eq(ov.password.as_bytes());
            if bool::from(user_ok & pass_ok) {
                let token =
                    create_jwt(&ov.signing_key, ov.user_id, 0, SHORT_LOGIN_EXPIRE_TIME, false)?;
                return Ok(LoginResult {
                    success: true,
                    token,
                    nickname: ov.nickname.clone(),
                    must_change_password: false,
                });
            }
            return Err(AuthError::InvalidUsernameOrPassword);
        }

        let user = self.store.user_store().find_by_username(username).await.map_err(|e| {
            tracing::error!("database error during login: {e}");
            AuthError::ServiceUnavailable
        })?;

        let Some(user) = user else {
            let _ = verify_password_blocking(password.to_string(), DUMMY_PASSWORD_HASH.to_string())
                .await?;
            return Err(AuthError::InvalidUsernameOrPassword);
        };

        let ok = verify_password_blocking(password.to_string(), user.password_hash.clone()).await?;
        if !ok {
            return Err(AuthError::InvalidUsernameOrPassword);
        }

        if user.is_disabled {
            return Err(AuthError::UserDisabled);
        }

        // Obtain a fresh signing snapshot so we never sign with a revoked active key
        // and so the issued JWT is immediately accepted even after a CLI reset.
        let mut snap = self.snapshot_with_ttl().await.map_err(|e| {
            tracing::error!("failed to refresh auth snapshot during login: {e}");
            AuthError::ServiceUnavailable
        })?;
        let stale = snap
            .users_by_id
            .get(&user.id)
            .is_none_or(|cached| cached.token_version != user.token_version || cached.is_disabled);
        if stale {
            snap = self.force_refresh_snapshot().await.map_err(|e| {
                tracing::error!(
                    "failed to refresh auth snapshot for updated user during login: {e}"
                );
                AuthError::ServiceUnavailable
            })?;
        }
        let Some(current_user) = snap.users_by_id.get(&user.id) else {
            return Err(AuthError::InvalidUsernameOrPassword);
        };
        if current_user.is_disabled {
            return Err(AuthError::UserDisabled);
        }
        if current_user.token_version != user.token_version {
            return Err(AuthError::InvalidUsernameOrPassword);
        }

        let token = create_jwt(
            &snap.active_signing_key,
            current_user.id,
            current_user.token_version,
            if current_user.must_change_password {
                SHORT_LOGIN_EXPIRE_TIME
            } else {
                DEFAULT_EXPIRE_TIME
            },
            false,
        )?;
        Ok(LoginResult {
            success: true,
            token,
            nickname: current_user.display_nickname().to_string(),
            must_change_password: current_user.must_change_password,
        })
    }

    pub async fn init_admin(
        &self,
        req: InitAdminRequest,
    ) -> Result<LoginResult, ConfigUpdateError> {
        if !self.need_web_init() {
            return Err(AuthError::InitNotAvailable.into());
        }
        let (username, nickname) = req.validate_and_normalize()?;
        let _guard = self.write_lock.lock().await;
        if !self.need_web_init() {
            return Err(AuthError::InitNotAvailable.into());
        }
        let hash = hash_password_blocking(req.password).await?;
        let user = UserAccount::new_super_admin(username, nickname.clone(), hash, false);

        // Hold cross-process CredentialFileLock BEFORE starting the SQLite write
        // transaction so file cleanup and token publication serialize cleanly with CLI.
        let _cred_lock = CredentialFileLock::acquire(&self.home_path).await.map_err(DbError::Io)?;

        // Atomically verify `users` is still empty inside a SQLite write transaction
        // so concurrent CLI provisioning cannot result in two administrators.
        let inserted = self
            .store
            .insert_initial_admin_if_empty(
                user.clone(),
                AuthBootstrapState::new(AuthBootstrapSource::WebInit),
                || Ok(()),
            )
            .await?;

        self.need_web_init.store(false, Ordering::Release);
        if !inserted {
            self.force_refresh_snapshot().await?;
            return Err(AuthError::InitNotAvailable.into());
        }

        if let Err(e) = remove_initial_admin_password(&self.password_dir) {
            tracing::warn!(
                "failed to remove stale initial_admin_password after web initialization: {e}"
            );
        }
        let snap = match self.force_refresh_snapshot().await {
            Ok(fresh) => fresh,
            Err(e) => {
                tracing::error!(
                    "failed to refresh auth snapshot after web initialization commit: {e}"
                );
                let prev = self.snapshot.load_full();
                let mut next = (*prev).clone();
                next.users_by_id.insert(user.id, user.clone());
                next.loaded_at = Instant::now();
                let updated = Arc::new(next);
                self.snapshot.store(updated.clone());
                updated
            }
        };
        if let Err(e) = write_sys_token_file(
            &self.home_path,
            &snap.active_signing_key,
            user.id,
            user.token_version,
        ) {
            tracing::error!("failed to write landscape_api_token after web initialization: {e}");
        }

        let token = create_jwt(
            &snap.active_signing_key,
            user.id,
            user.token_version,
            DEFAULT_EXPIRE_TIME,
            false,
        )?;
        Ok(LoginResult {
            success: true,
            token,
            nickname,
            must_change_password: false,
        })
    }

    /// Verify a bearer/query JWT token against the cached (TTL-synced) snapshot.
    /// Returns the resolved [`AuthContext`] and an optional replacement token
    /// when the renewal interval has elapsed and the session is eligible.
    pub async fn verify_token(
        &self,
        token: &str,
    ) -> Result<(AuthContext, Option<String>), AuthError> {
        let now =
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as usize).unwrap_or(0);

        // In ephemeral startup override mode, ONLY tokens signed by this boot's
        // in-memory override key are accepted (ordinary DB tokens and prior override
        // tokens are rejected cleanly).
        if let Some(ov) = &self.startup_override {
            let Ok(token_data) = decode::<JwtClaims>(
                token,
                &DecodingKey::from_secret(ov.signing_key.secret.as_bytes()),
                &Validation::default(),
            ) else {
                return Err(AuthError::InvalidToken);
            };
            let claims = token_data.claims;
            let Ok(user_id) = Uuid::parse_str(&claims.sub) else {
                return Err(AuthError::InvalidToken);
            };
            if claims.ver != 0 || user_id != ov.user_id || now >= claims.exp {
                return Err(AuthError::InvalidToken);
            }
            let refreshed = if claims.should_refresh(now, SHORT_LOGIN_EXPIRE_TIME) {
                create_jwt(&ov.signing_key, ov.user_id, 0, SHORT_LOGIN_EXPIRE_TIME, false).ok()
            } else {
                None
            };
            return Ok((
                AuthContext {
                    user_id: ov.user_id,
                    username: ov.username.clone(),
                    nickname: ov.nickname.clone(),
                    is_super_admin: true,
                    token_version: 0,
                    startup_override: true,
                    must_change_password: false,
                    exp: claims.exp,
                    signing_key_id: ov.signing_key.id,
                },
                refreshed,
            ));
        }

        let (mut snap, snapshot_stale) = match self.snapshot_with_ttl().await {
            Ok(snap) => (snap, false),
            Err(e) => {
                tracing::error!("failed to refresh auth snapshot: {e}");
                let cached = self.snapshot.load_full();
                if cached.loaded_at.elapsed() >= MAX_STALE_SNAPSHOT_AGE {
                    return Err(AuthError::InvalidToken);
                }
                (cached, true)
            }
        };

        let (claims, mut signing_key_id) = snap.verify_signature(token)?;
        if now >= claims.exp {
            return Err(AuthError::InvalidToken);
        }
        let Ok(user_id) = Uuid::parse_str(&claims.sub) else {
            return Err(AuthError::InvalidToken);
        };

        let user = match snap.users_by_id.get(&user_id) {
            Some(user) if claims.ver <= user.token_version => Some(user),
            // Token passed cryptographic HMAC verification, but its user is missing or has a
            // newer `token_version` than our cached snapshot (e.g., `landscape auth reset-password`
            // ran on another process within the 2s TTL). Refresh once and fail closed on error.
            _ => {
                let fresh = self.force_refresh_snapshot().await.map_err(|e| {
                    tracing::error!("failed to refresh snapshot for newer token version: {e}");
                    AuthError::InvalidToken
                })?;
                // A restore can replace the signing keys along with the users.
                (_, signing_key_id) = fresh.verify_signature(token)?;
                snap = fresh;
                snap.users_by_id.get(&user_id)
            }
        };

        let Some(user) = user else {
            return Err(AuthError::UnauthorizedUser);
        };

        if user.is_disabled {
            return Err(AuthError::UserDisabled);
        }

        if user.token_version != claims.ver {
            return Err(AuthError::InvalidToken);
        }

        let refreshed = if !snapshot_stale
            && !user.must_change_password
            && claims.should_refresh(now, DEFAULT_EXPIRE_TIME)
        {
            create_jwt(
                &snap.active_signing_key,
                user.id,
                user.token_version,
                DEFAULT_EXPIRE_TIME,
                false,
            )
            .ok()
        } else {
            None
        };

        let ctx = AuthContext {
            user_id: user.id,
            username: user.username.clone(),
            nickname: user.display_nickname().to_string(),
            is_super_admin: user.is_super_admin,
            token_version: user.token_version,
            exp: claims.exp,
            startup_override: false,
            // Machine-local tokens are provisioned independently of password login.
            must_change_password: !claims.sys && user.must_change_password,
            signing_key_id,
        };

        Ok((ctx, refreshed))
    }

    /// Expiration must interrupt even a blocked refresh. Allow at most one
    /// revalidation period for each check, then close the privileged connection.
    pub async fn wait_for_session_end(&self, ctx: &AuthContext, period: Duration) {
        let remaining = UNIX_EPOCH
            .checked_add(Duration::from_secs(ctx.exp as u64))
            .and_then(|exp| exp.duration_since(SystemTime::now()).ok())
            .unwrap_or_default();
        let revalidate = async {
            let mut ticks = tokio::time::interval(period);
            loop {
                ticks.tick().await;
                if !matches!(
                    tokio::time::timeout(period, self.is_session_active(ctx)).await,
                    Ok(true)
                ) {
                    return;
                }
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(remaining) => {}
            _ = revalidate => {}
        }
    }

    /// Recheck an upgraded privileged connection against its original grant.
    pub async fn is_session_active(&self, ctx: &AuthContext) -> bool {
        if !ctx.is_super_admin || jsonwebtoken::get_current_timestamp() as usize >= ctx.exp {
            return false;
        }
        if let Some(ov) = &self.startup_override {
            return ctx.startup_override
                && ctx.token_version == 0
                && ctx.user_id == ov.user_id
                && ctx.signing_key_id == ov.signing_key.id;
        }
        if ctx.startup_override {
            return false;
        }
        let Ok(snap) = self.snapshot_with_ttl().await else { return false };
        snap.signing_keys.iter().any(|key| key.id == ctx.signing_key_id)
            && snap.users_by_id.get(&ctx.user_id).is_some_and(|user| {
                !user.is_disabled && user.is_super_admin && user.token_version == ctx.token_version
            })
    }

    /// Report the authenticated identity separately from the accounts it can recover.
    pub async fn session_info(
        &self,
        ctx: &AuthContext,
    ) -> Result<AuthSessionInfo, ConfigUpdateError> {
        if !self.is_session_active(ctx).await {
            return Err(AuthError::UnauthorizedUser.into());
        }
        let (mode, targets) = if ctx.startup_override {
            let targets = self
                .store
                .user_store()
                .enabled_admin_names()
                .await?
                .into_iter()
                .map(|(id, username)| AuthResetTarget { id, username })
                .collect();
            (AuthMode::Temporary, targets)
        } else {
            (AuthMode::Local, Vec::new())
        };
        Ok(AuthSessionInfo {
            mode,
            username: ctx.username.clone(),
            must_change_password: ctx.must_change_password,
            targets,
        })
    }

    /// Recover a local administrator using the current per-boot credential.
    /// The temporary identity can have a different name or no local row at all.
    pub async fn reset_local_password(
        &self,
        ctx: &AuthContext,
        request: ResetLocalPasswordRequest,
    ) -> Result<(), ConfigUpdateError> {
        let Some(credential) = &self.startup_override else {
            return Err(PasswordChangeError::TemporaryLoginRequired.into());
        };
        if !ctx.startup_override || !self.is_session_active(ctx).await {
            return Err(AuthError::UnauthorizedUser.into());
        }
        if !bool::from(request.current_password.as_bytes().ct_eq(credential.password.as_bytes())) {
            return Err(PasswordChangeError::TemporaryPasswordIncorrect.into());
        }
        let change = ChangePasswordRequest {
            current_password: request.current_password,
            new_password: request.new_password,
            confirm_password: request.confirm_password,
        };
        change.validate_new_password()?;

        let _guard = self.write_lock.lock().await;
        let user = self
            .store
            .user_store()
            .find_by_id(request.user_id)
            .await?
            .filter(|u| u.is_super_admin && !u.is_disabled)
            .ok_or(PasswordChangeError::ResetTargetUnavailable)?;
        if verify_password_blocking(change.new_password.clone(), user.password_hash.clone()).await?
        {
            return Err(PasswordChangeError::SamePassword.into());
        }
        self.save_admin_password(user, change.new_password).await
    }

    /// Change the password for `user_id` in SQLite.
    ///
    /// - Rejects when `admin_pass_overridden` is active (`ManagedExternally`).
    /// - Rejects disabled users (`UserDisabled`).
    /// - Uses atomic CAS on `(id, token_version, is_disabled = false)` with checked
    ///   version increment so concurrent CLI resets cannot be clobbered.
    /// - Increments `token_version` to immediately invalidate old JWTs.
    /// - Deletes `initial_admin_password` (if owned by this user).
    /// - Never modifies `landscape.toml`.
    pub async fn change_password(
        &self,
        user_id: Uuid,
        request: ChangePasswordRequest,
    ) -> Result<(), ConfigUpdateError> {
        let _guard = self.write_lock.lock().await;
        if self.startup_override.is_some() || self.runtime_auth.admin_pass_overridden {
            return Err(PasswordChangeError::ManagedExternally.into());
        }
        request.validate_new_password()?;

        let user = self
            .store
            .user_store()
            .find_by_id(user_id)
            .await?
            .ok_or(AuthError::UnauthorizedUser)?;

        if user.is_disabled {
            return Err(AuthError::UserDisabled.into());
        }

        let current_ok =
            verify_password_blocking(request.current_password, user.password_hash.clone()).await?;
        if !current_ok {
            return Err(PasswordChangeError::CurrentPasswordIncorrect.into());
        }

        self.save_admin_password(user, request.new_password).await
    }

    /// Both online password flows hold write_lock and verify their own credential
    /// before applying this version-checked update to the selected local account.
    async fn save_admin_password(
        &self,
        user: UserAccount,
        new_password: String,
    ) -> Result<(), ConfigUpdateError> {
        let new_hash = hash_password_blocking(new_password).await?;
        let next_ts = user.next_update_at(get_f64_timestamp());

        // Hold cross-process CredentialFileLock across CAS update + initial password
        // cleanup + sys token refresh (strict lock order: CredentialFileLock -> SQLite).
        let _cred_lock = CredentialFileLock::acquire(&self.home_path).await.map_err(DbError::Io)?;
        let updated = self
            .store
            .user_store()
            .update_password_cas(user.id, user.token_version, new_hash.clone(), next_ts)
            .await?;
        if !updated {
            return Err(DbError::Conflict.into());
        }

        // Immediately advance the cached user's token_version in memory so old JWTs
        // are rejected right away even if a subsequent DB refresh during sys-token
        // publication fails.
        if self.startup_override.is_none() {
            let _refresh_guard = self.refresh_lock.lock().await;
            let prev = self.snapshot.load_full();
            let mut next = (*prev).clone();
            if let Some(cached) = next.users_by_id.get_mut(&user.id)
                && cached.token_version == user.token_version
            {
                cached.token_version = user.token_version.saturating_add(1);
                cached.password_hash = new_hash;
                cached.must_change_password = false;
                cached.update_at = next_ts;
            }
            self.snapshot.store(Arc::new(next));
        }

        if let Err(e) = remove_initial_admin_password_for_user_version_locked(
            &self.password_dir,
            &user.username,
            user.token_version,
        ) {
            tracing::warn!("failed to remove initial_admin_password after password change: {e}");
        }

        // A local password reset must not switch the active temporary session,
        // replace its system token, or create a persistent signing key.
        if self.startup_override.is_none() {
            self.output_sys_token_locked().await;
        }
        Ok(())
    }

    pub fn store(&self) -> &LandscapeDBServiceProvider {
        &self.store
    }

    pub fn home_path(&self) -> &Path {
        &self.home_path
    }
}

/// Reset (or create, if the `users` table is empty) a user's password atomically against SQLite.
///
/// Works both offline and while `landscape-webserver` is running (SQLite WAL + atomic write
/// transaction + TTL/fresh-version snapshot sync).
pub async fn cli_reset_password(
    home_path: &Path,
    store: &LandscapeDBServiceProvider,
    target_user: Option<String>,
    explicit_password: Option<String>,
    enable: bool,
) -> Result<CliPasswordResetResult, AuthCliError> {
    let target_user = match target_user {
        Some(username) => {
            let trimmed = username.trim().to_string();
            validate_username(&trimmed)?;
            Some(trimmed)
        }
        None => None,
    };

    let (new_password, generated) = match explicit_password {
        Some(pass) => {
            validate_password_complexity(&pass)?;
            (pass, false)
        }
        None => (generate_random_password(), true),
    };

    let hash = hash_password_blocking(new_password.clone()).await?;

    // Acquire cross-process CredentialFileLock BEFORE starting the SQLite write
    // transaction and keep it held through commit/rollback restore so no concurrent
    // CLI reset or daemon token update can interleave or lose rollback state.
    let _cred_lock = CredentialFileLock::acquire(home_path).await?;
    let password_dir = database_password_dir(home_path, store).await?;
    let initial_path = initial_admin_password_path(&password_dir);
    let sys_token_path = home_path.join(LANDSCAPE_SYS_TOKEN_FILE_ANME);
    let existing_token = read_optional_file_bytes(&sys_token_path)?;
    let token = existing_token.as_deref().and_then(|bytes| std::str::from_utf8(bytes).ok());
    let startup_override_active = token.is_some_and(existing_sys_token_is_startup_override);
    // The daemon publishes one conventional system token per home. A CLI
    // targeting another database must never replace that daemon's token.
    let keys = store.list_valid_auth_signing_keys(JWT_SIGNING_KEY_PURPOSE).await?;
    let owns_token = existing_token.is_none()
        || token.is_some_and(|token| {
            keys.iter().any(|key| {
                decode::<JwtClaims>(
                    token.trim(),
                    &DecodingKey::from_secret(key.secret.as_bytes()),
                    &Validation::default(),
                )
                .is_ok_and(|jwt| jwt.claims.sys)
            })
        });
    let active_signing_key = keys.iter().find(|key| key.is_active && owns_token);
    let mut previous_initial_file: Option<Option<Vec<u8>>> = None;
    let mut token_written = false;

    let outcome = store
        .cli_reset_password_atomic(target_user, hash, generated, enable, |saved_user| {
            previous_initial_file = Some(read_optional_file_bytes(&initial_path)?);
            if generated {
                write_initial_admin_password(
                    &password_dir,
                    &saved_user.username,
                    saved_user.token_version,
                    &new_password,
                )?;
            } else {
                remove_initial_admin_password_for_user_version_locked(
                    &password_dir,
                    &saved_user.username,
                    saved_user.token_version,
                )?;
            }

            if saved_user.is_super_admin && !saved_user.is_disabled {
                if startup_override_active {
                    tracing::info!(
                        "leaving active startup-override landscape_api_token untouched during CLI reset-password"
                    );
                } else if let Some(active_key) = active_signing_key {
                    write_sys_token_file(
                        home_path,
                        active_key,
                        saved_user.id,
                        saved_user.token_version,
                    )?;
                    token_written = true;
                }
            }
            Ok(())
        })
        .await;

    let (saved_user, created) = match outcome {
        Ok(CliResetTxOutcome::Saved { user, created }) => (user, created),
        Ok(CliResetTxOutcome::NoEnabledAdmin) => return Err(AuthCliError::InvalidUsage(
            "No enabled super administrator. Pass --enable or --user <name> --enable to reactivate a disabled administrator.".into(),
        )),
        Ok(CliResetTxOutcome::UserNotFound(name)) => return Err(AuthCliError::UserNotFound(name)),
        Err(e) => {
            if let Some(prev) = previous_initial_file {
                restore_secret_file(&initial_path, prev.as_deref(), 0o600);
            }
            if token_written {
                restore_secret_file(&sys_token_path, existing_token.as_deref(), 0o400);
            }
            return Err(AuthCliError::Database(e));
        }
    };

    let nickname = saved_user.display_nickname().to_string();
    Ok(CliPasswordResetResult {
        username: saved_user.username,
        nickname,
        created,
        generated_password: generated.then_some(new_password),
        initial_password_path: initial_path,
        token_version: saved_user.token_version,
        startup_override_active,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::cli::web::WebCommArgs;
    use landscape_common::system::config::RuntimeConfig;
    use std::sync::atomic::AtomicUsize;

    fn runtime_for_dir(dir: &Path, args: WebCommArgs) -> RuntimeConfig {
        RuntimeConfig::new(WebCommArgs { config_dir: Some(dir.to_path_buf()), ..args })
    }

    async fn verify_fresh_login(
        auth: &AuthService,
        token: &str,
        started_at: u64,
        lifetime_secs: u64,
    ) -> AuthContext {
        let (ctx, refreshed) = auth.verify_token(token).await.unwrap();
        assert!(refreshed.is_none());
        let now = jsonwebtoken::get_current_timestamp();
        assert!((started_at + lifetime_secs..=now + lifetime_secs).contains(&(ctx.exp as u64)));
        ctx
    }

    #[test]
    fn login_refresh_interval_is_independent_of_token_lifetime() {
        for lifetime in [DEFAULT_EXPIRE_TIME, SHORT_LOGIN_EXPIRE_TIME] {
            let claims = JwtClaims {
                sub: "test".into(),
                ver: 1,
                exp: lifetime,
                sys: false,
            };
            assert!(!claims.should_refresh(30 * 60, lifetime));
            assert!(claims.should_refresh(30 * 60 + 1, lifetime));
            let system = JwtClaims { sys: true, ..claims };
            assert!(!system.should_refresh(lifetime - 1, lifetime));
        }
    }

    #[tokio::test]
    async fn bootstrap_generates_random_password_by_default_and_writes_0600_file() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let store = LandscapeDBServiceProvider::mem_test_db().await;

        let auth = AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store.clone())
            .await
            .unwrap();
        assert!(!auth.need_web_init());

        let record = read_initial_admin_password_record(dir.path()).unwrap().unwrap();
        assert_eq!(record.username.as_deref(), Some("root"));
        let initial_pass = record.password;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(initial_admin_password_path(dir.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let started_at = jsonwebtoken::get_current_timestamp();
        let login = auth.login("root", &initial_pass).await.unwrap();
        assert!(login.success);
        assert_eq!(login.nickname, DEFAULT_ADMIN_NICKNAME);

        let ctx = verify_fresh_login(&auth, &login.token, started_at, 3600).await;
        assert_eq!(ctx.username, "root");
        assert!(ctx.is_super_admin);
        assert!(ctx.must_change_password);
        let key = auth.snapshot.load().active_signing_key.clone();
        let expiring = create_jwt(&key, ctx.user_id, ctx.token_version, 60, false).unwrap();
        assert!(auth.verify_token(&expiring).await.unwrap().1.is_none());

        // Changing password invalidates old JWT and deletes initial_admin_password without creating landscape.toml
        auth.change_password(
            ctx.user_id,
            ChangePasswordRequest {
                current_password: initial_pass,
                new_password: "NewPassword123".into(),
                confirm_password: "NewPassword123".into(),
            },
        )
        .await
        .unwrap();

        assert!(read_initial_admin_password(dir.path()).unwrap().is_none());
        assert!(!dir.path().join(landscape_common::LAND_CONFIG).exists());
        assert!(matches!(auth.verify_token(&login.token).await, Err(AuthError::InvalidToken)));

        let started_at = jsonwebtoken::get_current_timestamp();
        let login2 = auth.login("root", "NewPassword123").await.unwrap();
        verify_fresh_login(&auth, &login2.token, started_at, 7 * 24 * 3600).await;
    }

    #[tokio::test]
    async fn bootstrap_rolls_back_generated_user_when_credential_file_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        // Blocking `initial_admin_password` with a directory makes `rename` fail.
        std::fs::create_dir(initial_admin_password_path(dir.path())).unwrap();

        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let store = LandscapeDBServiceProvider::mem_test_db().await;

        let err =
            AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store.clone()).await;
        assert!(err.is_err());
        assert_eq!(store.user_store().count().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn bootstrap_migrates_landscape_toml_readonly_for_rollback_compatibility() {
        let dir = tempfile::tempdir().unwrap();
        let toml_path = dir.path().join(landscape_common::LAND_CONFIG);
        let original_toml = "[auth]\nadmin_user = \"operator\"\nadmin_pass = \"LegacyPass123\"\n";
        std::fs::write(&toml_path, original_toml).unwrap();

        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let store = LandscapeDBServiceProvider::mem_test_db().await;

        let auth = AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store.clone())
            .await
            .unwrap();
        assert!(!auth.need_web_init());
        assert!(read_initial_admin_password(dir.path()).unwrap().is_none());

        let login = auth.login("operator", "LegacyPass123").await.unwrap();
        let (ctx, _) = auth.verify_token(&login.token).await.unwrap();
        auth.change_password(
            ctx.user_id,
            ChangePasswordRequest {
                current_password: "LegacyPass123".into(),
                new_password: "UpdatedPass456".into(),
                confirm_password: "UpdatedPass456".into(),
            },
        )
        .await
        .unwrap();

        // landscape.toml must remain untouched so rollback to 0.29.2 keeps working
        assert_eq!(std::fs::read_to_string(&toml_path).unwrap(), original_toml);

        // Rebooting with the same DB must NOT re-migrate the old password from landscape.toml
        let runtime2 = runtime_for_dir(dir.path(), WebCommArgs::default());
        let auth2 =
            AuthService::bootstrap(dir.path().to_path_buf(), runtime2.auth, store).await.unwrap();
        assert!(auth2.login("operator", "LegacyPass123").await.is_err());
        assert!(auth2.login("operator", "UpdatedPass456").await.is_ok());
    }

    #[tokio::test]
    async fn bootstrap_with_allow_web_init_waits_and_locks_after_first_init() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime_for_dir(
            dir.path(),
            WebCommArgs { allow_web_init: Some(true), ..Default::default() },
        );
        let store = LandscapeDBServiceProvider::mem_test_db().await;

        let auth = AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store.clone())
            .await
            .unwrap();
        assert!(auth.need_web_init());
        assert_eq!(store.user_store().count().await.unwrap(), 0);

        let started_at = jsonwebtoken::get_current_timestamp();
        let res = auth
            .init_admin(InitAdminRequest {
                username: "admin".into(),
                nickname: Some("Home Router".into()),
                password: "StrongPassword1".into(),
                confirm_password: "StrongPassword1".into(),
            })
            .await
            .unwrap();
        assert!(res.success);
        assert_eq!(res.nickname, "Home Router");
        assert!(!auth.need_web_init());
        verify_fresh_login(&auth, &res.token, started_at, 7 * 24 * 3600).await;

        // Second init attempt must be rejected with InitNotAvailable (404)
        let second = auth
            .init_admin(InitAdminRequest {
                username: "attacker".into(),
                nickname: None,
                password: "StrongPassword1".into(),
                confirm_password: "StrongPassword1".into(),
            })
            .await;
        assert!(matches!(second, Err(ConfigUpdateError::Auth(AuthError::InitNotAvailable))));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cross_process_init_admin_and_cli_reset_race_creates_only_one_admin() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cross_init.sqlite");
        let daemon_store = LandscapeDBServiceProvider::file_test_db(&db_path).await;
        let cli_store = LandscapeDBServiceProvider::file_test_db(&db_path).await;

        let runtime = runtime_for_dir(
            dir.path(),
            WebCommArgs { allow_web_init: Some(true), ..Default::default() },
        );
        let auth =
            AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, daemon_store.clone())
                .await
                .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let b1 = barrier.clone();
        let auth_clone = auth.clone();
        let web_task = tokio::spawn(async move {
            b1.wait().await;
            auth_clone
                .init_admin(InitAdminRequest {
                    username: "webadmin".into(),
                    nickname: Some("Web".into()),
                    password: "WebPassword123".into(),
                    confirm_password: "WebPassword123".into(),
                })
                .await
        });

        let b2 = barrier.clone();
        let home_path = dir.path().to_path_buf();
        let cli_task = tokio::spawn(async move {
            b2.wait().await;
            cli_reset_password(
                &home_path,
                &cli_store,
                Some("cliadmin".into()),
                Some("CliPassword123".into()),
                false,
            )
            .await
        });

        let (web_res, cli_res) = tokio::join!(web_task, cli_task);
        let web_ok = web_res.unwrap().is_ok();
        let cli_ok = cli_res.unwrap().is_ok();
        assert_eq!(web_ok as u8 + cli_ok as u8, 1);
        assert_eq!(daemon_store.user_store().count().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn override_migrates_permanent_user_and_backup_restores_without_override() {
        use crate::sys_service::config_service::LandscapeConfigService;

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(
            home.join(landscape_common::LAND_CONFIG),
            "[auth]\nadmin_user = 'legacy'\nadmin_pass = 'LegacyPass1'\nallow_web_init = true\n",
        )
        .unwrap();
        let cfg = runtime_for_dir(
            home,
            WebCommArgs {
                admin_user: Some("temporary".into()),
                admin_pass: Some("OverridePass1".into()),
                ..Default::default()
            },
        );
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth =
            AuthService::bootstrap(home.into(), cfg.auth.clone(), store.clone()).await.unwrap();
        assert!(auth.login("temporary", "OverridePass1").await.is_ok());
        assert!(auth.login("legacy", "LegacyPass1").await.is_err());
        assert!(!auth.is_web_init_available().await.unwrap());

        let service = LandscapeConfigService::new(cfg, store).await;
        let export = service.export_init_config().await.unwrap();
        assert_eq!(export.users.len(), 1);
        assert_eq!(export.users[0].username, "legacy");
        assert!(export.config.auth.admin_pass.is_none());
        let content = toml::to_string(&export).unwrap();
        assert!(!content.contains("LegacyPass1") && !content.contains("OverridePass1"));

        let restored = LandscapeDBServiceProvider::mem_test_db().await;
        let imported = crate::boot::parse_and_validate_init_config(&content).unwrap();
        let runtime = RuntimeConfig::new_with_file_config(
            WebCommArgs {
                config_dir: Some(home.into()),
                ..Default::default()
            },
            Some(imported.config.clone()),
        );
        restored.truncate_and_fit_from(Some(imported)).await.unwrap();
        let auth = AuthService::bootstrap(home.into(), runtime.auth, restored).await.unwrap();
        assert!(!auth.need_web_init());
        assert!(auth.login("legacy", "LegacyPass1").await.is_ok());
        assert!(auth.login("legacy", "OverridePass1").await.is_err());
    }

    #[tokio::test]
    async fn override_defers_web_setup_until_normal_boot() {
        let dir = tempfile::tempdir().unwrap();
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let args = WebCommArgs { allow_web_init: Some(true), ..Default::default() };
        let cfg = runtime_for_dir(
            dir.path(),
            WebCommArgs {
                admin_pass: Some("TempPass9".into()),
                ..args.clone()
            },
        );
        let auth =
            AuthService::bootstrap(dir.path().into(), cfg.auth, store.clone()).await.unwrap();
        assert_eq!(store.user_store().count().await.unwrap(), 0);
        assert!(!auth.check_need_web_init().await);
        assert!(!auth.is_web_init_available().await.unwrap());
        assert!(auth.login("root", "TempPass9").await.is_ok());
        let normal = runtime_for_dir(dir.path(), args);
        let auth = AuthService::bootstrap(dir.path().into(), normal.auth, store).await.unwrap();
        assert!(auth.is_web_init_available().await.unwrap());
    }

    #[tokio::test]
    async fn resetting_other_database_preserves_daemon_token_and_both_initial_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let runtime = runtime_for_dir(home, WebCommArgs::default());
        let primary = LandscapeDBServiceProvider::new(&runtime.store).await.unwrap();
        let daemon = AuthService::bootstrap(home.into(), runtime.auth, primary).await.unwrap();
        daemon.output_sys_token().await;
        let token_path = home.join(LANDSCAPE_SYS_TOKEN_FILE_ANME);
        let original_token = std::fs::read_to_string(&token_path).unwrap();
        let original = read_initial_admin_password(home).unwrap().unwrap();

        let other = LandscapeDBServiceProvider::file_test_db(&home.join("other.db")).await;
        other
            .ensure_active_auth_signing_key(JWT_SIGNING_KEY_PURPOSE, generate_signing_secret)
            .await
            .unwrap();
        let reset =
            cli_reset_password(home, &other, None, Some("OtherPass1".into()), false).await.unwrap();
        assert_eq!(reset.token_version, 1);
        assert_eq!(read_initial_admin_password(home).unwrap().unwrap(), original);
        let generated = cli_reset_password(home, &other, None, None, false).await.unwrap();
        assert_ne!(generated.initial_password_path, initial_admin_password_path(home));
        let other_dir = database_password_dir(home, &other).await.unwrap();
        assert_eq!(read_initial_admin_password(&other_dir).unwrap(), generated.generated_password);
        cli_reset_password(home, &other, None, Some("OtherPass2".into()), false).await.unwrap();
        assert!(read_initial_admin_password(&other_dir).unwrap().is_none());
        assert_eq!(read_initial_admin_password(home).unwrap().unwrap(), original);
        assert_eq!(std::fs::read_to_string(&token_path).unwrap(), original_token);
        assert!(daemon.verify_token(&original_token).await.is_ok());
    }

    #[tokio::test]
    async fn startup_pass_override_uses_per_boot_key_and_rejects_prior_override_and_db_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let store = LandscapeDBServiceProvider::mem_test_db().await;

        // Pre-existing custom super-admin "alice" in SQLite
        let alice_hash = hash_password("AlicePass123").unwrap();
        let alice = UserAccount::new_super_admin("alice".into(), "Alice".into(), alice_hash, false);
        store.user_store().insert(alice.clone()).await.unwrap();

        // Normal boot: mint an ordinary DB-backed JWT for alice
        let normal_runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let auth_db = AuthService::bootstrap(
            dir.path().to_path_buf(),
            normal_runtime.auth.clone(),
            store.clone(),
        )
        .await
        .unwrap();
        let db_login = auth_db.login("alice", "AlicePass123").await.unwrap();

        // Boot 1 with --pass TempPass9
        let ov1_runtime = runtime_for_dir(
            dir.path(),
            WebCommArgs {
                admin_pass: Some("TempPass9".into()),
                ..Default::default()
            },
        );
        let auth_ov1 =
            AuthService::bootstrap(dir.path().to_path_buf(), ov1_runtime.auth, store.clone())
                .await
                .unwrap();

        let started_at = jsonwebtoken::get_current_timestamp();
        let ov1_login = auth_ov1.login("alice", "TempPass9").await.unwrap();
        assert_eq!(ov1_login.nickname, "Alice");
        let ov1_ctx = verify_fresh_login(&auth_ov1, &ov1_login.token, started_at, 3600).await;
        assert_eq!(ov1_ctx.user_id, alice.id);
        let key = auth_ov1.snapshot.load().active_signing_key.clone();
        let expiring = create_jwt(&key, alice.id, 0, 60, false).unwrap();
        let started_at = jsonwebtoken::get_current_timestamp();
        let (_, renewed) = auth_ov1.verify_token(&expiring).await.unwrap();
        verify_fresh_login(&auth_ov1, &renewed.unwrap(), started_at, 3600).await;
        assert!(auth_ov1.is_session_active(&ov1_ctx).await);
        assert!(!auth_db.is_session_active(&ov1_ctx).await);
        // Ordinary DB JWT is rejected while override mode is active
        assert!(matches!(
            auth_ov1.verify_token(&db_login.token).await,
            Err(AuthError::InvalidToken)
        ));

        // WebUI change_password returns 409 ManagedExternally
        let err = auth_ov1
            .change_password(
                ov1_ctx.user_id,
                ChangePasswordRequest {
                    current_password: "TempPass9".into(),
                    new_password: "UpdatedPass1".into(),
                    confirm_password: "UpdatedPass1".into(),
                },
            )
            .await;
        assert!(matches!(
            err,
            Err(ConfigUpdateError::Password(PasswordChangeError::ManagedExternally))
        ));

        // Boot 2 with a DIFFERENT --pass TempPass10: tokens from Boot 1 must be rejected!
        let ov2_runtime = runtime_for_dir(
            dir.path(),
            WebCommArgs {
                admin_pass: Some("TempPass10".into()),
                ..Default::default()
            },
        );
        let auth_ov2 =
            AuthService::bootstrap(dir.path().to_path_buf(), ov2_runtime.auth, store.clone())
                .await
                .unwrap();
        assert!(matches!(
            auth_ov2.verify_token(&ov1_login.token).await,
            Err(AuthError::InvalidToken)
        ));
        assert!(!auth_ov2.is_session_active(&ov1_ctx).await);
        assert!(auth_ov2.login("alice", "TempPass10").await.is_ok());

        // SQLite still has ONLY "alice" with her original password
        let users = store.user_store().list().await.unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].username, "alice");

        // Reboot without --pass: override tokens are rejected, alice's original password works
        let auth_normal =
            AuthService::bootstrap(dir.path().to_path_buf(), normal_runtime.auth, store)
                .await
                .unwrap();
        assert!(matches!(
            auth_normal.verify_token(&ov1_login.token).await,
            Err(AuthError::InvalidToken)
        ));
        assert!(auth_normal.login("alice", "TempPass9").await.is_err());
        assert!(auth_normal.login("alice", "AlicePass123").await.is_ok());
    }

    #[tokio::test]
    async fn startup_pass_override_rejects_empty_and_oversized_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let store = LandscapeDBServiceProvider::mem_test_db().await;

        let empty_rt = runtime_for_dir(
            dir.path(),
            WebCommArgs {
                admin_pass: Some(String::new()),
                ..Default::default()
            },
        );
        assert!(
            AuthService::bootstrap(dir.path().to_path_buf(), empty_rt.auth, store.clone())
                .await
                .is_err()
        );

        let huge_rt = runtime_for_dir(
            dir.path(),
            WebCommArgs {
                admin_pass: Some("A".repeat(MAX_PASSWORD_BYTES + 1)),
                ..Default::default()
            },
        );
        assert!(
            AuthService::bootstrap(dir.path().to_path_buf(), huge_rt.auth, store).await.is_err()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cancelling_blocking_future_does_not_release_argon2_permit_early() {
        let sem = Arc::new(Semaphore::new(2));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));

        // Spawn 2 tasks that deterministically signal once they are INSIDE the blocking closure.
        let mut cancel_handles = Vec::new();
        for _ in 0..2 {
            let sem = sem.clone();
            let active = active.clone();
            let peak = peak.clone();
            let started_tx = started_tx.clone();
            let release_rx = release_rx.clone();
            cancel_handles.push(tokio::spawn(async move {
                let _ = run_bounded_blocking(sem, move || {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    let _ = started_tx.send(());
                    // Wait until test explicitly releases this blocking thread.
                    let _ = release_rx.lock().unwrap().recv();
                    active.fetch_sub(1, Ordering::SeqCst);
                })
                .await;
            }));
        }

        // Wait deterministically until BOTH blocking closures are actively executing.
        started_rx.recv().await.unwrap();
        started_rx.recv().await.unwrap();
        assert_eq!(sem.available_permits(), 0);

        // Cancel both awaiting async tasks while their blocking closures are still running.
        for h in cancel_handles {
            h.abort();
            let _ = h.await;
        }

        // Permits MUST still be held (0 available) because the blocking closures haven't exited!
        assert_eq!(sem.available_permits(), 0);

        // Queue a 3rd blocking task; it must NOT start until we release one of the cancelled closures.
        let sem3 = sem.clone();
        let active3 = active.clone();
        let peak3 = peak.clone();
        let t3 = tokio::spawn(async move {
            run_bounded_blocking(sem3, move || {
                let cur = active3.fetch_add(1, Ordering::SeqCst) + 1;
                peak3.fetch_max(cur, Ordering::SeqCst);
                active3.fetch_sub(1, Ordering::SeqCst);
            })
            .await
            .unwrap();
        });

        // Release both cancelled blocking threads so permits return and t3 completes.
        release_tx.send(()).unwrap();
        release_tx.send(()).unwrap();
        t3.await.unwrap();

        assert_eq!(
            peak.load(Ordering::SeqCst),
            2,
            "peak concurrent blocking ops exceeded semaphore bound"
        );
    }

    #[tokio::test]
    async fn verify_token_immediately_accepts_fresh_cli_sys_token_within_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth = AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store.clone())
            .await
            .unwrap();
        auth.output_sys_token().await;

        let old_sys_token =
            std::fs::read_to_string(dir.path().join(LANDSCAPE_SYS_TOKEN_FILE_ANME)).unwrap();
        assert!(auth.verify_token(&old_sys_token).await.is_ok());

        // CLI reset bumps token_version and rewrites landscape_api_token while daemon snapshot is still within 2s TTL
        cli_reset_password(dir.path(), &store, None, Some("FreshCliPass1".into()), false)
            .await
            .unwrap();
        let new_sys_token =
            std::fs::read_to_string(dir.path().join(LANDSCAPE_SYS_TOKEN_FILE_ANME)).unwrap();

        // Must succeed immediately without waiting for SNAPSHOT_TTL
        assert!(auth.verify_token(&new_sys_token).await.is_ok());
        // And now that snapshot refreshed, old sys token is rejected immediately too
        assert!(matches!(auth.verify_token(&old_sys_token).await, Err(AuthError::InvalidToken)));
    }

    #[tokio::test]
    async fn verify_token_suppresses_refresh_when_stale_and_fails_closed_after_max_age() {
        use landscape_database::repository::Repository;
        use sea_orm::ConnectionTrait;

        let dir = tempfile::tempdir().unwrap();
        // This test needs an unrestricted session eligible for renewal.
        std::fs::write(
            dir.path().join(landscape_common::LAND_CONFIG),
            "[auth]\nadmin_pass = 'AlreadyChanged1'\n",
        )
        .unwrap();
        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth = AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store.clone())
            .await
            .unwrap();
        let user = store.user_store().find_by_username("root").await.unwrap().unwrap();
        let active_key = auth.snapshot.load().active_signing_key.clone();

        // An unexpired local token from before the upgrade should renew for seven days.
        let expiring_token =
            create_jwt(&active_key, user.id, user.token_version, 3600, false).unwrap();
        let started_at = jsonwebtoken::get_current_timestamp();
        let (_, refreshed) = auth.verify_token(&expiring_token).await.unwrap();
        verify_fresh_login(&auth, &refreshed.unwrap(), started_at, 7 * 24 * 3600).await;

        // Break DB reads by dropping the `users` table so snapshot refresh fails.
        Repository::db(&store.user_store()).execute_unprepared("DROP TABLE users").await.unwrap();

        // Within MAX_STALE_SNAPSHOT_AGE (e.g. 5s old): still verifies, but suppresses renewal.
        let mut mild_stale = (*auth.snapshot.load_full()).clone();
        mild_stale.loaded_at = Instant::now() - (SNAPSHOT_TTL + Duration::from_secs(3));
        auth.snapshot.store(Arc::new(mild_stale));
        let (_, refreshed_while_stale) = auth.verify_token(&expiring_token).await.unwrap();
        assert!(refreshed_while_stale.is_none());

        // Beyond MAX_STALE_SNAPSHOT_AGE: must fail closed!
        let mut expired_stale = (*auth.snapshot.load_full()).clone();
        expired_stale.loaded_at =
            Instant::now() - (MAX_STALE_SNAPSHOT_AGE + Duration::from_secs(1));
        auth.snapshot.store(Arc::new(expired_stale));
        assert!(matches!(auth.verify_token(&expiring_token).await, Err(AuthError::InvalidToken)));
    }

    #[tokio::test]
    async fn disabled_user_cannot_change_password() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth = AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store.clone())
            .await
            .unwrap();
        let initial = read_initial_admin_password(dir.path()).unwrap().unwrap();
        let mut user = store.user_store().find_by_username("root").await.unwrap().unwrap();
        user.is_disabled = true;
        use landscape_common::database::store::InternalConfigStore;
        store.user_store().update_unchecked(user.clone()).await.unwrap();

        let err = auth
            .change_password(
                user.id,
                ChangePasswordRequest {
                    current_password: initial,
                    new_password: "NewPassword123".into(),
                    confirm_password: "NewPassword123".into(),
                },
            )
            .await;
        assert!(matches!(err, Err(ConfigUpdateError::Auth(AuthError::UserDisabled))));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_cli_resets_produce_distinct_versions_and_consistent_files() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join(landscape_common::LANDSCAPE_DB_SQLITE_NAME);
        let p1 = LandscapeDBServiceProvider::file_test_db(&db_path).await;
        let p2 = LandscapeDBServiceProvider::file_test_db(&db_path).await;
        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let auth = AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, p1.clone())
            .await
            .unwrap();
        auth.output_sys_token().await;

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let b1 = barrier.clone();
        let d1 = dir.path().to_path_buf();
        let p1_clone = p1.clone();
        let t1 = tokio::spawn(async move {
            b1.wait().await;
            cli_reset_password(&d1, &p1_clone, None, None, false).await.unwrap()
        });
        let b2 = barrier.clone();
        let d2 = dir.path().to_path_buf();
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            cli_reset_password(&d2, &p2, None, None, false).await.unwrap()
        });

        let (r1, r2) = tokio::join!(t1, t2);
        let (r1, r2) = (r1.unwrap(), r2.unwrap());
        let mut versions = vec![r1.token_version, r2.token_version];
        versions.sort();
        assert_eq!(versions, vec![2, 3]);

        let winner = if r1.token_version == 3 { r1 } else { r2 };
        let record = read_initial_admin_password_record(dir.path()).unwrap().unwrap();
        assert_eq!(record.token_version, Some(3));
        assert_eq!(Some(record.password.clone()), winner.generated_password);
        assert!(auth.login("root", &record.password).await.is_ok());

        // landscape_api_token on disk must match the winning token_version == 3
        let sys_token =
            std::fs::read_to_string(dir.path().join(LANDSCAPE_SYS_TOKEN_FILE_ANME)).unwrap();
        let (ctx, _) = auth.verify_token(&sys_token).await.unwrap();
        assert_eq!(ctx.token_version, 3);
    }

    #[tokio::test]
    async fn cli_reset_does_not_clobber_active_startup_override_sys_token() {
        let dir = tempfile::tempdir().unwrap();
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let base_rt = runtime_for_dir(dir.path(), WebCommArgs::default());
        let _auth = AuthService::bootstrap(dir.path().to_path_buf(), base_rt.auth, store.clone())
            .await
            .unwrap();

        let ov_rt = runtime_for_dir(
            dir.path(),
            WebCommArgs {
                admin_pass: Some("OverridePass1".into()),
                ..Default::default()
            },
        );
        let auth_ov = AuthService::bootstrap(dir.path().to_path_buf(), ov_rt.auth, store.clone())
            .await
            .unwrap();
        auth_ov.output_sys_token().await;
        let ov_sys_token =
            std::fs::read_to_string(dir.path().join(LANDSCAPE_SYS_TOKEN_FILE_ANME)).unwrap();

        let reset =
            cli_reset_password(dir.path(), &store, None, Some("CliResetNew1".into()), false)
                .await
                .unwrap();
        assert!(reset.startup_override_active);

        let sys_token_after =
            std::fs::read_to_string(dir.path().join(LANDSCAPE_SYS_TOKEN_FILE_ANME)).unwrap();
        assert_eq!(sys_token_after, ov_sys_token);
        assert!(auth_ov.verify_token(&sys_token_after).await.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_password_changes_only_accept_old_password_once() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth =
            AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store).await.unwrap();
        let previous = read_initial_admin_password(dir.path()).unwrap().unwrap();
        let login = auth.login("root", &previous).await.unwrap();
        let (ctx, _) = auth.verify_token(&login.token).await.unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let spawn_change = |password: &'static str| {
            let auth = auth.clone();
            let barrier = barrier.clone();
            let current_password = previous.clone();
            let uid = ctx.user_id;
            tokio::spawn(async move {
                barrier.wait().await;
                let res = auth
                    .change_password(
                        uid,
                        ChangePasswordRequest {
                            current_password,
                            new_password: password.into(),
                            confirm_password: password.into(),
                        },
                    )
                    .await;
                (password, res)
            })
        };

        let (first, second) =
            tokio::join!(spawn_change("PasswordOne1"), spawn_change("PasswordTwo2"));
        let mut accepted = Vec::new();
        for (pwd, res) in [first.unwrap(), second.unwrap()] {
            match res {
                Ok(()) => accepted.push(pwd),
                Err(ConfigUpdateError::Password(PasswordChangeError::CurrentPasswordIncorrect)) => {
                }
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert_eq!(accepted.len(), 1);
        assert!(auth.login("root", accepted[0]).await.is_ok());
    }

    #[tokio::test]
    async fn cli_reset_password_invalidates_old_jwt_and_writes_sys_token_in_web_init_mode() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime_for_dir(
            dir.path(),
            WebCommArgs { allow_web_init: Some(true), ..Default::default() },
        );
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth = AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store.clone())
            .await
            .unwrap();
        auth.output_sys_token().await;
        assert!(!dir.path().join(LANDSCAPE_SYS_TOKEN_FILE_ANME).exists());

        // Reset creates the admin user and writes landscape_api_token even though none existed yet
        let reset =
            cli_reset_password(dir.path(), &store, None, Some("CliResetPass9".into()), false)
                .await
                .unwrap();
        assert!(reset.created);
        assert_eq!(reset.username, "root");
        assert!(dir.path().join(LANDSCAPE_SYS_TOKEN_FILE_ANME).is_file());

        let login1 = auth.login("root", "CliResetPass9").await.unwrap();
        assert!(auth.verify_token(&login1.token).await.is_ok());
        assert!(!auth.need_web_init());

        // Second CLI reset invalidates login1 immediately on next login/refresh
        cli_reset_password(dir.path(), &store, None, Some("CliResetPass10".into()), false)
            .await
            .unwrap();
        let login2 = auth.login("root", "CliResetPass10").await.unwrap();
        assert!(auth.verify_token(&login2.token).await.is_ok());
        assert!(matches!(auth.verify_token(&login1.token).await, Err(AuthError::InvalidToken)));
    }

    #[tokio::test]
    async fn stalled_session_refresh_cannot_outlive_expiration_or_check_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth = AuthService::bootstrap(dir.path().into(), runtime.auth, store).await.unwrap();
        let pass = read_initial_admin_password(dir.path()).unwrap().unwrap();
        let login = auth.login("root", &pass).await.unwrap();
        let (mut ctx, _) = auth.verify_token(&login.token).await.unwrap();

        let _blocked = auth.refresh_lock.lock().await;
        let mut stale = (*auth.snapshot.load_full()).clone();
        stale.loaded_at = Instant::now() - SNAPSHOT_TTL;
        auth.snapshot.store(Arc::new(stale));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), auth.is_session_active(&ctx))
                .await
                .is_err()
        );

        // A long-lived grant must still close on the check timeout.
        tokio::time::timeout(
            Duration::from_secs(1),
            auth.wait_for_session_end(&ctx, Duration::from_millis(30)),
        )
        .await
        .expect("stalled refresh was not bounded");

        // Expiration must interrupt the check even before its own timeout.
        ctx.exp = jsonwebtoken::get_current_timestamp() as usize + 1;
        tokio::time::timeout(
            Duration::from_secs(2),
            auth.wait_for_session_end(&ctx, Duration::from_secs(10)),
        )
        .await
        .expect("expired session remained open during refresh");
    }

    #[tokio::test]
    async fn refreshed_user_version_cannot_authorize_a_revoked_signing_key() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth =
            AuthService::bootstrap(dir.path().into(), runtime.auth, store.clone()).await.unwrap();
        let user = store.user_store().find_by_username("root").await.unwrap().unwrap();
        let key = auth.snapshot.load().active_signing_key.clone();
        let token = create_jwt(&key, user.id, user.token_version + 1, 60, false).unwrap();
        let current = create_jwt(&key, user.id, user.token_version, 60, false).unwrap();
        let (mut ctx, _) = auth.verify_token(&current).await.unwrap();
        assert!(auth.is_session_active(&ctx).await);
        ctx.exp = 0;
        assert!(!auth.is_session_active(&ctx).await);

        assert!(
            store
                .user_store()
                .update_password_cas(
                    user.id,
                    user.token_version,
                    user.password_hash,
                    get_f64_timestamp()
                )
                .await
                .unwrap()
        );
        assert!(store.revoke_auth_signing_key(key.id).await.unwrap());
        // Our cached key verifies the HMAC, but refreshing for the newer version
        // must reject it before granting a session or minting a replacement.
        assert!(matches!(auth.verify_token(&token).await, Err(AuthError::InvalidToken)));
        assert_ne!(auth.snapshot.load().active_signing_key.id, key.id);
    }

    #[tokio::test]
    async fn invalid_init_request_does_not_wait_for_writer() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime_for_dir(
            dir.path(),
            WebCommArgs { allow_web_init: Some(true), ..Default::default() },
        );
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth = AuthService::bootstrap(dir.path().into(), runtime.auth, store).await.unwrap();
        let _lock = auth.write_lock.lock().await;
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            auth.init_admin(InitAdminRequest {
                username: "admin".into(),
                nickname: None,
                password: "weak".into(),
                confirm_password: "weak".into(),
            }),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(ConfigUpdateError::Auth(AuthError::Password(_)))));
    }

    #[tokio::test]
    async fn startup_override_never_creates_persistent_signing_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = LandscapeDBServiceProvider::mem_test_db().await;

        // Rejected empty override must not mutate SQLite auth_signing_keys.
        let bad_rt = runtime_for_dir(
            dir.path(),
            WebCommArgs {
                admin_pass: Some(String::new()),
                ..Default::default()
            },
        );
        assert!(
            AuthService::bootstrap(dir.path().to_path_buf(), bad_rt.auth, store.clone())
                .await
                .is_err()
        );
        assert!(
            store.get_active_auth_signing_key(JWT_SIGNING_KEY_PURPOSE).await.unwrap().is_none()
        );

        // Valid ephemeral override must also keep SQLite auth_signing_keys untouched.
        let ov_rt = runtime_for_dir(
            dir.path(),
            WebCommArgs {
                admin_pass: Some("EphemeralPass1".into()),
                ..Default::default()
            },
        );
        let auth_ov = AuthService::bootstrap(dir.path().to_path_buf(), ov_rt.auth, store.clone())
            .await
            .unwrap();
        assert!(
            store.get_active_auth_signing_key(JWT_SIGNING_KEY_PURPOSE).await.unwrap().is_none()
        );

        let initial = read_initial_admin_password(dir.path()).unwrap().unwrap();
        assert_ne!(initial, "EphemeralPass1");
        assert!(auth_ov.login("root", &initial).await.is_err());
        let saved = store.user_store().find_by_username("root").await.unwrap().unwrap();
        assert!(verify_password(&initial, &saved.password_hash));
        assert!(!verify_password("EphemeralPass1", &saved.password_hash));

        // Override login/verification and CLI override detection still work without a DB signing key.
        let login = auth_ov.login("root", "EphemeralPass1").await.unwrap();
        assert!(auth_ov.verify_token(&login.token).await.is_ok());
        auth_ov.output_sys_token().await;

        let reset =
            cli_reset_password(dir.path(), &store, None, Some("ResetAfterOv1".into()), false)
                .await
                .unwrap();
        assert!(reset.startup_override_active);
    }

    #[tokio::test]
    async fn web_init_succeeds_even_when_sys_token_publication_fails_after_commit() {
        let dir = tempfile::tempdir().unwrap();
        // Make the sys-token destination unwritable by placing a directory at its path.
        std::fs::create_dir_all(dir.path().join(LANDSCAPE_SYS_TOKEN_FILE_ANME)).unwrap();

        let runtime = runtime_for_dir(
            dir.path(),
            WebCommArgs { allow_web_init: Some(true), ..Default::default() },
        );
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth =
            AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store).await.unwrap();
        assert!(auth.need_web_init());

        let result = auth
            .init_admin(InitAdminRequest {
                username: "admin".into(),
                nickname: Some("Router Admin".into()),
                password: "StrongInit123".into(),
                confirm_password: "StrongInit123".into(),
            })
            .await
            .expect("committed web init must not fail on ancillary sys-token write error");
        assert!(result.success);
        assert!(!auth.need_web_init());
        let (ctx, _) = auth.verify_token(&result.token).await.unwrap();
        assert_eq!(ctx.username, "admin");
        assert!(ctx.is_super_admin);
    }

    #[tokio::test]
    async fn login_refreshes_expired_snapshot_after_signing_key_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime_for_dir(dir.path(), WebCommArgs::default());
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth = AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store.clone())
            .await
            .unwrap();
        let pass = read_initial_admin_password(dir.path()).unwrap().unwrap();
        let old_key_id = auth.snapshot.load().active_signing_key.id;

        // Revoke the active key while the daemon's cached snapshot is expired.
        assert!(store.revoke_auth_signing_key(old_key_id).await.unwrap());
        let mut stale = (*auth.snapshot.load_full()).clone();
        stale.loaded_at = Instant::now() - SNAPSHOT_TTL - Duration::from_secs(1);
        auth.snapshot.store(Arc::new(stale));

        let login = auth.login("root", &pass).await.unwrap();
        assert_ne!(auth.snapshot.load().active_signing_key.id, old_key_id);
        let (ctx, _) = auth.verify_token(&login.token).await.unwrap();
        assert_eq!(ctx.username, "root");
    }

    const TEMPORARY_PASSWORD: &str = "TemporaryPass1";

    async fn temporary_session(
        home: &Path,
        store: &LandscapeDBServiceProvider,
    ) -> (AuthService, String, AuthContext) {
        let runtime = runtime_for_dir(
            home,
            WebCommArgs {
                admin_user: Some("recovery".into()),
                admin_pass: Some(TEMPORARY_PASSWORD.into()),
                allow_web_init: Some(true),
                ..Default::default()
            },
        );
        let auth = AuthService::bootstrap(home.into(), runtime.auth, store.clone()).await.unwrap();
        let token = auth.login("recovery", TEMPORARY_PASSWORD).await.unwrap().token;
        let (ctx, _) = auth.verify_token(&token).await.unwrap();
        (auth, token, ctx)
    }

    fn local_reset_request(user_id: Uuid, new_password: &str) -> ResetLocalPasswordRequest {
        ResetLocalPasswordRequest {
            user_id,
            current_password: TEMPORARY_PASSWORD.into(),
            new_password: new_password.into(),
            confirm_password: new_password.into(),
        }
    }

    #[tokio::test]
    async fn temporary_reset_changes_only_the_selected_admin_and_preserves_temporary_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let runtime = runtime_for_dir(home, WebCommArgs::default());
        let local =
            AuthService::bootstrap(home.into(), runtime.auth.clone(), store.clone()).await.unwrap();
        let initial = read_initial_admin_password(home).unwrap().unwrap();
        let old_token = local.login("root", &initial).await.unwrap().token;
        let (owner, _) = local.verify_token(&old_token).await.unwrap();
        let users = store.user_store();
        // A reset that silently selected the oldest administrator would change Alice.
        let mut alice = UserAccount::new_super_admin(
            "alice".into(),
            "Alice".into(),
            hash_password("AlicePass1").unwrap(),
            false,
        );
        alice.created_at = 1.0;
        let alice = users.insert(alice).await.unwrap().new;
        let info = local.session_info(&owner).await.unwrap();
        assert_eq!(info.mode, AuthMode::Local);
        assert_eq!(info.username, "root");
        assert!(info.targets.is_empty());
        assert!(matches!(
            local.reset_local_password(&owner, local_reset_request(alice.id, "UpdatedPass1")).await,
            Err(ConfigUpdateError::Password(PasswordChangeError::TemporaryLoginRequired))
        ));
        drop(local);

        let (auth, token, ctx) = temporary_session(home, &store).await;
        let info = auth.session_info(&ctx).await.unwrap();
        assert_eq!(info.mode, AuthMode::Temporary);
        assert_eq!(info.username, "recovery");
        assert_ne!(ctx.user_id, owner.user_id);
        let mut targets: Vec<_> =
            info.targets.iter().map(|user| (user.username.as_str(), user.id)).collect();
        targets.sort_unstable();
        assert_eq!(targets, [("alice", alice.id), ("root", owner.user_id)]);

        auth.output_sys_token().await;
        let path = home.join(LANDSCAPE_SYS_TOKEN_FILE_ANME);
        let system_token = std::fs::read_to_string(&path).unwrap();
        auth.reset_local_password(&ctx, local_reset_request(owner.user_id, "UpdatedPass1"))
            .await
            .unwrap();
        let updated = users.find_by_id(owner.user_id).await.unwrap().unwrap();
        assert_eq!(updated.token_version, owner.token_version + 1);
        assert!(!updated.must_change_password);
        assert!(read_initial_admin_password(home).unwrap().is_none());
        assert_eq!(users.find_by_id(alice.id).await.unwrap().unwrap(), alice);
        assert_eq!(users.count().await.unwrap(), 2);
        assert_eq!(std::fs::read_to_string(path).unwrap(), system_token);
        assert!(auth.verify_token(&system_token).await.is_ok());
        assert!(auth.verify_token(&token).await.is_ok());
        assert!(auth.login("recovery", TEMPORARY_PASSWORD).await.is_ok());
        assert!(auth.login("root", "UpdatedPass1").await.is_err());

        let local = AuthService::bootstrap(home.into(), runtime.auth, store).await.unwrap();
        assert!(local.verify_token(&old_token).await.is_err());
        assert!(local.login("root", &initial).await.is_err());
        assert!(local.login("root", "UpdatedPass1").await.is_ok());
    }

    #[tokio::test]
    async fn temporary_reset_rejects_ineligible_targets_and_invalid_passwords_without_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let users = store.user_store();
        let hash = hash_password("LocalPass1").unwrap();
        let account = |name: &str| {
            UserAccount::new_super_admin(name.into(), name.into(), hash.clone(), false)
        };
        let admin = account("admin");
        let mut disabled = account("disabled");
        disabled.is_disabled = true;
        let mut regular = account("viewer");
        regular.is_super_admin = false;
        let id = admin.id;
        let unavailable = [disabled.id, regular.id, Uuid::new_v4()];
        users.insert_many(vec![admin, disabled, regular]).await.unwrap();
        let before = users.list().await.unwrap();
        let (auth, _, ctx) = temporary_session(dir.path(), &store).await;
        let info = auth.session_info(&ctx).await.unwrap();
        assert_eq!(info.targets.len(), 1);
        assert_eq!(info.targets[0].id, id);
        for target in unavailable {
            assert!(matches!(
                auth.reset_local_password(&ctx, local_reset_request(target, "UpdatedPass1")).await,
                Err(ConfigUpdateError::Password(PasswordChangeError::ResetTargetUnavailable))
            ));
        }

        let mut wrong = local_reset_request(id, "UpdatedPass1");
        wrong.current_password = "LocalPass1".into();
        assert!(matches!(
            auth.reset_local_password(&ctx, wrong).await,
            Err(ConfigUpdateError::Password(PasswordChangeError::TemporaryPasswordIncorrect))
        ));
        let mut mismatch = local_reset_request(id, "UpdatedPass1");
        mismatch.confirm_password = "DifferentPass1".into();
        assert!(matches!(
            auth.reset_local_password(&ctx, mismatch).await,
            Err(ConfigUpdateError::Password(PasswordChangeError::PasswordMismatch))
        ));
        assert!(matches!(
            auth.reset_local_password(&ctx, local_reset_request(id, "weak")).await,
            Err(ConfigUpdateError::Password(PasswordChangeError::PasswordTooWeak))
        ));
        for reused in ["LocalPass1", TEMPORARY_PASSWORD] {
            assert!(matches!(
                auth.reset_local_password(&ctx, local_reset_request(id, reused)).await,
                Err(ConfigUpdateError::Password(PasswordChangeError::SamePassword))
            ));
        }
        let (restarted, _, _) = temporary_session(dir.path(), &store).await;
        assert!(restarted.session_info(&ctx).await.is_err());
        assert!(matches!(
            restarted.reset_local_password(&ctx, local_reset_request(id, "UpdatedPass1")).await,
            Err(ConfigUpdateError::Auth(AuthError::UnauthorizedUser))
        ));
        assert_eq!(users.list().await.unwrap(), before);
    }

    #[tokio::test]
    async fn temporary_reset_with_no_local_admin_does_not_provision_an_account() {
        let dir = tempfile::tempdir().unwrap();
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let (auth, _, ctx) = temporary_session(dir.path(), &store).await;
        assert!(auth.session_info(&ctx).await.unwrap().targets.is_empty());
        assert!(matches!(
            auth.reset_local_password(&ctx, local_reset_request(ctx.user_id, "UpdatedPass1")).await,
            Err(ConfigUpdateError::Password(PasswordChangeError::ResetTargetUnavailable))
        ));
        assert_eq!(store.user_store().count().await.unwrap(), 0);
        assert!(read_initial_admin_password(dir.path()).unwrap().is_none());
    }

    #[tokio::test]
    async fn temporary_login_uses_enabled_admin_and_recovery_survives_database_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let cfg = runtime_for_dir(
            home,
            WebCommArgs {
                admin_pass: Some(TEMPORARY_PASSWORD.into()),
                ..Default::default()
            },
        );
        let store = LandscapeDBServiceProvider::new(&cfg.store).await.unwrap();
        let hash = hash_password("LocalPass1").unwrap();
        let mut old = UserAccount::new_super_admin("old".into(), "Old".into(), hash.clone(), false);
        old.is_disabled = true;
        old.created_at = 1.0;
        let enabled = UserAccount::new_super_admin("ops".into(), "Ops".into(), hash, true);
        let id = enabled.id;
        store.user_store().insert_many(vec![old, enabled]).await.unwrap();
        let auth = AuthService::bootstrap(home.into(), cfg.auth, store.clone()).await.unwrap();
        assert!(auth.login("old", TEMPORARY_PASSWORD).await.is_err());
        let login = auth.login("ops", TEMPORARY_PASSWORD).await.unwrap();
        let (ctx, _) = auth.verify_token(&login.token).await.unwrap();
        auth.reset_local_password(&ctx, local_reset_request(id, "UpdatedPass1")).await.unwrap();
        assert!(store.list_auth_signing_keys(JWT_SIGNING_KEY_PURPOSE).await.unwrap().is_empty());
        drop(auth);
        drop(store);

        let local = runtime_for_dir(home, WebCommArgs::default());
        let db = LandscapeDBServiceProvider::new(&local.store).await.unwrap();
        let auth = AuthService::bootstrap(home.into(), local.auth, db).await.unwrap();
        assert!(auth.verify_token(&login.token).await.is_err());
        assert!(auth.login("ops", TEMPORARY_PASSWORD).await.is_err());
        assert!(auth.login("ops", "UpdatedPass1").await.is_ok());
    }
}
