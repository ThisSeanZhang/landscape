use std::ffi::OsString;
use std::io::{self, BufRead};
use std::path::Path;

use clap::{CommandFactory, parser::ValueSource};
use landscape::sys_service::auth_service::{
    AuthCliError, CredentialFileLock, cli_reset_password, initial_admin_password_path,
    read_initial_admin_password_record,
};
use landscape_common::cli::auth::{AuthAction, AuthArgs};
use landscape_common::cli::web::WebCommArgs;
use landscape_common::system::config::{StoreRuntimeConfig, config_toml_diagnostic};
use landscape_common::system::store::sqlite_file_path_from_url;
use landscape_common::{LAND_CONFIG, LANDSCAPE_DB_SQLITE_NAME};
use landscape_database::provider::{AuthInspection, LandscapeDBServiceProvider};

/// Detect `--user` / `--pass` flags supplied on the command line *before* the
/// `auth` subcommand (regardless of whether `LANDSCAPE_ADMIN_USER`/`PASS` env
/// vars are also set).
pub(crate) fn has_shadowed_auth_flags_in_argv<I, S>(argv: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: Into<OsString> + Clone,
{
    // The literal "auth" can also be an option value, e.g. --config-dir auth.
    // Ask clap for the top-level sources, independently of subcommand flags and env.
    let Ok(matches) = WebCommArgs::command().try_get_matches_from(argv) else {
        return true;
    };
    ["admin_user", "admin_pass"]
        .iter()
        .any(|id| matches.value_source(id) == Some(ValueSource::CommandLine))
}

fn read_auth_config(home_path: &Path) -> Result<toml::Table, AuthCliError> {
    let path = home_path.join(LAND_CONFIG);
    // Treat a dangling configuration symlink as a read error.
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(toml::Table::new()),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    if !path.metadata()?.is_file() {
        return Err(AuthCliError::InvalidUsage(format!(
            "Expected a configuration file at {}",
            path.display()
        )));
    }
    let raw = std::fs::read_to_string(&path)?;
    toml::from_str(&raw).map_err(|e| {
        AuthCliError::InvalidUsage(format!(
            "{} in {}. Correct the file or specify --db_url.",
            config_toml_diagnostic(&raw, e.span()),
            path.display()
        ))
    })
}

/// Resolve the same DB as the daemon without creating it. The daemon's startup
/// parser can repair a bad store block by selecting the default DB, which is
/// unsafe for credential inspection and mutation.
fn auth_store(
    home_path: &Path,
    args: &WebCommArgs,
) -> Result<(StoreRuntimeConfig, bool), AuthCliError> {
    let config = match read_auth_config(home_path) {
        Ok(config) => config,
        Err(_) if args.database_path.is_some() => toml::Table::new(),
        Err(e) => return Err(e),
    };
    let allow_web_init = args
        .allow_web_init
        .or_else(|| config.get("auth")?.get("allow_web_init")?.as_bool())
        .unwrap_or(false);
    // clap already gives --db_url priority over DATABASE_URL. Only consult the
    // store block if neither is present, and ignore unrelated type errors.
    let database_path = if let Some(url) = &args.database_path {
        url.clone()
    } else {
        let invalid_store = || {
            AuthCliError::InvalidUsage(format!(
                "Invalid [store] or store.database_path in {LAND_CONFIG}. Correct the file or specify --db_url."
            ))
        };
        let store =
            config.get("store").map(|s| s.as_table().ok_or_else(invalid_store)).transpose()?;
        match store.and_then(|s| s.get("database_path")) {
            Some(value) => value.as_str().ok_or_else(invalid_store)?.to_owned(),
            None => {
                format!("sqlite://{}?mode=rwc", home_path.join(LANDSCAPE_DB_SQLITE_NAME).display())
            }
        }
    };
    // SQLite interprets nested file: URIs a second time, including file::memory:.
    if sqlite_file_path_from_url(&database_path)
        .is_none_or(|path| path.to_string_lossy().starts_with("file:"))
    {
        return Err(AuthCliError::InvalidUsage(
            "Authentication commands require a persistent SQLite database file. Check --db_url, DATABASE_URL or store.database_path.".into(),
        ));
    }
    Ok((StoreRuntimeConfig { database_path }, allow_web_init))
}

/// Entrypoint for `landscape auth ...`.
///
/// Crucially, `landscape auth info` avoids creating `landscape_db.sqlite` on an
/// uninitialized device so running it before first boot never suppresses `--auto`.
pub async fn run_cli(
    home_path: &Path,
    args: &WebCommArgs,
    auth_args: &AuthArgs,
) -> Result<(), AuthCliError> {
    let raw_argv: Vec<_> = std::env::args_os().collect();
    run_cli_with_argv(home_path, args, auth_args, &raw_argv).await
}

pub(crate) async fn run_cli_with_argv(
    home_path: &Path,
    args: &WebCommArgs,
    auth_args: &AuthArgs,
    raw_argv: &[OsString],
) -> Result<(), AuthCliError> {
    if std::env::var_os("LANDSCAPE_ADMIN_PASS").is_some() {
        eprintln!(
            "Warning: LANDSCAPE_ADMIN_PASS is set. If the daemon also uses it, sign in with the temporary password. You can reset a local administrator password in the WebUI."
        );
    }

    match &auth_args.action {
        AuthAction::Info => run_info(home_path, args).await,
        AuthAction::ResetPassword { user, pass, stdin, enable } => {
            // Detect top-level `--user` / `--pass` passed before `auth reset-password` so
            // clap flag shadowing never silently resets the default super-admin to a random password,
            // even when `LANDSCAPE_ADMIN_USER` / `LANDSCAPE_ADMIN_PASS` is also set in env/.env.
            if (args.admin_user.is_some() || args.admin_pass.is_some())
                && has_shadowed_auth_flags_in_argv(raw_argv)
            {
                return Err(AuthCliError::InvalidUsage(
                    "Place --user / --pass after `auth reset-password`, e.g.: `landscape auth reset-password --user <username> --pass <password>`."
                        .to_string(),
                ));
            }

            let explicit_password = if *stdin {
                let mut line = String::new();
                io::stdin().lock().read_line(&mut line)?;
                let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
                Some(trimmed)
            } else {
                pass.clone()
            };

            // Validate supplied credentials BEFORE opening/creating SQLite so a failed
            // pre-boot CLI invocation never creates an empty database that blocks `--auto`.
            let validated_user = match user {
                Some(raw) => {
                    let trimmed = raw.trim().to_string();
                    landscape_common::system::auth::password::validate_username(&trimmed)?;
                    Some(trimmed)
                }
                None => None,
            };
            if let Some(ref pwd) = explicit_password {
                landscape_common::system::auth::password::validate_password_complexity(pwd)?;
            }

            let _startup_lock =
                landscape::sys_service::auth_service::StartupLock::acquire(home_path).await?;
            let (config, _) = auth_store(home_path, args)?;
            let store = LandscapeDBServiceProvider::new(&config).await?;
            run_reset_password(home_path, &store, validated_user, explicit_password, *enable).await
        }
    }
}

fn print_uninitialized_info(allow_web_init: bool) {
    println!("Database has not been initialized yet (no users exist).");
    if allow_web_init {
        println!(
            "Web initialization is enabled (allow_web_init = true). Start landscape-webserver and open the WebUI to create the initial administrator account, or run `landscape auth reset-password`."
        );
    } else {
        println!(
            "Start landscape-webserver to auto-generate an initial administrator password, or run `landscape auth reset-password` now."
        );
    }
}

async fn run_info(home_path: &Path, args: &WebCommArgs) -> Result<(), AuthCliError> {
    let (config, allow_web_init) = auth_store(home_path, args)?;

    // Writers create the lock before changing either resource and never remove it.
    // If the first writer appeared during an unlocked read, repeat under its lock.
    let mut lock = CredentialFileLock::acquire_existing(home_path).await?;
    let (inspection, password_dir, initial_record) = loop {
        let inspection = LandscapeDBServiceProvider::inspect_auth(&config.database_path).await?;
        let mut dir = home_path.to_path_buf();
        let mut record = None;
        if matches!(&inspection, AuthInspection::Users(users) if !users.is_empty())
            && let Some(path) = sqlite_file_path_from_url(&config.database_path)
        {
            dir = landscape::sys_service::auth_service::initial_password_dir(home_path, &path)?;
            record = read_initial_admin_password_record(&dir)?;
            // Older custom databases used the shared path. The account and
            // password are verified against the selected DB before display.
            if record.is_none() && dir != home_path {
                dir = home_path.to_path_buf();
                record = read_initial_admin_password_record(&dir)?;
            }
        }
        if lock.is_none() {
            lock = CredentialFileLock::acquire_existing(home_path).await?;
            if lock.is_some() {
                continue;
            }
        }
        break (inspection, dir, record);
    };

    let users = match inspection {
        AuthInspection::Missing => {
            print_uninitialized_info(allow_web_init);
            vec![]
        }
        AuthInspection::LegacySchema => {
            println!("Legacy database schema has no auth tables. No migrations were applied.");
            vec![]
        }
        AuthInspection::Users(users) => {
            if users.is_empty() {
                print_uninitialized_info(allow_web_init);
            }
            users
        }
    };
    if !users.is_empty() {
        println!("Users in database ({}):", users.len());
    }
    for user in &users {
        let role = if user.is_super_admin { "super_admin" } else { "user" };
        let status = if user.is_disabled { "disabled" } else { "active" };
        println!(
            "  - username: {} | nickname: {} | role: {} | status: {} | token_version: {}",
            user.username,
            user.display_nickname(),
            role,
            status,
            user.token_version
        );
    }

    println!();
    if let Some(record) = initial_record {
        if !record.matches_enabled_user(&users).await? {
            println!(
                "Ignored stale initial password file (no matching enabled account and password)."
            );
            return Ok(());
        }
        println!("Initial password file: {}", initial_admin_password_path(&password_dir).display());
        if let Some(owner) = record.username {
            println!("Initial username     : {owner}");
        }
        println!("Initial password     : {}", record.password);
        println!(
            "Change this local password after signing in. If the server uses --pass or LANDSCAPE_ADMIN_PASS, sign in with the temporary password instead."
        );
    } else if !users.is_empty() {
        println!(
            "No initial password file found (password was manually configured or already changed)."
        );
        println!("If you forgot the password, run `landscape auth reset-password`.");
    }

    Ok(())
}

fn has_pending_explicit_init_file(home_path: &Path) -> bool {
    home_path.join(landscape_common::INIT_FILE_NAME).exists()
        && !home_path.join(landscape_common::INIT_LOCK_FILE_NAME).exists()
}

async fn run_reset_password(
    home_path: &Path,
    store: &LandscapeDBServiceProvider,
    user: Option<String>,
    explicit_password: Option<String>,
    enable: bool,
) -> Result<(), AuthCliError> {
    if has_pending_explicit_init_file(home_path) {
        eprintln!(
            "Warning: {} exists without {}; on next startup it will replace the database (including this password reset). Configure credentials in that init file or run `landscape auth reset-password` after first startup.",
            home_path.join(landscape_common::INIT_FILE_NAME).display(),
            landscape_common::INIT_LOCK_FILE_NAME
        );
    }

    let result = cli_reset_password(home_path, store, user, explicit_password, enable).await?;
    if result.created {
        println!(
            "Created administrator user '{}' (nickname: '{}').",
            result.username, result.nickname
        );
    } else {
        println!(
            "Password reset for user '{}' (token_version -> {}).",
            result.username, result.token_version
        );
    }

    if let Some(generated) = result.generated_password {
        println!("New random password  : {generated}");
        println!("Saved to             : {} (mode 0600)", result.initial_password_path.display());
    } else {
        println!("Initial password file removed (if present).");
    }
    if result.startup_override_active {
        println!(
            "Database sessions for '{}' have been invalidated, but an active daemon startup override (--pass / LANDSCAPE_ADMIN_PASS) was detected.",
            result.username
        );
        println!(
            "Active override credentials and sessions remain valid until you restart landscape-webserver without --pass / LANDSCAPE_ADMIN_PASS."
        );
    } else {
        println!(
            "Previous login sessions have been invalidated. Running daemon instances pick up this change automatically without restart."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use landscape_common::system::config::loader::read_home_config_file;

    use landscape::sys_service::auth_service::InitialAdminPasswordRecord;
    use landscape_common::system::auth::{UserAccount, password::hash_password};

    fn reset_args() -> AuthArgs {
        AuthArgs {
            action: AuthAction::ResetPassword {
                user: None,
                pass: Some("StrongPass1".to_string()),
                stdin: false,
                enable: false,
            },
        }
    }

    #[tokio::test]
    async fn bad_config_never_falls_back_to_creating_or_resetting_the_default_database() {
        let home = tempfile::tempdir().unwrap();
        let args = WebCommArgs::default();
        let config = home.path().join(LAND_CONFIG);
        for contents in [
            "[store",
            "store = false",
            "store = []",
            "[store]\ndatabase_path = 42",
            "[store]\ndatabase_path = ''",
        ] {
            std::fs::write(&config, contents).unwrap();
            assert!(run_info(home.path(), &args).await.is_err());
            assert!(run_cli(home.path(), &args, &reset_args()).await.is_err());
            assert!(!home.path().join(LANDSCAPE_DB_SQLITE_NAME).exists());
        }
        std::fs::remove_file(&config).unwrap();
        std::fs::create_dir(&config).unwrap();
        assert!(run_info(home.path(), &args).await.is_err());
        assert!(run_cli(home.path(), &args, &reset_args()).await.is_err());
        assert!(!home.path().join(LANDSCAPE_DB_SQLITE_NAME).exists());
    }

    #[test]
    fn explicit_db_takes_precedence_and_unrelated_type_errors_are_ignored() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(LAND_CONFIG);
        let args = WebCommArgs {
            database_path: Some("sqlite://explicit.db".into()),
            ..Default::default()
        };
        std::fs::write(
            &path,
            "[web]\nport = 'bad'\n[auth]\nallow_web_init = true\n[store]\ndatabase_path = 'sqlite://custom.db'",
        )
        .unwrap();
        let (store, web_init) = auth_store(home.path(), &WebCommArgs::default()).unwrap();
        assert_eq!(store.database_path, "sqlite://custom.db");
        assert!(web_init);
        assert_eq!(auth_store(home.path(), &args).unwrap().0.database_path, "sqlite://explicit.db");
        std::fs::write(path, "[store").unwrap();
        assert_eq!(auth_store(home.path(), &args).unwrap().0.database_path, "sqlite://explicit.db");
    }

    #[tokio::test]
    async fn reset_rejects_temporary_databases_before_changing_password_files() {
        let home = tempfile::tempdir().unwrap();
        let password_file = initial_admin_password_path(home.path());
        std::fs::write(&password_file, "original").unwrap();
        for url in [
            "sqlite::memory:",
            "sqlite://:memory:?cache=shared",
            "sqlite://",
            "sqlite://named?mode=memory",
            "sqlite://named?cache=shared&mode=mem%6Fry",
            "sqlite:file::memory:",
        ] {
            let args = WebCommArgs {
                database_path: Some(url.to_string()),
                ..Default::default()
            };
            let err = run_cli(home.path(), &args, &reset_args()).await.unwrap_err();
            assert!(matches!(err, AuthCliError::InvalidUsage(_)), "{url}: {err}");
            assert_eq!(std::fs::read_to_string(&password_file).unwrap(), "original");
        }
        assert!(!home.path().join(LANDSCAPE_DB_SQLITE_NAME).exists());
    }

    #[tokio::test]
    async fn stale_unowned_or_disabled_initial_password_is_ignored() {
        let mut users = [UserAccount::new_super_admin(
            "admin".into(),
            "Admin".into(),
            hash_password("StrongPass1").unwrap(),
            true,
        )];
        let mut record = InitialAdminPasswordRecord {
            username: Some("admin".into()),
            token_version: Some(1),
            password: "StrongPass1".into(),
        };
        assert!(record.matches_enabled_user(&users).await.unwrap());
        assert!(!record.matches_enabled_user(&[]).await.unwrap());
        users[0].is_disabled = true;
        assert!(!record.matches_enabled_user(&users).await.unwrap());
        users[0].is_disabled = false;
        record.username = Some("other".into());
        assert!(!record.matches_enabled_user(&users).await.unwrap());
        record.username = Some("admin".into());
        record.token_version = Some(2);
        assert!(!record.matches_enabled_user(&users).await.unwrap());
        record.token_version = None;
        assert!(!record.matches_enabled_user(&users).await.unwrap());
    }

    #[tokio::test]
    async fn initial_password_must_match_the_selected_database() {
        let home = tempfile::tempdir().unwrap();
        let mut databases = Vec::new();
        for (name, password) in [("first", "FirstPass1"), ("second", "SecondPass1")] {
            let path = home.path().join(name);
            let store = LandscapeDBServiceProvider::file_test_db(&path).await;
            cli_reset_password(home.path(), &store, None, Some(password.into()), false)
                .await
                .unwrap();
            let url = format!("sqlite://{}", path.display());
            let AuthInspection::Users(users) =
                LandscapeDBServiceProvider::inspect_auth(&url).await.unwrap()
            else {
                panic!("missing users")
            };
            databases.push(users);
        }
        landscape::sys_service::auth_service::write_initial_admin_password(
            home.path(),
            "root",
            1,
            "FirstPass1",
        )
        .unwrap();
        let record = read_initial_admin_password_record(home.path()).unwrap().unwrap();
        assert_eq!(databases[0][0].username, databases[1][0].username);
        assert_eq!(databases[0][0].token_version, databases[1][0].token_version);
        assert!(record.matches_enabled_user(&databases[0]).await.unwrap());
        assert!(!record.matches_enabled_user(&databases[1]).await.unwrap());
    }

    #[tokio::test]
    async fn info_does_not_create_missing_custom_database_or_lock() {
        let dir = tempfile::tempdir().unwrap();
        let args = WebCommArgs {
            database_path: Some(format!(
                "sqlite://{}/custom%20name.db?mode=rwc",
                dir.path().display()
            )),
            config_dir: Some(dir.path().into()),
            ..Default::default()
        };
        run_cli(dir.path(), &args, &AuthArgs { action: AuthAction::Info }).await.unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn info_does_not_migrate_legacy_0292_database() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}/custom.sqlite?mode=rwc", dir.path().display());
        let config = StoreRuntimeConfig { database_path: url.clone() };
        let _store = LandscapeDBServiceProvider::new(&config).await.unwrap();
        // Roll back auth_users_and_settings and lan_network_source to 0.29.2.
        landscape_database::provider::db_action(&config, &true, &2).await.unwrap();
        std::fs::write(
            dir.path().join(landscape_common::LAND_CONFIG),
            format!("[web]\nport = 'invalid'\n[store]\ndatabase_path = '{url}'\n"),
        )
        .unwrap();
        assert_eq!(
            read_home_config_file(dir.path()).store.database_path.as_deref(),
            Some(url.as_str())
        );
        let args = WebCommArgs {
            config_dir: Some(dir.path().into()),
            ..Default::default()
        };
        run_cli(dir.path(), &args, &AuthArgs { action: AuthAction::Info }).await.unwrap();
        assert!(matches!(
            LandscapeDBServiceProvider::inspect_auth(&url).await.unwrap(),
            AuthInspection::LegacySchema
        ));
        assert!(!dir.path().join(LANDSCAPE_DB_SQLITE_NAME).exists());
    }
}
