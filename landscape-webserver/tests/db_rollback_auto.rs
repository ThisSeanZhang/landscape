use std::io::Write;
use std::process::{Command, Stdio};

use landscape_common::INIT_LOCK_FILE_NAME;
use landscape_common::system::store::runtime::StoreRuntimeConfig;
use landscape_database::provider::{AuthInspection, LandscapeDBServiceProvider, db_action};

#[tokio::test]
async fn db_rollback_with_auto_enabled_does_not_apply_pending_migrations_on_legacy_db() {
    let home = tempfile::tempdir().unwrap();
    let db_url = StoreRuntimeConfig::create_default_db_store(home.path());
    let store_cfg = StoreRuntimeConfig { database_path: db_url.clone() };

    // Create a fully migrated DB, then roll back the 5 unreleased migrations to the
    // 0.29.2 boundary (no landscape_init.lock and no landscape_init.toml exist in `home`).
    let db = LandscapeDBServiceProvider::new(&store_cfg).await.unwrap();
    drop(db);
    db_action(&store_cfg, &true, &5).await.unwrap();
    assert!(matches!(
        LandscapeDBServiceProvider::inspect_auth(&db_url).await.unwrap(),
        AuthInspection::LegacySchema
    ));

    // Stop `dotenvy::dotenv()` from walking upward into parent directories.
    std::fs::write(home.path().join(".env"), "").unwrap();

    let bin = env!("CARGO_BIN_EXE_landscape-webserver");

    // Case 1: explicit `--auto` CLI flag with `db rollback` cancelled at confirmation.
    let mut child = Command::new(bin)
        .current_dir(home.path())
        .args([
            "--config-dir",
            home.path().to_str().unwrap(),
            "--db_url",
            &db_url,
            "--auto",
            "db",
            "rollback",
        ])
        .env_remove("DATABASE_URL")
        .env_remove("LANDSCAPE_CONF_PATH")
        .env_remove("LANDSCAPE_IGNORE_CLI_ARGS")
        .env_remove("LANDSCAPE_AUTO")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"1\ncancel\n").unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected cancelled rollback with --auto to exit 0; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("Current release: 0.29.2"), "unexpected stdout:\n{stdout}");
    assert!(stdout.contains("Rollback cancelled."), "unexpected stdout:\n{stdout}");
    assert!(matches!(
        LandscapeDBServiceProvider::inspect_auth(&db_url).await.unwrap(),
        AuthInspection::LegacySchema
    ));
    assert!(!home.path().join(INIT_LOCK_FILE_NAME).exists());

    // Case 2: `LANDSCAPE_AUTO=true` environment variable with `db rollback` cancelled.
    let mut child = Command::new(bin)
        .current_dir(home.path())
        .args([
            "--config-dir",
            home.path().to_str().unwrap(),
            "--db_url",
            &db_url,
            "db",
            "rollback",
        ])
        .env_remove("DATABASE_URL")
        .env_remove("LANDSCAPE_CONF_PATH")
        .env_remove("LANDSCAPE_IGNORE_CLI_ARGS")
        .env("LANDSCAPE_AUTO", "true")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"1\ncancel\n").unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected cancelled rollback with LANDSCAPE_AUTO=true to exit 0; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("Current release: 0.29.2"), "unexpected stdout:\n{stdout}");
    assert!(stdout.contains("Rollback cancelled."), "unexpected stdout:\n{stdout}");
    assert!(matches!(
        LandscapeDBServiceProvider::inspect_auth(&db_url).await.unwrap(),
        AuthInspection::LegacySchema
    ));
    assert!(!home.path().join(INIT_LOCK_FILE_NAME).exists());
}
