use std::process::Command;

#[test]
fn literal_auth_as_an_option_value_does_not_hide_misplaced_reset_flags() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".env"), "").unwrap();
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_landscape-webserver"));
        cmd.current_dir(dir.path())
            .env_clear()
            .env("LANDSCAPE_ADMIN_USER", "ops")
            .env("LANDSCAPE_ADMIN_PASS", "StrongPass1")
            .args(["--config-dir", "auth"]);
        cmd
    };

    for misplaced in ["--user=ops", "--pass=StrongPass1"] {
        let output = command().args([misplaced, "auth", "reset-password"]).output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Place --user / --pass after"));
        assert!(!dir.path().join("auth").exists());
    }

    // The same environment is fine when credentials are passed to the subcommand.
    let output = command()
        .args(["auth", "reset-password", "--user", "ops", "--pass", "StrongPass1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(dir.path().join("auth").join(landscape_common::LANDSCAPE_DB_SQLITE_NAME).is_file());
}

fn auth_command(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_landscape-webserver"));
    cmd.current_dir(home).env_clear().arg("--config-dir").arg(home);
    cmd
}

#[test]
fn concurrent_resets_on_first_install_serialize_migrations_and_both_writes() {
    use std::process::Stdio;
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join(".env"), "").unwrap();
    let reset = || {
        auth_command(home.path())
            .args(["auth", "reset-password"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };

    let children = [reset(), reset()];
    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }
    let info = auth_command(home.path()).args(["auth", "info"]).output().unwrap();
    assert!(info.status.success(), "{}", String::from_utf8_lossy(&info.stderr));
    let text = String::from_utf8_lossy(&info.stdout);
    assert!(text.contains("Users in database (1)") && text.contains("token_version: 2"));
    assert!(text.contains("Initial password     :"));
}

#[test]
fn custom_database_password_is_retrievable_after_another_database_is_provisioned() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join(".env"), "").unwrap();
    let run = |db: &str, action: &str| {
        let output =
            auth_command(home.path()).args(["--db_url", db, "auth", action]).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    };
    let first = "sqlite://first%20db.sqlite?mode=rwc";
    let second = "sqlite://second.db?mode=rwc";
    let generated = |db| {
        let output = run(db, "reset-password");
        let password =
            output.lines().find_map(|line| line.strip_prefix("New random password  : ")).unwrap();
        password.to_string()
    };
    let a = generated(first);
    let b = generated(second);
    for (db, password, other) in [(first, &a, &b), (second, &b, &a)] {
        let info = run(db, "info");
        assert!(info.contains(password));
        assert!(!info.contains(other));
    }
}

#[test]
fn broken_custom_store_config_leaves_existing_credentials_intact() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    std::fs::write(home.join(".env"), "").unwrap();
    let config = home.join(landscape_common::LAND_CONFIG);
    let custom = "[store]\ndatabase_path = 'sqlite://custom.sqlite?mode=rwc'\n";
    std::fs::write(&config, custom).unwrap();
    let info = || auth_command(home).args(["auth", "info"]).output().unwrap();
    let generated = auth_command(home).args(["auth", "reset-password"]).output().unwrap();
    assert!(generated.status.success());
    let before = info();
    assert!(before.status.success());
    assert!(String::from_utf8_lossy(&before.stdout).contains("Initial password     :"));

    std::fs::write(&config, format!("{custom}[broken")).unwrap();
    let reset = auth_command(home)
        .args(["auth", "reset-password", "--pass", "ResetPass1"])
        .output()
        .unwrap();
    assert!(!reset.status.success());
    assert!(!info().status.success());
    assert!(!home.join(landscape_common::LANDSCAPE_DB_SQLITE_NAME).exists());

    std::fs::write(config, custom).unwrap();
    let after = info();
    assert!(after.status.success());
    assert!(before.stdout == after.stdout);
}

#[test]
fn explicit_database_overrides_environment_and_environment_overrides_bad_config() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    std::fs::write(home.join(".env"), "").unwrap();
    std::fs::write(home.join(landscape_common::LAND_CONFIG), "[broken").unwrap();
    let reset = |flags: &[&str], username: &str| {
        let output = auth_command(home)
            .env("DATABASE_URL", "sqlite://env.db?mode=rwc")
            .args(flags)
            .args(["auth", "reset-password", "--user", username, "--pass", "StrongPass1"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    };
    reset(&["--db_url", "sqlite://explicit.db?mode=rwc"], "cli_user");
    assert!(home.join("explicit.db").is_file());
    assert!(!home.join("env.db").exists());
    reset(&[], "env_user");
    assert!(home.join("env.db").is_file());
    assert!(!home.join(landscape_common::LANDSCAPE_DB_SQLITE_NAME).exists());
}
