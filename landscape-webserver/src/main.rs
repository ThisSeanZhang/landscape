use landscape_common::database::store::InternalConfigStore;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use axum::{
    Router, handler::HandlerWithoutStateExt, http::StatusCode, response::IntoResponse, routing::get,
};

use axum_server::tls_rustls::RustlsConfig;
use colored::Colorize;

use landscape::boot::{
    boot_check, log::init_logger, prepare_init_config_import, write_config_toml, write_init_lock,
};
use landscape::sys_service::auth_service::{
    CredentialFileLock, StartupLock, database_password_dir, remove_initial_admin_password,
};
use landscape_common::{
    VERSION,
    cli::web::{DbAction, LAND_ARGS, LAND_HOME_PATH, LandscapeAction, WebCommArgs},
    cli::{ConfigCliArgs, ConfigCliError},
    concurrency::{runtime_thread_name_fn, spawn_task, task_label, thread_name},
    database::error::DbError,
    database::store::ConfigStore,
    system::config::RuntimeConfig,
};
use landscape_common::{
    domain::iface::SysIface, domain::init::InitConfig,
    domain::lan::dhcpv4::config::DHCPv4ServiceConfig,
};
use landscape_core::cert::build_tls_server_config_with_shared_resolver;
use landscape_core::time::SyncTimeService;
use landscape_database::provider::LandscapeDBServiceProvider;
use tokio::runtime::Builder as RuntimeBuilder;
use tower_http::{compression::CompressionLayer, services::ServeDir, trace::TraceLayer};

mod api;
mod app;
mod auth;
mod bootstrap;
mod cert;
#[cfg(feature = "container")]
mod container;
mod devices;
mod dns;
mod docker;
mod dump;
mod error;
mod firewall;
mod flow;
mod gateway;
mod geo;
mod interfaces;
mod metrics;
mod nat;
mod openapi;
mod redirect_https;
mod self_monitor;
mod services;
#[cfg(test)]
mod startup_tests;
mod system;
mod websocket;

pub use app::LandscapeApp;

use tracing::info;

const DNS_EVENT_CHANNEL_SIZE: usize = 128;
const DST_IP_EVENT_CHANNEL_SIZE: usize = 128;

const UPLOAD_GEO_FILE_SIZE_LIMIT: usize = 100 * 1024 * 1024;

/// 按子系统记账的全局分配器(feature `mem-track` 显式开启时精确归属;
/// 未开启时为 System 纯透传,零开销)。必须尽早声明,覆盖进程全部堆分配。
#[global_allocator]
static GLOBAL_ALLOCATOR: landscape_common::memtrack::CountingAllocator =
    landscape_common::memtrack::CountingAllocator;

fn log_startup_phase(phase: &str, phase_start: Instant, startup_start: Instant) {
    tracing::info!(
        "startup phase={} elapsed_ms={} since_run_ms={}",
        phase,
        phase_start.elapsed().as_millis(),
        startup_start.elapsed().as_millis()
    );
}

#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error(transparent)]
    Boot(#[from] landscape::boot::BootError),
    #[error(transparent)]
    Database(#[from] DbError),
    #[error(transparent)]
    InitConfig(#[from] landscape_common::domain::init::InitConfigError),
    #[error("{0}")]
    Cert(String),
    #[error("previous metric service is still stopping: {0}")]
    MetricStop(#[from] tokio::time::error::Elapsed),
    #[error("failed to serialize OpenAPI documents: {0}")]
    OpenApi(anyhow::Error),
    #[error("config: {0}")]
    Config(String),
    #[error(transparent)]
    AuthCli(#[from] landscape::sys_service::auth_service::AuthCliError),
}

struct StartupFiles {
    lock_exists: bool,
    init_exists: bool,
    db_exists: bool,
    init_config: Option<InitConfig>,
}

impl StartupFiles {
    fn load(home_path: &Path, args: WebCommArgs) -> Result<(RuntimeConfig, Self), StartupError> {
        // RuntimeConfig creates the default SQLite file, so check for a fresh install first.
        let files = Self {
            lock_exists: home_path.join(landscape_common::INIT_LOCK_FILE_NAME).exists(),
            init_exists: home_path.join(landscape_common::INIT_FILE_NAME).exists(),
            db_exists: home_path.join(landscape_common::LANDSCAPE_DB_SQLITE_NAME).exists(),
            init_config: if args.action.is_none() { boot_check(home_path)? } else { None },
        };
        let config = RuntimeConfig::new_with_file_config(
            args,
            files
                .init_config
                .as_ref()
                .filter(|_| files.init_exists)
                .map(|init| init.config.clone()),
        );
        Ok((config, files))
    }

    fn should_auto_init(&self) -> bool {
        let mut reasons = vec![];
        if self.lock_exists {
            reasons.push(format!("lock file ({}) exists", landscape_common::INIT_LOCK_FILE_NAME));
        }
        if self.init_exists {
            reasons.push(format!("init toml ({}) exists", landscape_common::INIT_FILE_NAME));
        }
        if self.db_exists {
            reasons
                .push(format!("database ({}) exists", landscape_common::LANDSCAPE_DB_SQLITE_NAME));
        }
        if !reasons.is_empty() {
            tracing::info!("Auto init skipped: {}.", reasons.join(", "));
            return false;
        }
        true
    }
}

async fn prepare_startup_init(
    home_path: &Path,
    config: &RuntimeConfig,
    init_config_to_import: Option<InitConfig>,
    auto_init: AutoInitOutcome,
) -> Result<LandscapeDBServiceProvider, StartupError> {
    let startup_start = Instant::now();

    macro_rules! startup_phase {
        ($name:literal, $expr:expr) => {{
            let phase_start = Instant::now();
            let value = $expr;
            log_startup_phase($name, phase_start, startup_start);
            value
        }};
    }

    let (needs_lock, init_config_to_import) = match auto_init {
        AutoInitOutcome::Skipped => (init_config_to_import.is_some(), init_config_to_import),
        AutoInitOutcome::Applied(provider) => return Ok(provider),
        // Finish the fresh boot without importing an empty snapshot into a custom DB.
        // A missing lock would reset any configuration saved before the next boot.
        AutoInitOutcome::NoEligibleInterfaces => (true, None),
    };

    // Validate the same candidate as upload preflight, before opening the live
    // database or replacing any configuration files and initialization lock.
    let init_config_to_import = match init_config_to_import {
        Some(init_config) => Some(startup_phase!(
            "prepare_init_config_import",
            prepare_init_config_import(init_config).await?
        )),
        None => None,
    };
    let init_file_config_to_persist = init_config_to_import
        .as_ref()
        .filter(|init_config| !init_config.version.is_empty())
        .map(|init_config| init_config.config.clone());

    let db_store_provider = startup_phase!(
        "db_store_provider.new",
        LandscapeDBServiceProvider::new(&config.store).await?
    );

    if let Some(init_config) = init_config_to_import {
        // Hold CredentialFileLock across snapshot replacement and initial_admin_password
        // cleanup so concurrent CLI `reset-password` calls serialize strictly before or after.
        let _cred_lock = CredentialFileLock::acquire(home_path).await.map_err(DbError::Io)?;
        let password_dir = database_password_dir(home_path, &db_store_provider).await?;

        // When neither `landscape_init.lock` nor `landscape_init.toml` exists (implicit empty
        // `InitConfig::default()`), atomically check inside the SQLite write transaction whether
        // the DB only holds pre-boot `landscape auth reset-password` state so concurrent CLI
        // provisioning cannot be erased between check and truncate.
        let is_implicit_empty = init_config.version.is_empty()
            && init_config.users.is_empty()
            && init_config.system_settings.is_empty();

        let replaced = if is_implicit_empty {
            startup_phase!(
                "db_store_provider.replace_implicit_empty_snapshot_unless_cli_preprovisioned",
                db_store_provider
                    .replace_implicit_empty_snapshot_unless_cli_preprovisioned(init_config)
                    .await?
            )
        } else {
            startup_phase!("db_store_provider.truncate_and_fit_from", {
                db_store_provider
                    .truncate_and_fit_from_before_commit(init_config, || {
                        if let Some(config) = init_file_config_to_persist {
                            write_config_toml(home_path, config)
                                .map_err(|e| DbError::Internal(e.to_string()))?;
                        }
                        Ok(())
                    })
                    .await?
            });
            true
        };

        if replaced && let Err(e) = remove_initial_admin_password(&password_dir) {
            tracing::warn!(
                "failed to remove stale initial_admin_password after init config import: {e}"
            );
        }
    }

    if needs_lock {
        startup_phase!("write_init_lock", {
            // An external database and terminal logging can leave the config directory absent.
            std::fs::create_dir_all(home_path).map_err(landscape::boot::BootError::Io)?;
            write_init_lock(home_path)?
        });
    }

    Ok(db_store_provider)
}

async fn run_system(
    home_path: PathBuf,
    config: RuntimeConfig,
    db_store_provider: LandscapeDBServiceProvider,
    time_service: SyncTimeService,
) -> Result<(), StartupError> {
    let bootstrap =
        bootstrap::build_app(home_path, &config, db_store_provider, time_service).await?;
    let landscape_app_status = bootstrap.app;
    let auth_share = bootstrap.auth;

    landscape_app_status.managed.gateway_rules.sync_dynamic_dns_redirects().await;

    if let Err(error) = landscape_app_status.managed.wan_shaper_service.preflight().await {
        tracing::error!(error = %error, "wan shaper startup preflight failed");
    }

    for (iface, error) in landscape_app_status.managed.wan_shaper_service.reconcile_once().await {
        tracing::warn!(iface = %iface, error = %error, "wan shaper apply failed");
    }

    // 初始化结束
    let tls_config = build_tls_server_config_with_shared_resolver(
        landscape_app_status.managed.cert_service.api_tls_resolver(),
    );
    landscape_common::utils::sysctl::init_sysctl_setting();

    let addr = SocketAddr::from((config.web.address, config.web.https_port));
    // spawn a second server to redirect http requests to this server
    spawn_task(
        task_label::task::WEB_REDIRECT_HTTPS,
        redirect_https::redirect_http_to_https(config.web.clone()),
    );
    let web_root = config.web.web_root.clone();
    let service = (move || handle_404(web_root)).into_service();

    let serve_dir = ServeDir::new(&config.web.web_root).not_found_service(service);

    auth::output_sys_token(&auth_share).await;
    // Build OpenApiRouter for each domain, then split into plain Router + discard local spec
    let (interfaces_router, _) = openapi::build_interfaces_openapi_router().split_for_parts();
    let (system_router, _) = openapi::build_system_openapi_router().split_for_parts();
    let (services_router, _) = openapi::build_services_openapi_router().split_for_parts();
    let (dns_router, _) = openapi::build_dns_openapi_router().split_for_parts();
    let (firewall_router, _) = openapi::build_firewall_openapi_router().split_for_parts();
    let (flow_router, _) = openapi::build_flow_openapi_router().split_for_parts();
    let (nat_router, _) = openapi::build_nat_openapi_router().split_for_parts();
    let (geo_router, _) = openapi::build_geo_openapi_router().split_for_parts();
    let (devices_router, _) = openapi::build_devices_openapi_router().split_for_parts();
    let (cert_router, _) = openapi::build_cert_openapi_router().split_for_parts();
    let (docker_router, _) = openapi::build_docker_openapi_router().split_for_parts();
    #[cfg(feature = "container")]
    let (container_router, _) = openapi::build_container_openapi_router().split_for_parts();
    let (metrics_router, _) = openapi::build_metrics_openapi_router().split_for_parts();
    let (self_monitor_router, _) = openapi::build_self_monitor_openapi_router().split_for_parts();
    let (gateway_router, _) = openapi::build_gateway_openapi_router().split_for_parts();

    // /api/v1 — all authenticated HTTP routes (Bearer token)
    let v1_route = Router::new()
        .nest("/interfaces", interfaces_router)
        .nest("/services", services_router)
        .nest("/dns", dns_router)
        .nest("/firewall", firewall_router)
        .nest("/flow", flow_router)
        .nest("/nat", nat_router)
        .nest("/geo", geo_router)
        .nest("/devices", devices_router)
        .nest("/cert", cert_router)
        .nest("/docker", docker_router);
    #[cfg(feature = "container")]
    let v1_route = v1_route.nest("/container", container_router);
    let v1_route = v1_route
        .nest("/metrics", metrics_router)
        .nest("/self-monitor", self_monitor_router)
        .nest("/gateway", gateway_router)
        .nest("/system", system_router)
        .with_state(landscape_app_status.clone())
        .route_layer(axum::middleware::from_fn_with_state(auth_share.clone(), auth::auth_handler));

    // /api/ws — WebSocket routes (query string token auth)
    let ws_route = Router::new()
        .nest("/docker", websocket::docker_task::get_docker_images_socks_paths().await)
        .nest("/pty", websocket::web_pty::get_web_pty_socks_paths().await);
    #[cfg(feature = "container")]
    let ws_route = ws_route
        .nest("/container", websocket::container_task::get_container_images_socks_paths().await);
    let ws_route = ws_route
        .with_state(landscape_app_status.clone())
        .merge(dump::get_tump_router())
        .route_layer(axum::middleware::from_fn_with_state(
            auth_share.clone(),
            auth::auth_handler_from_query,
        ));

    let api_route = Router::new()
        .nest("/v1", v1_route)
        .nest("/ws", ws_route)
        .nest("/auth", auth::get_auth_route(auth_share.clone()))
        .merge(openapi::documentation_router(auth_share).map_err(StartupError::OpenApi)?)
        .fallback(|| async { StatusCode::NOT_FOUND });
    let app = Router::new()
        .nest("/api", api_route)
        // .nest("/sock", sockets_route)
        .route("/foo", get(|| async { "Hi from /foo" }))
        .fallback_service(serve_dir)
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http());

    let server_handle = axum_server::Handle::new();
    let server = axum_server::bind_rustls(addr, RustlsConfig::from_config(tls_config.into()))
        .handle(server_handle.clone())
        .serve(app.into_make_service_with_connect_info::<SocketAddr>());

    tokio::select! {
        result = server => {
            if let Err(e) = result {
                tracing::error!("Server error: {e:?}");
            }
        }
        _ = shutdown_signal() => {
            tracing::info!("Initiating graceful shutdown...");
        }
    }

    server_handle.graceful_shutdown(Some(Duration::from_secs(10)));

    let shutdown_timeout = Duration::from_secs(30);
    tracing::info!("Stopping all services ({}s timeout)...", shutdown_timeout.as_secs());
    match tokio::time::timeout(shutdown_timeout, landscape_app_status.shutdown()).await {
        Ok(()) => tracing::info!("All services stopped successfully."),
        Err(_) => tracing::warn!("Shutdown timed out, some hooks may remain."),
    }

    tracing::info!("Landscape Router shutdown complete.");
    Ok(())
}

fn main() -> Result<(), StartupError> {
    // Re-exec entrypoint for the embedded `libcontainer` runtime helper.
    // Must run BEFORE creating the multi-threaded Tokio runtime so `clone`/`fork`
    // inside `libcontainer` executes in a clean single-threaded process.
    #[cfg(feature = "container")]
    if let Some(exit_code) = landscape::container::try_exec_helper_from_env() {
        std::process::exit(exit_code);
    }

    let runtime = RuntimeBuilder::new_multi_thread()
        .enable_all()
        .thread_name_fn(runtime_thread_name_fn(thread_name::prefix::CORE_RUNTIME))
        .build()
        .expect("failed to create main runtime");

    runtime.block_on(async_main())
}

async fn run_config_cli(args: &ConfigCliArgs) -> Result<(), ConfigCliError> {
    let candidate = args.build_init_config()?;
    let prepared = prepare_init_config_import(candidate).await?;
    args.write_output(&prepared)
}

async fn async_main() -> Result<(), StartupError> {
    let args = (*LAND_ARGS).clone();

    // Import preflight uses only in-memory SQLite. Keep config generation
    // independent of the live database, initialization lock and logging.
    if let Some(LandscapeAction::Config(config_args)) = &args.action {
        return run_config_cli(config_args).await.map_err(|e| StartupError::Config(e.to_string()));
    }

    // Geo pipeline commands are pure file-to-file stages: they must not touch
    // the database, eBPF, logging or time sync. `geo build` also runs inside a
    // child process, so this branch is what that child executes.
    if let Some(LandscapeAction::Geo(geo)) = &args.action {
        return match landscape::geo::cli::run(&geo.action).await {
            Ok(()) => Ok(()),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(error.exit_code().into());
            }
        };
    }

    let home_path = LAND_HOME_PATH.clone();

    // Auth CLI subcommands operate directly on SQLite and home_path without
    // creating landscape_db.sqlite on `auth info`, starting eBPF, time sync,
    // auto-init, or printing the daemon banner.
    if let Some(LandscapeAction::Auth(auth_args)) = &args.action {
        return auth::cli::run_cli(&home_path, &args, auth_args).await.map_err(StartupError::from);
    }

    // Capture file existence only after any pre-boot reset has finished
    // migrating and provisioning. Otherwise --auto can see a half-built DB.
    let startup_lock = StartupLock::acquire(&home_path).await.map_err(DbError::Io)?;
    let (config, files) = StartupFiles::load(&home_path, args.clone())?;

    if let Err(e) = init_logger(config.log.clone()) {
        panic!("init log error: {e:?}");
    }

    if let Some(action) = &args.action {
        return run_db_action(&config, action).await;
    }

    let time_service = SyncTimeService::start(config.time.clone());

    let auto_init = do_auto_init(&home_path, &config, &files, landscape::get_all_devices()).await?;
    banner(&config);

    rustls::crypto::ring::default_provider().install_default().unwrap();
    let db_store_provider =
        prepare_startup_init(&home_path, &config, files.init_config, auto_init).await?;
    drop(startup_lock);
    run_system(home_path, config, db_store_provider, time_service).await
}

async fn run_db_action(
    config: &RuntimeConfig,
    action: &LandscapeAction,
) -> Result<(), StartupError> {
    match action {
        LandscapeAction::Db { action, rollback, times } => match action {
            Some(DbAction::Rollback) => {
                landscape_database::provider::rollback_interactive(&config.store)
                    .await
                    .map_err(StartupError::from)
            }
            None if *rollback || times.is_some() => {
                tracing::warn!(
                    "Using deprecated step-based database action. Prefer `landscape db rollback`."
                );
                landscape_database::provider::db_action(
                    &config.store,
                    rollback,
                    &times.unwrap_or(1),
                )
                .await
                .map_err(StartupError::from)
            }
            None => {
                eprintln!(
                    "No database action selected. Use `landscape db rollback` for interactive rollback."
                );
                Ok(())
            }
        },
        // Handled (and returned early) before this point.
        LandscapeAction::Config(_) | LandscapeAction::Geo(_) | LandscapeAction::Auth(_) => Ok(()),
    }
}

enum AutoInitOutcome {
    Skipped,
    Applied(LandscapeDBServiceProvider),
    NoEligibleInterfaces,
}

/// Returns true when the database only contains users/bootstrap state created
/// by pre-boot `landscape auth reset-password` and has never booted a daemon
/// or stored any network configuration yet.
async fn is_auth_only_preprovisioned_db(
    store: &LandscapeDBServiceProvider,
) -> Result<bool, DbError> {
    use landscape_common::system::auth::{
        AUTH_BOOTSTRAP_SETTING_KEY, AuthBootstrapSource, AuthBootstrapState,
        JWT_SIGNING_KEY_PURPOSE,
    };
    let Some((state, _)) =
        store.get_system_setting_typed::<AuthBootstrapState>(AUTH_BOOTSTRAP_SETTING_KEY).await?
    else {
        return Ok(false);
    };
    if state.source != AuthBootstrapSource::Cli {
        return Ok(false);
    }
    if !store.list_auth_signing_keys(JWT_SIGNING_KEY_PURPOSE).await?.is_empty() {
        return Ok(false);
    }
    if store.user_store().count().await? == 0 {
        return Ok(false);
    }
    Ok(store.iface_store().list().await?.is_empty()
        && store.lan_network_store().list().await?.is_empty()
        && store.wan_link_store().list().await?.is_empty())
}

async fn do_auto_init(
    home_path: &Path,
    config: &RuntimeConfig,
    files: &StartupFiles,
    devices: impl Future<Output = Vec<SysIface>>,
) -> Result<AutoInitOutcome, StartupError> {
    if !config.auto {
        return Ok(AutoInitOutcome::Skipped);
    }

    let existing_auth_only_db = if !files.should_auto_init() {
        // Allow `--auto` when the only reason `landscape_db.sqlite` already exists
        // is a pre-boot `landscape auth reset-password` (no lock/init file, no network tables).
        if !files.lock_exists && !files.init_exists && files.db_exists {
            let db = LandscapeDBServiceProvider::new(&config.store).await?;
            if is_auth_only_preprovisioned_db(&db).await? {
                Some(db)
            } else {
                return Ok(AutoInitOutcome::Skipped);
            }
        } else {
            return Ok(AutoInitOutcome::Skipped);
        }
    } else {
        None
    };

    let mut interface_map = HashMap::new();
    let devs = devices.await;
    tracing::info!("Discovered {} total interfaces.", devs.len());
    for dev in devs {
        interface_map.insert(dev.iface_name.clone(), dev);
    }

    let default_configs = landscape::gen_default_config(&interface_map);
    if default_configs.is_empty() {
        tracing::warn!("Auto init: no eligible physical interfaces found.");
        return Ok(AutoInitOutcome::NoEligibleInterfaces);
    }

    let db_store_provider = match existing_auth_only_db {
        Some(db) => db,
        None => LandscapeDBServiceProvider::new(&config.store).await?,
    };
    // Persist the default network, members and services with the same UUID.
    use landscape_common::domain::lan::network::{LanNetworkConfig, LanNetworkMemberConfig};
    let lan_network_id = uuid::Uuid::new_v4();
    let now = landscape_common::utils::time::get_f64_timestamp();
    let name = landscape_common::LANDSCAPE_DEFAULT_LAN_NAME.to_string();
    let store = db_store_provider.iface_store();
    for cfg in &default_configs {
        store.upsert_unchecked(cfg.clone()).await?;
    }
    db_store_provider
        .lan_network_store()
        .insert(LanNetworkConfig {
            id: lan_network_id,
            name: name.clone(),
            mode: landscape_common::domain::lan::network::LanNetworkMode::Interface {
                iface_name: name,
                create_bridge: true,
            },
            enable_routing: true,
            mac: None,
            source: Default::default(),
            update_at: now,
        })
        .await?;
    let members = default_configs
        .into_iter()
        .map(|c| LanNetworkMemberConfig {
            lan_network_id,
            iface_name: c.name,
            tagged: false,
            update_at: now,
        })
        .collect();
    db_store_provider.lan_network_member_store().insert_many(members).await?;
    db_store_provider
        .dhcp_v4_server_store()
        .insert(DHCPv4ServiceConfig::new(lan_network_id))
        .await?;
    write_init_lock(home_path)?;

    tracing::info!("Auto init: LAN network and DHCP configuration saved to database.");
    Ok(AutoInitOutcome::Applied(db_store_provider))
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    // Ctrl+C (SIGINT)
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.expect("failed to install Ctrl+C handler");
        tracing::info!("Received SIGINT (Ctrl+C)");
    };

    // systemctl stop (SIGTERM)
    let terminate = async {
        signal(SignalKind::terminate()).expect("failed to install SIGTERM handler").recv().await;
        tracing::info!("Received SIGTERM (systemctl stop)");
    };

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("Shutdown signal received, starting graceful cleanup...");
}

/// NOT Found
async fn handle_404(web_root: PathBuf) -> impl IntoResponse {
    let path = web_root.join("index.html");
    if path.exists()
        && let Ok(content) = std::fs::read_to_string(path)
    {
        return (StatusCode::OK, [(axum::http::header::CONTENT_TYPE, "text/html")], content)
            .into_response();
    }
    (StatusCode::NOT_FOUND, "Not found").into_response()
}

fn banner(config: &RuntimeConfig) {
    let banner = format!(
        r#"
██╗      █████╗ ███╗   ██╗██████╗ ███████╗ ██████╗ █████╗ ██████╗ ███████╗
██║     ██╔══██╗████╗  ██║██╔══██╗██╔════╝██╔════╝██╔══██╗██╔══██╗██╔════╝
██║     ███████║██╔██╗ ██║██║  ██║███████╗██║     ███████║██████╔╝█████╗
██║     ██╔══██║██║╚██╗██║██║  ██║╚════██║██║     ██╔══██║██╔═══╝ ██╔══╝
███████╗██║  ██║██║ ╚████║██████╔╝███████║╚██████╗██║  ██║██║     ███████╗
╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝     ╚══════╝

██████╗  ██████╗ ██╗   ██╗████████╗███████╗██████╗
██╔══██╗██╔═══██╗██║   ██║╚══██╔══╝██╔════╝██╔══██╗
██████╔╝██║   ██║██║   ██║   ██║   █████╗  ██████╔╝
██╔══██╗██║   ██║██║   ██║   ██║   ██╔══╝  ██╔══██╗
██║  ██║╚██████╔╝╚██████╔╝   ██║   ███████╗██║  ██║
╚═╝  ╚═╝ ╚═════╝  ╚═════╝    ╚═╝   ╚══════╝╚═╝  ╚═╝ (v{version})

Landscape Router is licensed under the GPL-3.0 License

Github: https://github.com/ThisSeanZhang/landscape
Doc   : https://landscape.whileaway.dev
"#,
        version = VERSION
    );
    let config_str = config.to_string_summary();
    info!("{}{}", banner, config_str);
    if !config.log.log_output_in_terminal {
        // 当日志不在 terminal 直接展示时, 仅输出一些信息
        let banner = banner.bright_blue().bold();
        let config_str = config_str.green();
        println!("{}", banner);
        println!("{}", config_str);
    }
}
