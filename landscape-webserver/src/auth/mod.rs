pub mod cli;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequest, MatchedPath, Request, State};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::Response;
use landscape::sys_service::auth_service::{AuthContext, AuthService};
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::system::auth::{
    AuthError, AuthStatusResponse, InitAdminRequest, LoginInfo, LoginResult,
};
use once_cell::sync::Lazy;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::api::{JsonBody, LandscapeApiResp};
use crate::error::{LandscapeApiError, LandscapeApiResult};

pub(crate) const LOGIN_MAX_FAILURES: u32 = 5;
const LOGIN_MAX_IN_FLIGHT_PER_IP: u32 = 2;
const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(300);
const LOGIN_LOCKOUT_DECAY_WINDOW: Duration = Duration::from_secs(900);
const LOGIN_BASE_BLOCK: Duration = Duration::from_secs(30);
const LOGIN_MAX_BLOCK: Duration = Duration::from_secs(900);
const LOGIN_LIMITER_MAX_ENTRIES: usize = 4096;

struct AttemptState {
    failures: u32,
    lockout_count: u32,
    in_flight: u32,
    window_start: Option<Instant>,
    blocked_until: Option<Instant>,
    last_activity: Instant,
}

impl AttemptState {
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            lockout_count: 0,
            in_flight: 0,
            window_start: None,
            blocked_until: None,
            last_activity: now,
        }
    }

    fn is_idle_and_expired(&self, now: Instant) -> bool {
        self.in_flight == 0
            && self.blocked_until.is_none_or(|t| t <= now)
            && self
                .window_start
                .is_none_or(|t| now.saturating_duration_since(t) >= LOGIN_FAILURE_WINDOW)
            && (self.lockout_count == 0
                || now.saturating_duration_since(self.last_activity) >= LOGIN_LOCKOUT_DECAY_WINDOW)
    }
}

struct LoginRateLimiter {
    entries: Mutex<HashMap<IpAddr, AttemptState>>,
    max_entries: usize,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::with_max_entries(LOGIN_LIMITER_MAX_ENTRIES)
    }
}

struct InFlightGuard<'a> {
    limiter: &'a LoginRateLimiter,
    ip: IpAddr,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut entries = self.limiter.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = entries.get_mut(&self.ip) {
            state.in_flight = state.in_flight.saturating_sub(1);
            if state.in_flight == 0
                && state.failures == 0
                && state.lockout_count == 0
                && state.blocked_until.is_none()
            {
                entries.remove(&self.ip);
            }
        }
    }
}

impl LoginRateLimiter {
    fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    fn enforce_capacity(
        entries: &mut HashMap<IpAddr, AttemptState>,
        max_entries: usize,
        ip: IpAddr,
        now: Instant,
    ) -> bool {
        if entries.contains_key(&ip) || entries.len() < max_entries {
            return true;
        }
        entries.retain(|_, state| !state.is_idle_and_expired(now));
        if entries.len() < max_entries {
            return true;
        }
        // Hard capacity bound: evict the oldest idle entry (preferring unblocked entries).
        if let Some((&evict_ip, _)) = entries
            .iter()
            .filter(|(_, s)| s.in_flight == 0)
            .min_by_key(|(_, s)| (s.blocked_until.is_some_and(|t| t > now), s.last_activity))
        {
            entries.remove(&evict_ip);
            return true;
        }
        false
    }

    fn try_start(&self, ip: IpAddr, now: Instant) -> Result<InFlightGuard<'_>, Duration> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if !Self::enforce_capacity(&mut entries, self.max_entries, ip, now) {
            return Err(Duration::from_secs(1));
        }
        let state = entries.entry(ip).or_insert_with(|| AttemptState::new(now));
        if let Some(blocked_until) = state.blocked_until {
            if now < blocked_until {
                return Err(blocked_until.saturating_duration_since(now));
            }
            // Block expired: reset failure window, but preserve `lockout_count` until decay
            // so consecutive lockouts escalate their backoff duration.
            state.blocked_until = None;
            state.failures = 0;
            state.window_start = None;
        }
        if state.lockout_count > 0
            && now.saturating_duration_since(state.last_activity) >= LOGIN_LOCKOUT_DECAY_WINDOW
        {
            state.lockout_count = 0;
        }
        if state.in_flight >= LOGIN_MAX_IN_FLIGHT_PER_IP {
            return Err(Duration::from_secs(1));
        }
        state.in_flight = state.in_flight.saturating_add(1);
        state.last_activity = now;
        Ok(InFlightGuard { limiter: self, ip })
    }

    fn record_failure(&self, ip: IpAddr, now: Instant) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if !Self::enforce_capacity(&mut entries, self.max_entries, ip, now) {
            return;
        }

        let state = entries.entry(ip).or_insert_with(|| AttemptState::new(now));
        let window_active = state
            .window_start
            .is_some_and(|t| now.saturating_duration_since(t) < LOGIN_FAILURE_WINDOW);
        if !window_active {
            state.window_start = Some(now);
            state.failures = 0;
        }

        state.last_activity = now;
        state.failures = state.failures.saturating_add(1);
        if state.failures >= LOGIN_MAX_FAILURES {
            state.lockout_count = state.lockout_count.saturating_add(1);
            let factor = 1u32 << state.lockout_count.saturating_sub(1).min(5);
            let block = LOGIN_BASE_BLOCK.saturating_mul(factor).min(LOGIN_MAX_BLOCK);
            state.blocked_until = Some(now + block);
            state.failures = 0;
            state.window_start = None;
        }
    }

    fn record_success(&self, ip: IpAddr) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = entries.get_mut(&ip) {
            state.failures = 0;
            state.lockout_count = 0;
            state.window_start = None;
            state.blocked_until = None;
            if state.in_flight == 0 {
                entries.remove(&ip);
            }
        }
    }
}

static LOGIN_LIMITER: Lazy<LoginRateLimiter> = Lazy::new(LoginRateLimiter::default);

/// Share the per-IP budget across login and temporary password confirmation.
/// Only credential failures count toward lockout.
pub(crate) async fn check_credentials<T, E: From<AuthError>>(
    ip: IpAddr,
    check: impl Future<Output = Result<T, E>>,
    counts_as_failure: impl FnOnce(&E) -> bool,
) -> Result<T, E> {
    let now = Instant::now();
    let _guard = LOGIN_LIMITER.try_start(ip, now).map_err(|_| AuthError::TooManyAttempts)?;
    let result = check.await;
    if let Err(error) = &result {
        if counts_as_failure(error) {
            LOGIN_LIMITER.record_failure(ip, now);
        }
    } else {
        LOGIN_LIMITER.record_success(ip);
    }
    result
}

pub async fn output_sys_token(auth: &AuthService) {
    auth.output_sys_token().await;
}

pub async fn auth_handler(
    State(auth): State<AuthService>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, LandscapeApiError> {
    let Some(auth_header) =
        req.headers().get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok())
    else {
        return Err(AuthError::MissingAuthorizationHeader)?;
    };

    let Some(token) = auth_header.strip_prefix("Bearer ") else {
        return Err(AuthError::InvalidAuthorizationHeaderFormat)?;
    };

    let (ctx, refreshed_token) = auth.verify_token(token).await?;
    // Until fine-grained RBAC is introduced in a subsequent step, all management
    // routes require super-administrator authorization.
    if !ctx.is_super_admin {
        return Err(AuthError::UnauthorizedUser.into());
    }
    // Match the registered route after nesting, not a user-supplied path prefix.
    if ctx.must_change_password {
        let path = req.extensions().get::<MatchedPath>().map(MatchedPath::as_str);
        if !matches!(
            (req.method(), path),
            (&Method::GET, Some("/api/v1/system/config/auth/session"))
                | (&Method::POST, Some("/api/v1/system/config/edit/auth"))
        ) {
            return Err(AuthError::PasswordChangeRequired.into());
        }
    }
    req.extensions_mut().insert(ctx);

    let mut response = next.run(req).await;

    if let Some(new_token) = refreshed_token
        && let Ok(value) = axum::http::HeaderValue::from_str(&new_token)
    {
        response.headers_mut().insert("X-Refresh-Token", value);
        response.headers_mut().append(
            axum::http::header::ACCESS_CONTROL_EXPOSE_HEADERS,
            axum::http::HeaderValue::from_static("X-Refresh-Token"),
        );
    }

    Ok(response)
}

/// Retain the original grant across the HTTP upgrade, including its expiration.
#[derive(Clone)]
pub(crate) struct WsAuthSession {
    auth: AuthService,
    ctx: AuthContext,
}

impl WsAuthSession {
    pub(crate) fn new(auth: AuthService, ctx: AuthContext) -> Self {
        Self { auth, ctx }
    }

    pub(crate) async fn revoked(self) {
        self.revoked_with_interval(Duration::from_secs(5)).await;
    }

    pub(crate) async fn revoked_with_interval(self, period: Duration) {
        self.auth.wait_for_session_end(&self.ctx, period).await;
    }

    /// Race the entire stream, including blocked sends, against revocation.
    pub(crate) async fn serve(
        self,
        mut socket: WebSocket,
        stream: impl AsyncFnOnce(&mut WebSocket),
    ) {
        tokio::select! {
            _ = self.revoked() => {
                let _ = tokio::time::timeout(
                    Duration::from_secs(5), socket.send(Message::Close(None))
                ).await;
            }
            _ = stream(&mut socket) => {}
        }
    }
}

pub async fn auth_handler_from_query(
    State(auth): State<AuthService>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, LandscapeApiError> {
    let Some(query_str) = req.uri().query() else {
        return Err(AuthError::MissingAuthorizationHeader)?;
    };

    let Some((_, token)) =
        query_str.split('&').filter_map(|q| q.split_once('=')).find(|(k, _)| k == &"token")
    else {
        return Err(AuthError::MissingAuthorizationHeader)?;
    };

    let (ctx, _) = auth.verify_token(token).await?;
    if !ctx.is_super_admin {
        return Err(AuthError::UnauthorizedUser.into());
    }
    if ctx.must_change_password {
        return Err(AuthError::PasswordChangeRequired.into());
    }
    req.extensions_mut().insert(WsAuthSession::new(auth, ctx));
    Ok(next.run(req).await)
}

/// Build the OpenApiRouter for auth.
///
/// When `include_web_init` is `false`, `POST /init` is omitted from both the
/// served router (returning 404) and runtime Scalar docs. `openapi.rs` passes
/// `true` when exporting the full compile-time OpenAPI spec for TS bindings.
pub fn get_auth_openapi_router(include_web_init: bool) -> OpenApiRouter<AuthService> {
    let mut router = OpenApiRouter::new();
    if include_web_init {
        router = router.routes(routes!(init_admin_handler)).layer(DefaultBodyLimit::max(4096));
    }
    // Login keeps Axum's 2 MiB default for credentials migrated from legacy TOML.
    router.routes(routes!(login_handler)).routes(routes!(auth_status_handler))
}

pub fn get_auth_route(auth: AuthService) -> Router {
    let include_web_init = auth.need_web_init();
    let (router, _) = get_auth_openapi_router(include_web_init).split_for_parts();
    router.with_state(auth)
}

#[utoipa::path(
    get,
    path = "/status",
    tag = "Auth",
    summary = "Check whether initial administrator setup is required",
    operation_id = "get_auth_status",
    security(()),
    responses(
        (status = 200, description = "Success", body = CommonApiResp<AuthStatusResponse>)
    )
)]
async fn auth_status_handler(
    State(auth): State<AuthService>,
) -> LandscapeApiResult<AuthStatusResponse> {
    let need_init = auth.check_need_web_init().await;
    LandscapeApiResp::success(AuthStatusResponse { need_init })
}

#[utoipa::path(
    post,
    path = "/init",
    tag = "Auth",
    summary = "Create the initial administrator account",
    operation_id = "init_admin",
    security(()),
    request_body = InitAdminRequest,
    responses(
        (status = 200, description = "Initial administrator created", body = CommonApiResp<LoginResult>),
        (status = 400, description = "Validation error"),
        (status = 404, description = "Initial setup is not available")
    )
)]
async fn init_admin_handler(
    State(auth): State<AuthService>,
    request: Request,
) -> LandscapeApiResult<LoginResult> {
    if !auth.is_web_init_available().await? {
        return Err(AuthError::InitNotAvailable.into());
    }
    let JsonBody(req) = JsonBody::<InitAdminRequest>::from_request(request, &auth).await?;
    let result = auth.init_admin(req).await?;
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    post,
    path = "/login",
    tag = "Auth",
    summary = "Sign in and obtain a bearer token",
    security(()),
    request_body = LoginInfo,
    responses(
        (status = 200, description = "Success", body = CommonApiResp<LoginResult>),
        (status = 401, description = "Invalid credentials"),
        (status = 429, description = "Too many login attempts")
    )
)]
async fn login_handler(
    State(auth): State<AuthService>,
    connect_info: ConnectInfo<SocketAddr>,
    JsonBody(LoginInfo { username, password }): JsonBody<LoginInfo>,
) -> LandscapeApiResult<LoginResult> {
    let result = check_credentials(connect_info.0.ip(), auth.login(&username, &password), |err| {
        !matches!(
            err,
            AuthError::TooManyAttempts
                | AuthError::ServiceUnavailable
                | AuthError::PasswordHashFailed
                | AuthError::JwtCreationFailed
        )
    })
    .await?;
    LandscapeApiResp::success(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Extension;
    use axum::body::Body;
    use axum::http::{Request as HttpRequest, StatusCode};
    use axum::routing::get;
    use landscape::sys_service::auth_service::{AuthContext, read_initial_admin_password};
    use landscape_common::cli::web::WebCommArgs;
    use landscape_common::database::store::ConfigStore;
    use landscape_common::system::auth::UserAccount;
    use landscape_common::system::auth::password::hash_password;
    use landscape_common::system::config::RuntimeConfig;
    use landscape_database::provider::LandscapeDBServiceProvider;
    use std::net::Ipv4Addr;
    use tower::ServiceExt;
    use tower_http::services::ServeDir;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, last))
    }

    #[test]
    fn allows_attempts_below_threshold() {
        let limiter = LoginRateLimiter::default();
        let ip = ip(1);
        let now = Instant::now();
        for _ in 0..LOGIN_MAX_FAILURES - 1 {
            let guard = limiter.try_start(ip, now).unwrap();
            limiter.record_failure(ip, now);
            drop(guard);
        }
        assert!(limiter.try_start(ip, now).is_ok());
    }

    #[test]
    fn blocks_after_threshold_and_escalates_on_consecutive_lockouts() {
        let limiter = LoginRateLimiter::default();
        let ip = ip(2);
        let t0 = Instant::now();
        for _ in 0..LOGIN_MAX_FAILURES {
            let guard = limiter.try_start(ip, t0).unwrap();
            limiter.record_failure(ip, t0);
            drop(guard);
        }
        let first_block = limiter.try_start(ip, t0).err().unwrap();
        assert_eq!(first_block, LOGIN_BASE_BLOCK);

        // After first lockout expires, another LOGIN_MAX_FAILURES triggers escalated 2x lockout.
        let t1 = t0 + LOGIN_BASE_BLOCK;
        for _ in 0..LOGIN_MAX_FAILURES {
            let guard = limiter.try_start(ip, t1).unwrap();
            limiter.record_failure(ip, t1);
            drop(guard);
        }
        let second_block = limiter.try_start(ip, t1).err().unwrap();
        assert_eq!(second_block, LOGIN_BASE_BLOCK * 2);
    }

    #[test]
    fn success_clears_failures_and_lockout_escalation() {
        let limiter = LoginRateLimiter::default();
        let ip = ip(3);
        let t0 = Instant::now();
        for _ in 0..LOGIN_MAX_FAILURES {
            let guard = limiter.try_start(ip, t0).unwrap();
            limiter.record_failure(ip, t0);
            drop(guard);
        }
        let t1 = t0 + LOGIN_BASE_BLOCK;
        let guard = limiter.try_start(ip, t1).unwrap();
        limiter.record_success(ip);
        drop(guard);

        for _ in 0..LOGIN_MAX_FAILURES {
            let guard = limiter.try_start(ip, t1).unwrap();
            limiter.record_failure(ip, t1);
            drop(guard);
        }
        assert_eq!(limiter.try_start(ip, t1).err().unwrap(), LOGIN_BASE_BLOCK);
    }

    #[test]
    fn different_ips_are_independent_and_hard_capacity_is_enforced() {
        let limiter = LoginRateLimiter::with_max_entries(4);
        let now = Instant::now();
        for i in 1..=10u8 {
            let guard = limiter.try_start(ip(i), now + Duration::from_millis(i as u64)).unwrap();
            limiter.record_failure(ip(i), now + Duration::from_millis(i as u64));
            drop(guard);
            assert!(limiter.entries.lock().unwrap().len() <= 4);
        }
    }

    #[test]
    fn caps_concurrent_in_flight_attempts_per_ip() {
        let limiter = LoginRateLimiter::default();
        let now = Instant::now();
        let g1 = limiter.try_start(ip(7), now).unwrap();
        let g2 = limiter.try_start(ip(7), now).unwrap();
        assert!(limiter.try_start(ip(7), now).is_err());
        assert!(limiter.try_start(ip(8), now).is_ok());
        drop(g1);
        assert!(limiter.try_start(ip(7), now).is_ok());
        drop(g2);
    }

    #[tokio::test]
    async fn non_super_admin_user_is_rejected_by_http_and_ws_middleware() {
        let dir = tempfile::tempdir().unwrap();
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let runtime = RuntimeConfig::new(WebCommArgs {
            config_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        });
        let auth = AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store.clone())
            .await
            .unwrap();

        let mut regular = UserAccount::new_super_admin(
            "viewer".into(),
            "Viewer".into(),
            hash_password("ViewerPass123").unwrap(),
            false,
        );
        regular.is_super_admin = false;
        store.user_store().insert(regular).await.unwrap();

        let login = auth.login("viewer", "ViewerPass123").await.unwrap();

        let http_app = Router::new()
            .route("/admin", get(|| async { "ok" }))
            .route_layer(axum::middleware::from_fn_with_state(auth.clone(), auth_handler));
        let http_resp = http_app
            .oneshot(
                HttpRequest::builder()
                    .uri("/admin")
                    .header("authorization", format!("Bearer {}", login.token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(http_resp.status(), StatusCode::UNAUTHORIZED);

        let ws_app = Router::new()
            .route("/pty", get(|| async { "ok" }))
            .route_layer(axum::middleware::from_fn_with_state(auth, auth_handler_from_query));
        let ws_resp = ws_app
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/pty?token={}", login.token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ws_resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn init_route_returns_404_not_405_in_production_nested_app_with_servedir() {
        let dir = tempfile::tempdir().unwrap();
        let web_root = dir.path().join("static");
        std::fs::create_dir_all(&web_root).unwrap();
        std::fs::write(web_root.join("index.html"), "<html></html>").unwrap();

        let runtime = RuntimeConfig::new(WebCommArgs {
            config_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        });
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth =
            AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store).await.unwrap();

        let api_route = Router::new()
            .nest("/auth", get_auth_route(auth))
            .fallback(|| async { StatusCode::NOT_FOUND });
        let app = Router::new().nest("/api", api_route).fallback_service(ServeDir::new(&web_root));

        let status_resp = app
            .clone()
            .oneshot(HttpRequest::builder().uri("/api/auth/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(status_resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(status_resp.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        assert_eq!(body["data"]["need_init"], false);

        // Must be 404 Not Found, never 405 Method Not Allowed from ServeDir!
        let init_resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/auth/init")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "username": "root",
                            "password": "Password123",
                            "confirm_password": "Password123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(init_resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn init_route_mounts_once_when_allow_web_init_is_true_and_users_empty() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = RuntimeConfig::new(WebCommArgs {
            config_dir: Some(dir.path().to_path_buf()),
            allow_web_init: Some(true),
            ..Default::default()
        });
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth =
            AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store).await.unwrap();
        let app = get_auth_route(auth.clone());

        let status_resp = app
            .clone()
            .oneshot(HttpRequest::builder().uri("/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(status_resp.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        assert_eq!(body["data"]["need_init"], true);

        let init_req = || {
            HttpRequest::builder()
                .method("POST")
                .uri("/init")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "username": "admin",
                        "nickname": "HomeBox",
                        "password": "Password123",
                        "confirm_password": "Password123"
                    })
                    .to_string(),
                ))
                .unwrap()
        };

        for (uri, limit) in [("/init", 4096), ("/login", 2 * 1024 * 1024)] {
            let mut req = HttpRequest::post(uri)
                .header("content-type", "application/json")
                .body(Body::from("x".repeat(limit + 1)))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 98], 12345))));
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::PAYLOAD_TOO_LARGE
            );
        }

        // A lock error must not tell the client that setup is complete.
        let lock = dir.path().join(".auth_credentials.lock");
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        let failed = app.clone().oneshot(init_req()).await.unwrap();
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(auth.need_web_init());
        std::fs::remove_dir(lock).unwrap();

        let resp1 = app.clone().oneshot(init_req()).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let body1: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp1.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        assert_eq!(body1["data"]["success"], true);
        assert_eq!(body1["data"]["nickname"], "HomeBox");
        let token = body1["data"]["token"].as_str().unwrap().to_string();

        // Subsequent init attempt returns 404
        let resp2 = app.clone().oneshot(init_req()).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::NOT_FOUND);

        for content_type in ["application/json", "text/plain"] {
            let malformed = HttpRequest::post("/api/auth/init")
                .header("content-type", content_type)
                .body(Body::from("{"))
                .unwrap();
            let nested = Router::new().nest("/api/auth", app.clone());
            assert_eq!(nested.oneshot(malformed).await.unwrap().status(), StatusCode::NOT_FOUND);
        }

        // Status now reports need_init = false
        let status2 = app
            .oneshot(HttpRequest::builder().uri("/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body2: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(status2.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        assert_eq!(body2["data"]["need_init"], false);

        // Issued token passes auth_handler middleware and injects AuthContext
        let protected = Router::new()
            .route("/me", get(|Extension(ctx): Extension<AuthContext>| async move { ctx.nickname }))
            .route_layer(axum::middleware::from_fn_with_state(auth, auth_handler));
        let me_resp = protected
            .oneshot(
                HttpRequest::builder()
                    .uri("/me")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(me_resp.status(), StatusCode::OK);
        let nick = String::from_utf8(
            axum::body::to_bytes(me_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert_eq!(nick, "HomeBox");
    }

    #[tokio::test]
    async fn login_handler_returns_nickname_and_valid_jwt() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = RuntimeConfig::new(WebCommArgs {
            config_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        });
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth =
            AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store).await.unwrap();
        let initial = read_initial_admin_password(dir.path()).unwrap().unwrap();
        let app = get_auth_route(auth.clone());

        let mut req = HttpRequest::builder()
            .method("POST")
            .uri("/login")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "username": "root",
                    "password": initial,
                })
                .to_string(),
            ))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 99], 12345))));

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        assert_eq!(body["data"]["success"], true);
        assert_eq!(body["data"]["nickname"], landscape_common::DEFAULT_ADMIN_NICKNAME);
        assert_eq!(body["data"]["must_change_password"], true);
        assert!(auth.verify_token(body["data"]["token"].as_str().unwrap()).await.is_ok());
    }

    #[tokio::test]
    async fn long_legacy_password_survives_migration_backup_login_and_rotation() {
        use landscape::boot::{parse_and_validate_init_config, prepare_init_config_import};
        use landscape::sys_service::config_service::LandscapeConfigService;
        use landscape_common::system::auth::{ChangePasswordRequest, PasswordChangeError};

        let dir = tempfile::tempdir().unwrap();
        let args = WebCommArgs {
            config_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let legacy = "Aa1".repeat(1500);
        std::fs::write(
            dir.path().join(landscape_common::LAND_CONFIG),
            format!("[auth]\nadmin_pass = '{legacy}'\n"),
        )
        .unwrap();
        let runtime = RuntimeConfig::new(args.clone());
        runtime.file_config.validate_for_import().unwrap();
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth = AuthService::bootstrap(dir.path().into(), runtime.auth.clone(), store.clone())
            .await
            .unwrap();
        assert!(auth.login("root", &legacy[..256]).await.is_err());

        let service = LandscapeConfigService::new(runtime, store).await;
        let backup = toml::to_string(&service.export_init_config().await.unwrap()).unwrap();
        assert!(!backup.contains(&legacy));
        let parsed = parse_and_validate_init_config(&backup).unwrap();
        let restored = prepare_init_config_import(parsed).await.unwrap();
        let runtime = RuntimeConfig::new_with_file_config(args, Some(restored.config.clone()));
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        store.truncate_and_fit_from(Some(restored)).await.unwrap();
        let auth = AuthService::bootstrap(dir.path().into(), runtime.auth, store).await.unwrap();

        let mut req = HttpRequest::post("/login")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"username": "root", "password": legacy}).to_string(),
            ))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 97], 12345))));
        let response = get_auth_route(auth.clone()).oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap(),
        )
        .unwrap();
        let (ctx, _) = auth.verify_token(body["data"]["token"].as_str().unwrap()).await.unwrap();
        let change = |new: &str| ChangePasswordRequest {
            current_password: legacy.clone(),
            new_password: new.into(),
            confirm_password: new.into(),
        };
        assert!(matches!(
            change(&legacy[..257]).validate_new_password(),
            Err(PasswordChangeError::PasswordTooLong)
        ));
        auth.change_password(ctx.user_id, change("RotatedPass123")).await.unwrap();
        assert!(auth.login("root", "RotatedPass123").await.is_ok());
        assert!(auth.login("root", &legacy).await.is_err());
    }

    #[tokio::test]
    async fn change_password_endpoint_uses_auth_context_and_invalidates_old_jwt() {
        use crate::system::auth_config::update_auth_config;
        use axum::routing::post;

        let dir = tempfile::tempdir().unwrap();
        let runtime = RuntimeConfig::new(WebCommArgs {
            config_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        });
        let store = LandscapeDBServiceProvider::mem_test_db().await;
        let auth =
            AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store).await.unwrap();
        let initial = read_initial_admin_password(dir.path()).unwrap().unwrap();
        let login = auth.login("root", &initial).await.unwrap();

        let app = Router::new()
            .route("/api/v1/system/config/edit/auth", post(update_auth_config))
            .with_state(auth.clone())
            .route_layer(axum::middleware::from_fn_with_state(auth.clone(), auth_handler));

        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/system/config/edit/auth")
                    .header("authorization", format!("Bearer {}", login.token))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "current_password": initial,
                            "new_password": "RotatedPass123",
                            "confirm_password": "RotatedPass123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(read_initial_admin_password(dir.path()).unwrap().is_none());

        // Old token is rejected immediately because token_version incremented.
        let retry = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/system/config/edit/auth")
                    .header("authorization", format!("Bearer {}", login.token))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "current_password": "RotatedPass123",
                            "new_password": "AnotherPass456",
                            "confirm_password": "AnotherPass456"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(retry.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn storage_outage_returns_503_and_does_not_lock_out_login_ip() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("outage_test.sqlite");
        let runtime = RuntimeConfig::new(WebCommArgs {
            config_dir: Some(dir.path().to_path_buf()),
            database_path: Some(format!("sqlite://{}?mode=rwc", db_path.display())),
            ..Default::default()
        });
        let store = LandscapeDBServiceProvider::new(&runtime.store).await.unwrap();
        let auth =
            AuthService::bootstrap(dir.path().to_path_buf(), runtime.auth, store).await.unwrap();

        // Simulate a temporary storage/schema outage by rolling back the auth table.
        landscape_database::provider::db_action(&runtime.store, &true, &1).await.unwrap();

        let app = get_auth_route(auth);
        let client_ip = SocketAddr::from(([127, 0, 0, 111], 54321));

        for _ in 0..=LOGIN_MAX_FAILURES {
            let mut req = HttpRequest::builder()
                .method("POST")
                .uri("/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "username": "root",
                        "password": "AnyPassword123",
                    })
                    .to_string(),
                ))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(client_ip));

            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        }

        // Restore the schema and confirm the IP was not locked out (401, not 429).
        landscape_database::provider::db_action(&runtime.store, &false, &1).await.unwrap();
        let mut req = HttpRequest::builder()
            .method("POST")
            .uri("/login")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "username": "root",
                    "password": "AnyPassword123",
                })
                .to_string(),
            ))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(client_ip));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
}
