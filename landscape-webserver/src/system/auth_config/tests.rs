use std::net::SocketAddr;

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use landscape::sys_service::auth_service::AuthService;
use landscape_common::{
    cli::web::WebCommArgs,
    database::store::ConfigStore,
    system::{
        auth::{UserAccount, password::hash_password},
        config::RuntimeConfig,
    },
};
use landscape_database::provider::LandscapeDBServiceProvider;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use crate::auth::{LOGIN_MAX_FAILURES, auth_handler, get_auth_route};

const SESSION: &str = "/api/v1/system/config/auth/session";
const RESET: &str = "/api/v1/system/config/edit/auth/reset";
const TEMP_PASSWORD: &str = "TemporaryPass1";
const LOCAL_PASSWORD: &str = "LocalPass1";

async fn app(dir: &tempfile::TempDir, temporary: bool) -> (Router, AuthService, Uuid) {
    let runtime = RuntimeConfig::new(WebCommArgs {
        config_dir: Some(dir.path().into()),
        admin_user: temporary.then(|| "recovery".into()),
        admin_pass: temporary.then(|| TEMP_PASSWORD.into()),
        ..Default::default()
    });
    let store = LandscapeDBServiceProvider::mem_test_db().await;
    let hash = hash_password(LOCAL_PASSWORD).unwrap();
    let admin = UserAccount::new_super_admin("owner".into(), "Admin".into(), hash.clone(), false);
    let id = admin.id;
    let mut viewer = UserAccount::new_super_admin("viewer".into(), "Viewer".into(), hash, false);
    viewer.is_super_admin = false;
    store.user_store().insert_many(vec![admin, viewer]).await.unwrap();
    let auth = AuthService::bootstrap(dir.path().into(), runtime.auth, store).await.unwrap();
    let (router, _) = super::paths().with_state(auth.clone()).split_for_parts();
    let app = Router::new()
        .nest("/api/v1/system", router)
        .route_layer(axum::middleware::from_fn_with_state(auth.clone(), auth_handler))
        .nest("/api/auth", get_auth_route(auth.clone()));
    (app, auth, id)
}

fn reset(id: Uuid, password: &str) -> Value {
    json!({
        "user_id": id,
        "current_password": password,
        "new_password": "Replacement1",
        "confirm_password": "Replacement1",
    })
}

async fn request(
    app: &Router,
    client: u8,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
    expected: StatusCode,
) -> Value {
    let mut req = if let Some(body) = body {
        Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
    } else {
        Request::get(path).body(Body::empty())
    }
    .unwrap();
    if let Some(token) = token {
        req.headers_mut().insert("authorization", format!("Bearer {token}").parse().unwrap());
    }
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, client], 4321))));
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    assert_eq!(status, expected, "{}", String::from_utf8_lossy(&bytes));
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn password_rotation_limits_local_login_until_password_is_changed() {
    use crate::auth::auth_handler_from_query;
    use axum::routing::get;
    use landscape::sys_service::auth_service::read_initial_admin_password;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let runtime = RuntimeConfig::new(WebCommArgs {
        config_dir: Some(home.into()),
        ..Default::default()
    });
    let store = LandscapeDBServiceProvider::mem_test_db().await;
    let auth = AuthService::bootstrap(home.into(), runtime.auth, store).await.unwrap();
    let initial = read_initial_admin_password(home).unwrap().unwrap();
    let login = auth.login("root", &initial).await.unwrap();
    assert!(login.must_change_password);
    let token = Some(login.token.as_str());

    // Exercise the same nesting order as the server, including the outer
    // prefixes added after the auth middleware.
    let (system, _) = super::paths().with_state(auth.clone()).split_for_parts();
    let v1 = Router::new()
        .nest("/system", system)
        .route("/admin", get(|| async { axum::Json(json!({})) }))
        .route_layer(axum::middleware::from_fn_with_state(auth.clone(), auth_handler));
    let ws = Router::new()
        .route("/pty", get(|| async { axum::Json(json!({})) }))
        .route_layer(axum::middleware::from_fn_with_state(auth.clone(), auth_handler_from_query));
    let app = Router::new().nest("/api", Router::new().nest("/v1", v1).nest("/ws", ws));
    let session = request(&app, 4, SESSION, token, None, StatusCode::OK).await;
    assert_eq!(session["data"]["must_change_password"], true);
    let ws_path = format!("/api/ws/pty?token={}", login.token);
    for (path, body) in
        [("/api/v1/admin", None), (ws_path.as_str(), None), (RESET, Some(json!({})))]
    {
        let denied = request(&app, 4, path, token, body, StatusCode::FORBIDDEN).await;
        assert_eq!(denied["error_id"], "auth.password_change_required");
    }

    // Local automation does not log in with the initial password.
    auth.output_sys_token().await;
    let system_token =
        std::fs::read_to_string(home.join(landscape_common::LANDSCAPE_SYS_TOKEN_FILE_ANME))
            .unwrap();
    request(&app, 4, "/api/v1/admin", Some(&system_token), None, StatusCode::OK).await;

    let change = json!({
        "current_password": initial, "new_password": LOCAL_PASSWORD, "confirm_password": LOCAL_PASSWORD
    });
    request(&app, 4, "/api/v1/system/config/edit/auth", token, Some(change), StatusCode::OK).await;
    request(&app, 4, SESSION, token, None, StatusCode::UNAUTHORIZED).await;
    let login = auth.login("root", LOCAL_PASSWORD).await.unwrap();
    assert!(!login.must_change_password);
    request(&app, 4, "/api/v1/admin", Some(&login.token), None, StatusCode::OK).await;
}

#[tokio::test]
async fn only_administrators_can_read_the_session_and_local_logins_cannot_reset() {
    let dir = tempfile::tempdir().unwrap();
    let (app, auth, id) = app(&dir, false).await;
    let viewer = auth.login("viewer", LOCAL_PASSWORD).await.unwrap();
    for token in [None, Some(viewer.token.as_str())] {
        request(&app, 1, SESSION, token, None, StatusCode::UNAUTHORIZED).await;
        request(&app, 1, RESET, token, Some(reset(id, LOCAL_PASSWORD)), StatusCode::UNAUTHORIZED)
            .await;
    }

    let login = auth.login("owner", LOCAL_PASSWORD).await.unwrap();
    let token = Some(login.token.as_str());
    let session = request(&app, 1, SESSION, token, None, StatusCode::OK).await;
    assert_eq!(
        session["data"],
        json!({
            "mode":"local", "username":"owner", "must_change_password":false, "targets":[]
        })
    );
    let denied =
        request(&app, 1, RESET, token, Some(reset(id, LOCAL_PASSWORD)), StatusCode::FORBIDDEN)
            .await;
    assert_eq!(denied["error_id"], "auth.temporary_login_required");
}

#[tokio::test]
async fn temporary_login_can_reset_the_listed_administrator_and_keep_its_session() {
    let dir = tempfile::tempdir().unwrap();
    let (app, auth, id) = app(&dir, true).await;
    let login = auth.login("recovery", TEMP_PASSWORD).await.unwrap();
    let token = Some(login.token.as_str());
    let session = request(&app, 2, SESSION, token, None, StatusCode::OK).await;
    assert_eq!(
        session["data"],
        json!({
            "mode":"temporary", "username":"recovery", "must_change_password":false,
            "targets":[{"id":id, "username":"owner"}]
        })
    );
    let stale = request(
        &app,
        2,
        RESET,
        token,
        Some(reset(Uuid::new_v4(), TEMP_PASSWORD)),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(stale["error_id"], "auth.reset_target_unavailable");
    let wrong =
        request(&app, 2, RESET, token, Some(reset(id, LOCAL_PASSWORD)), StatusCode::BAD_REQUEST)
            .await;
    assert_eq!(wrong["error_id"], "auth.temporary_password_incorrect");
    let success =
        request(&app, 2, RESET, token, Some(reset(id, TEMP_PASSWORD)), StatusCode::OK).await;
    assert_eq!(success, json!({"data":null}));
    request(&app, 2, SESSION, token, None, StatusCode::OK).await;

    let runtime = RuntimeConfig::new(WebCommArgs {
        config_dir: Some(dir.path().into()),
        ..Default::default()
    });
    let local = AuthService::bootstrap(dir.path().into(), runtime.auth, auth.store().clone())
        .await
        .unwrap();
    assert!(local.login("owner", "Replacement1").await.is_ok());
    assert!(local.login("owner", LOCAL_PASSWORD).await.is_err());
}

#[tokio::test]
async fn incorrect_temporary_password_attempts_share_the_login_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (app, auth, id) = app(&dir, true).await;
    let login = auth.login("recovery", TEMP_PASSWORD).await.unwrap();
    let token = Some(login.token.as_str());
    for _ in 0..LOGIN_MAX_FAILURES {
        request(&app, 3, RESET, token, Some(reset(id, "incorrect")), StatusCode::BAD_REQUEST).await;
    }
    let blocked = request(
        &app,
        3,
        RESET,
        token,
        Some(reset(id, TEMP_PASSWORD)),
        StatusCode::TOO_MANY_REQUESTS,
    )
    .await;
    assert_eq!(blocked["error_id"], "auth.too_many_attempts");
    let credentials = json!({"username":"recovery","password":TEMP_PASSWORD});
    request(&app, 3, "/api/auth/login", None, Some(credentials), StatusCode::TOO_MANY_REQUESTS)
        .await;
    let user = auth.store().user_store().find_by_username("owner").await.unwrap().unwrap();
    assert_eq!(user.token_version, 1);
}

#[test]
fn system_auth_routes_are_documented_even_when_web_initialization_is_off() {
    let spec = crate::openapi::build_runtime_openapi_spec(false);
    assert!(spec.paths.paths[SESSION].get.is_some());
    assert!(spec.paths.paths[RESET].post.is_some());
    assert!(spec.paths.paths["/api/v1/system/config/edit/auth"].post.is_some());
}
