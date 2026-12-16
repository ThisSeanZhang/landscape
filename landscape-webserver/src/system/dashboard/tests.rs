use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
};
use landscape::sys_service::config_service::LandscapeConfigService;
use landscape_common::{LAND_CONFIG, cli::web::WebCommArgs, system::config::RuntimeConfig};
use landscape_database::provider::LandscapeDBServiceProvider;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn app(dir: &tempfile::TempDir) -> Router {
    std::fs::write(dir.path().join(LAND_CONFIG), "").unwrap();
    let runtime = RuntimeConfig::new(WebCommArgs {
        config_dir: Some(dir.path().into()),
        ..Default::default()
    });
    let db = LandscapeDBServiceProvider::file_test_db(&dir.path().join("dashboard.sqlite")).await;
    let service = LandscapeConfigService::new(runtime, db).await;
    let (router, _) = super::paths().with_state(service).split_for_parts();
    router
}

async fn request(
    router: &Router,
    method: Method,
    profile: &str,
    body: Value,
    expected: StatusCode,
) -> Value {
    let request = Request::builder()
        .method(method)
        .uri(format!("/dashboard/{profile}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    assert_eq!(status, expected, "{}", String::from_utf8_lossy(&bytes));
    serde_json::from_slice::<Value>(&bytes).unwrap_or_default()
}

async fn read(router: &Router, profile: &str) -> Value {
    request(router, Method::GET, profile, Value::Null, StatusCode::OK).await["data"]["layout"]
        .clone()
}

#[tokio::test]
async fn profiles_are_independent_and_stale_edits_cannot_overwrite_or_reset() {
    let dir = tempfile::tempdir().unwrap();
    let router = app(&dir).await;
    for (profile, width) in
        [("mobile", 4), ("tablet", 6), ("desktop", 12), ("large", 16), ("ultrawide", 24)]
    {
        assert!(read(&router, profile).await.is_null());
        let body = json!({"version":1, "updated_at":0, "widgets":[
            {"type":"traffic","id":"wan","x":0,"y":0,"w":width,"h":2,"config":{"interface":"wan0"}}
        ]});
        let saved =
            request(&router, Method::PUT, profile, body.clone(), StatusCode::OK).await["data"]
                .clone();
        assert_eq!(saved["widgets"], body["widgets"]);
        assert_eq!(read(&router, profile).await, saved);
        request(&router, Method::PUT, profile, body, StatusCode::CONFLICT).await;
    }
    drop(router);
    let router = app(&dir).await;
    let mut layout = read(&router, "desktop").await;
    assert_eq!(layout["widgets"][0]["config"]["interface"], "wan0");
    let stale = format!("desktop?updated_at={}", layout["updated_at"]);
    layout["widgets"] = json!([]);
    let empty =
        request(&router, Method::PUT, "desktop", layout.clone(), StatusCode::OK).await["data"]
            .clone();
    request(&router, Method::PUT, "desktop", layout, StatusCode::CONFLICT).await;
    request(&router, Method::DELETE, &stale, Value::Null, StatusCode::CONFLICT).await;
    assert_eq!(read(&router, "desktop").await["widgets"], json!([]));
    let current = format!("desktop?updated_at={}", empty["updated_at"]);
    request(&router, Method::DELETE, &current, Value::Null, StatusCode::OK).await;
    assert!(read(&router, "desktop").await.is_null());
    request(&router, Method::PUT, "desktop", empty, StatusCode::CONFLICT).await;
    assert_eq!(read(&router, "mobile").await["widgets"][0]["w"], 4);
}

#[tokio::test]
async fn rejects_unknown_profiles_and_malformed_layouts() {
    let dir = tempfile::tempdir().unwrap();
    let router = app(&dir).await;
    request(&router, Method::GET, "invalid", Value::Null, StatusCode::BAD_REQUEST).await;
    let widget = json!({"id":"a","type":"cpu","x":0,"y":0,"w":2,"h":2});
    for other in [
        json!({"id":"b","type":"memory","x":1,"y":0,"w":2,"h":2}),
        json!({"id":"b","type":"cpu","x":2,"y":0,"w":2,"h":2}),
        json!({"id":"b","type":"traffic","x":2,"y":0,"w":2,"h":2}),
        json!({"id":"b","type":"memory","x":3,"y":0,"w":2,"h":2}),
        json!({"id":"b","type":"topology","x":0,"y":2,"w":4,"h":4}),
        json!({"id":"a","type":"memory","x":2,"y":0,"w":2,"h":2}),
    ] {
        let layout = json!({"version":1,"updated_at":0,"widgets":[widget,other]});
        let error = request(&router, Method::PUT, "mobile", layout, StatusCode::BAD_REQUEST).await;
        assert_eq!(error["error_id"], "dashboard.invalid_layout");
        let reason = error["args"]["reason"].as_str().unwrap();
        assert_eq!(error["message"], format!("Invalid dashboard layout: {reason}"));
    }
    assert!(read(&router, "mobile").await.is_null());
}
