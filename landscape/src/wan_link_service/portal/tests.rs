use super::*;
use axum::{
    Router,
    body::Bytes,
    extract::ConnectInfo,
    http::{HeaderMap, StatusCode, Uri},
    response::IntoResponse,
};
use landscape_common::domain::wan::link::{PortalHttpRequest, SessionIface, WanV4Lease};
use landscape_common::net::MacAddr;
use num_bigint::BigUint;
use serde_json::json;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;
use url::form_urlencoded;

use landscape_common::database::validator::ValidatableConfig;
use landscape_database::provider::LandscapeDBServiceProvider;

fn profile(base: &str) -> PortalProfile {
    serde_json::from_value(json!({
        "name": "test",
        "config": {
            "t": "http",
            "probe": {
                "request": {"method":"GET", "url":format!("{base}/check")},
                "online": {"t":"status", "code":204},
                "login_required": {"t":"status", "code":302},
                "extract": {"ssid":{"t":"location_query","key":"ssid"}}
            },
            "login": [
                {"name":"init","request":{"method":"GET","url":format!("{base}/init"),"query":{"ssid":"${probe.ssid}"}},
                 "extract":{"zone":{"t":"json","path":"/zone"},"region":{"t":"header","name":"x-region"}}},
                {"name":"login","request":{"method":"POST","url":format!("{base}/login"),
                    "headers":{"x-region":"${init.region}"},
                    "body":{"t":"form","fields":{"user":"${username}","pw":"${password}","zone":"${init.zone}","ip":"${wan.ipv4}"}}},
                 "expect":{"t":"json_eq","path":"/ok","value":true},
                 "rejected":{"t":"json_eq","path":"/ok","value":false}}
            ],
            "keepalive":{"interval_secs":1,"step":{"name":"heartbeat","request":{"method":"POST","url":format!("{base}/heartbeat")},"rejected":{"t":"status","code":403}}},
            "logout":{"name":"logout","request":{"method":"POST","url":format!("{base}/logout")}}
        }
    })).unwrap()
}

#[tokio::test]
async fn only_committed_workflow_changes_notify_all_subscribers() {
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let profiles = PortalProfileService::new(db.portal_profile_store());
    let mut saved = profiles.insert(profile("https://example.test")).await.unwrap();
    let mut a = profiles.subscribe();
    let mut b = profiles.subscribe();
    let mut stale = saved.clone();
    saved.name = "Renamed".into();
    saved.remark = Some("test".into());
    let mut current = profiles.update(saved).await.unwrap();
    if let PortalProfileConfig::Http { login, .. } = &mut stale.config {
        login[0].request.url = "https://example.test/stale".into();
    }
    assert!(profiles.update(stale).await.is_err());
    assert!(matches!(a.try_recv(), Err(broadcast::error::TryRecvError::Empty)));
    if let PortalProfileConfig::Http { login, .. } = &mut current.config {
        login[0].request.url = "https://example.test/new".into();
    }
    let updated = profiles.update(current).await.unwrap();
    assert_eq!(a.try_recv().unwrap(), updated.id);
    assert_eq!(b.try_recv().unwrap(), updated.id);
}

#[test]
fn rejects_dynamic_destinations_bad_steps_and_ambiguous_probes() {
    let valid = profile("https://example.test");
    valid.validate().unwrap();
    assert!(!format!("{valid:?}").contains("https://example.test"));
    let mut cfg = valid.clone();
    if let PortalProfileConfig::Http { login, .. } = &mut cfg.config {
        login[1].name = "init".into();
    }
    assert!(cfg.validate().is_err());
    let mut cfg = valid.clone();
    if let PortalProfileConfig::Http { login, .. } = &mut cfg.config {
        login[0].request.url = "https://${probe.ssid}/".into();
    }
    assert!(cfg.validate().is_err());
    let mut cfg = valid;
    if let PortalProfileConfig::Http { probe, .. } = &mut cfg.config {
        probe.online = probe.login_required.clone();
    }
    assert!(cfg.validate().is_err());
}

#[test]
fn validates_body_regex_and_builtin_profile_configs() {
    let bad_regex: PortalProfile = serde_json::from_value(json!({
        "name": "bad-regex",
        "config": {
            "t": "http",
            "probe": {
                "request": {"method":"GET","url":"http://probe.test/"},
                "online": {"t":"status","code":204},
                "login_required": {"t":"status","code":200},
                "extract": {"qs": {"t":"body_regex","pattern":"index\\.jsp\\?([^']+)","group":2}}
            },
            "login": [{"name":"login","request":{"method":"POST","url":"http://portal.test/login"}}]
        }
    }))
    .unwrap();
    assert!(bad_regex.validate().is_err());

    let srun: PortalProfile = serde_json::from_value(json!({
        "name": "SRun Portal",
        "config": {
            "t": "srun4000",
            "url": "https://portal.example.com",
            "ac_id": "2",
            "server_ip": "192.0.2.10"
        }
    }))
    .unwrap();
    srun.validate().unwrap();
    assert!(!format!("{srun:?}").contains("portal.example.com"));

    let ruijie: PortalProfile = serde_json::from_value(json!({
        "name": "Ruijie Portal",
        "config": {
            "t": "ruijie_eportal",
            "url": "http://192.0.2.20/eportal",
            "probe_url": "http://connectivity.example.com/generate_204",
            "password_mode": "rsa_with_mac"
        }
    }))
    .unwrap();
    ruijie.validate().unwrap();

    // `server_ip` must be rejected when `url` already uses an IP literal.
    for bad in [
        json!({
            "name": "SRun IP literal + server_ip",
            "config": {
                "t": "srun4000",
                "url": "http://192.0.2.10",
                "ac_id": "2",
                "server_ip": "192.0.2.11"
            }
        }),
        json!({
            "name": "Ruijie IP literal + server_ip",
            "config": {
                "t": "ruijie_eportal",
                "url": "http://192.0.2.20/eportal",
                "probe_url": "http://connectivity.example.com/generate_204",
                "server_ip": "192.0.2.21"
            }
        }),
    ] {
        let prof: PortalProfile = serde_json::from_value(bad).unwrap();
        assert!(prof.validate().is_err());
    }
}

#[test]
fn renders_random_decimal_fields_alongside_legacy_timestamps() {
    let vars = Variables::default();
    let mut request: PortalHttpRequest = serde_json::from_value(json!({
        "url": "https://portal.test/", "method": "GET",
        "query": {"v": "${random:4}"},
        "headers": {"x-id": "${random:1}-${random:19}-${timestamp}"}
    }))
    .unwrap();
    let sent = vars.build(&request).unwrap();
    let v = sent.uri().query().unwrap().strip_prefix("v=").unwrap();
    assert_eq!(v.len(), 4);
    assert!((1000..=9999).contains(&v.parse::<u16>().unwrap()));
    let id = sent.headers()["x-id"].to_str().unwrap();
    assert!(regex::Regex::new(r"^[1-9]-[1-9][0-9]{18}-[0-9]+$").unwrap().is_match(id));

    request.query.insert("v".into(), "${random:0}".into());
    assert_eq!(vars.build(&request).unwrap_err(), Failure::InvalidConfig);
}

#[test]
fn renders_json_without_interpreting_remote_values_and_rejects_missing_variables() {
    let mut vars = Variables::default();
    vars.set("var", "a\"\n${password}".into());
    vars.set("password", "secret".into());
    let mut request: PortalHttpRequest = serde_json::from_value(json!({
        "url":"https://example.test","method":"POST",
        "body":{"t":"json","value":{"v":["${var}",true,3]}}
    }))
    .unwrap();
    let sent = vars.build(&request).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(sent.body()).unwrap(),
        json!({"v":["a\"\n${password}",true,3]})
    );
    request.query.insert("missing".into(), "${unknown}".into());
    assert_eq!(vars.build(&request).unwrap_err(), Failure::InvalidConfig);

    // Malformed remote header value (e.g. newline) retries instead of permanently failing config.
    let bad_hdr: PortalHttpRequest = serde_json::from_value(json!({
        "url": "https://example.test",
        "method": "GET",
        "headers": {"x-token": "${var}"}
    }))
    .unwrap();
    assert_eq!(vars.build(&bad_hdr).unwrap_err(), Failure::Retry);

    // IPv6 literal URLs are rejected in Portal validation (IPv4-only worker).
    let ipv6_prof: PortalProfile = serde_json::from_value(json!({
        "name": "IPv6 Portal",
        "config": {
            "t": "srun4000",
            "url": "http://[2001:db8::1]",
            "ac_id": "1"
        }
    }))
    .unwrap();
    assert!(ipv6_prof.validate().is_err());

    // DNS count and credential length limits apply even when Portal is disabled.
    let too_many_dns = WanLinkPortalConfig {
        enable: false,
        dns_servers: (1..=9).map(|n| Ipv4Addr::new(192, 0, 2, n)).collect(),
        ..Default::default()
    };
    assert!(too_many_dns.validate().is_err());
    let long_user = WanLinkPortalConfig {
        enable: false,
        credentials: landscape_common::domain::wan::link::PortalCredentials {
            username: "a".repeat(1025),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(long_user.validate().is_err());

    // Blank SRun ac_id override in WAN params must be rejected at binding validation.
    let srun_prof: PortalProfile = serde_json::from_value(json!({
        "name": "SRun Blank Override",
        "config": {
            "t": "srun4000",
            "url": "https://portal.example.com",
            "ac_id": "1"
        }
    }))
    .unwrap();
    let mut bad_binding: WanLinkPortalConfig = serde_json::from_value(json!({
        "profile_id": srun_prof.id,
        "enable": true,
        "credentials": {"username": "u", "password": "p"},
        "params": {"ac_id": "   "}
    }))
    .unwrap();
    assert!(srun_prof.validate_binding(&bad_binding).is_err());
    bad_binding.params.insert("ac_id".into(), "7".into());
    srun_prof.validate_binding(&bad_binding).unwrap();
}

#[test]
fn decodes_gbk_and_unwraps_jsonp_safely() {
    // GBK bytes for "认证成功" -> 0xC8 0xCF 0xD6 0xA4 0xB3 0xC9 0xB9 0xA6
    let mut gbk_jsonp = b"dr1004({\"result\":\"1\",\"msg\":\"".to_vec();
    gbk_jsonp.extend_from_slice(&[0xC8, 0xCF, 0xD6, 0xA4, 0xB3, 0xC9, 0xB9, 0xA6]);
    gbk_jsonp.extend_from_slice(b"\"});");
    let resp = http::Response::builder().status(200).body(Bytes::from(gbk_jsonp)).unwrap();
    let decoded = step::decode_body(&resp);
    assert!(decoded.contains("认证成功"));
    let parsed = step::parse_json_or_jsonp(&decoded).unwrap();
    assert_eq!(parsed["result"], "1");
    assert_eq!(parsed["msg"], "认证成功");
    assert!(step::matches_response(
        &landscape_common::domain::wan::link::PortalResponseMatch::BodyContains {
            text: "\"result\":\"1\"".into()
        },
        &resp
    ));
    assert!(step::matches_response(
        &landscape_common::domain::wan::link::PortalResponseMatch::JsonEq {
            path: "/result".into(),
            value: json!("1"),
        },
        &resp
    ));
    // Reject non-identifier wrappers, dotted edge cases, multiple semicolons, and multi-statement payloads.
    for invalid in [
        "1+1({\"result\":1})",
        "a..b({\"result\":1})",
        "a.({\"result\":1})",
        ".a({\"result\":1})",
        "dr1004({\"result\":1});;",
        "dr1004({\"result\":1}); alert(1)",
    ] {
        assert!(step::parse_json_or_jsonp(invalid).is_none(), "{invalid}");
    }
    // Accept BOM, dotted valid identifiers, and nested parentheses inside JSON strings.
    assert_eq!(
        step::parse_json_or_jsonp("\u{feff}window.cb_1({\"msg\":\"a(b)c\"});").unwrap()["msg"],
        "a(b)c"
    );
}

struct Exchange {
    peer: SocketAddr,
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

async fn start(
    probes: Vec<u16>,
    accepted: bool,
    heartbeat: StatusCode,
) -> (
    ServiceHandle,
    Arc<ArcSwap<PortalRuntime>>,
    mpsc::UnboundedReceiver<Exchange>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let probes = Arc::new(std::sync::Mutex::new((probes.into_iter(), None)));
    let app = Router::new().fallback(
        move |ConnectInfo(peer): ConnectInfo<SocketAddr>,
              uri: Uri,
              headers: HeaderMap,
              body: Bytes| {
            let probes = probes.clone();
            let tx = tx.clone();
            async move {
                tx.send(Exchange { peer, path: uri.to_string(), headers, body }).unwrap();
                match uri.path() {
                    "/check" => {
                        // A DNATed HTTP/1.1 connection stays captive after login.
                        let mut state = probes.lock().unwrap();
                        let code = if state.1 == Some(peer) {
                            302
                        } else {
                            let code = state.0.next().unwrap_or(204);
                            if code == 302 {
                                state.1 = Some(peer);
                            }
                            code
                        };
                        (
                            StatusCode::from_u16(code).unwrap(),
                            [
                                ("location", "http://other.test/?ssid=A%26B"),
                                ("connection", "keep-alive"),
                            ],
                        )
                            .into_response()
                    }
                    "/init" => (
                        [("set-cookie", "test=one; Path=/"), ("x-region", "west")],
                        axum::Json(json!({"zone":7})),
                    )
                        .into_response(),
                    "/heartbeat" => heartbeat.into_response(),
                    "/login" => axum::Json(json!({"ok":accepted})).into_response(),
                    _ => StatusCode::NO_CONTENT.into_response(),
                }
            }
        },
    );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let profiles = PortalProfileService::new(db.portal_profile_store());
    let profile = profiles
        .insert(profile(&format!("http://{}", listener.local_addr().unwrap())))
        .await
        .unwrap();
    let cfg: WanLinkPortalConfig = serde_json::from_value(json!({
        "profile_id": profile.id,
        "enable": true,
        "interval_secs": 3,
        "retry_interval_secs": 1,
        "credentials": {"username": "a&b", "password": "test+value"},
    }))
    .unwrap();
    assert!(!format!("{cfg:?}").contains("test+value"));
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap()
    });
    let (link, _) = LinkStateHandle::new(None);
    link.session_up(
        SessionIface::new(1, "lo", None),
        Some(WanV4Lease::new(1, Ipv4Addr::LOCALHOST)),
    );
    let status = ServiceHandle::new();
    status.just_change_status(ServiceStatus::Staring);
    let runtime = Arc::new(ArcSwap::default());
    let join = tokio::spawn(run(link, 0, cfg, profiles, status.clone(), runtime.clone()));
    (status, runtime, rx, join)
}

async fn wait_for(runtime: &ArcSwap<PortalRuntime>, state: PortalRuntime) {
    timeout(Duration::from_secs(3), async {
        while **runtime.load() != state {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn verification_uses_fresh_tcp_after_captive_keep_alive_redirect() {
    let (status, runtime, mut rx, join) = start(vec![302, 204], true, StatusCode::NO_CONTENT).await;
    wait_for(&runtime, PortalRuntime::Online).await;
    let captive = rx.try_recv().unwrap();
    assert_eq!(captive.path, "/check");
    assert_eq!(rx.try_recv().unwrap().path, "/init?ssid=A%26B");
    assert_eq!(rx.try_recv().unwrap().path, "/login");
    let verification = rx.try_recv().unwrap();
    assert_eq!(verification.path, "/check");
    assert_ne!(verification.peer, captive.peer);
    assert_eq!(verification.headers["cookie"], "test=one");
    status.stop_token().cancel();
    join.await.unwrap();
}

#[tokio::test]
async fn login_uses_redirect_fields_and_cookie_then_verifies_keeps_alive_and_logs_out() {
    let (status, runtime, mut rx, join) = start(vec![302, 204], true, StatusCode::NO_CONTENT).await;
    wait_for(&runtime, PortalRuntime::Online).await;
    assert_eq!(rx.try_recv().unwrap().path, "/check");
    assert_eq!(rx.try_recv().unwrap().path, "/init?ssid=A%26B");
    let login = rx.try_recv().unwrap();
    assert_eq!(login.path, "/login");
    assert_eq!(login.headers["cookie"], "test=one");
    assert_eq!(login.headers["x-region"], "west");
    assert_eq!(login.body, "ip=127.0.0.1&pw=test%2Bvalue&user=a%26b&zone=7");
    assert_eq!(rx.try_recv().unwrap().path, "/check");
    let heartbeat = timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
    assert_eq!(heartbeat.path, "/heartbeat");
    status.stop_token().cancel();
    join.await.unwrap();
    assert_eq!(rx.try_recv().unwrap().path, "/logout");
    assert_eq!(**runtime.load(), PortalRuntime::Stopped);
}

#[tokio::test]
async fn online_and_unrecognized_responses_never_submit_credentials_or_logout() {
    for (code, state) in [(204, PortalRuntime::Online), (503, PortalRuntime::Retry)] {
        let (status, runtime, mut rx, join) = start(vec![code], true, StatusCode::NO_CONTENT).await;
        wait_for(&runtime, state).await;
        status.stop_token().cancel();
        join.await.unwrap();
        assert_eq!(rx.try_recv().unwrap().path, "/check");
        assert!(rx.try_recv().is_err());
    }
}

#[tokio::test]
async fn rejection_pauses_and_failed_verification_does_not_claim_online() {
    for (accepted, state) in [(false, PortalRuntime::Rejected), (true, PortalRuntime::Retry)] {
        let (status, runtime, mut rx, join) =
            start(vec![302, 302], accepted, StatusCode::NO_CONTENT).await;
        wait_for(&runtime, state).await;
        if !accepted {
            sleep(Duration::from_millis(1100)).await;
            assert_eq!(**runtime.load(), PortalRuntime::Rejected);
        }
        status.stop_token().cancel();
        join.await.unwrap();
        let mut paths = Vec::new();
        while let Ok(e) = rx.try_recv() {
            paths.push(e.path);
        }
        if accepted {
            // Login succeeded before verification failed, so stopping logs out the session.
            assert_eq!(paths, vec!["/check", "/init?ssid=A%26B", "/login", "/check", "/logout"]);
        } else {
            assert_eq!(paths, vec!["/check", "/init?ssid=A%26B", "/login"]);
        }
    }
}

#[tokio::test]
async fn failed_initial_verification_retries_within_session_and_keeps_keepalive_and_logout() {
    // Interleaved transient 503 and captive 302 responses (never 3 consecutive 302s)
    // must keep the authenticated session, cookies, keepalive, and logout on recovery.
    let (status, runtime, mut rx, join) =
        start(vec![302, 302, 503, 302, 302, 503, 204], true, StatusCode::NO_CONTENT).await;
    wait_for(&runtime, PortalRuntime::Retry).await;
    timeout(Duration::from_secs(9), async {
        while **runtime.load() != PortalRuntime::Online {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    for expected in [
        "/check",
        "/init?ssid=A%26B",
        "/login",
        "/check",
        "/check",
        "/check",
        "/check",
        "/check",
        "/check",
        "/heartbeat",
    ] {
        let sent = timeout(Duration::from_secs(3), rx.recv()).await.unwrap().unwrap();
        assert_eq!(sent.path, expected);
        if expected == "/heartbeat" {
            assert_eq!(sent.headers["cookie"], "test=one");
        }
    }
    status.stop_token().cancel();
    join.await.unwrap();
    assert_eq!(rx.try_recv().unwrap().path, "/logout");
}

#[test]
fn portal_editor_example_validates_with_credentials_and_requires_prior_extractions() {
    let mut cfg: PortalProfile = serde_json::from_str(include_str!("example.json")).unwrap();
    cfg.validate().unwrap();
    if let PortalProfileConfig::Http { login, .. } = &mut cfg.config {
        login.swap(0, 1);
    }
    assert!(cfg.validate().is_err());
}

#[tokio::test]
async fn heartbeat_failure_rechecks_connectivity_and_retains_our_cookie() {
    let (status, runtime, mut rx, join) =
        start(vec![302, 204, 204], true, StatusCode::SERVICE_UNAVAILABLE).await;
    wait_for(&runtime, PortalRuntime::Online).await;
    for expected in
        ["/check", "/init?ssid=A%26B", "/login", "/check", "/heartbeat", "/check", "/heartbeat"]
    {
        let sent = timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        assert_eq!(sent.path, expected);
        if expected == "/heartbeat" {
            assert_eq!(sent.headers["cookie"], "test=one");
        }
    }
    status.stop_token().cancel();
    join.await.unwrap();
}

/// Simulates a dual-port Dr.COM ePortal flow:
/// - Port A (`/drcom/chkstatus`): GBK-encoded JSONP + Set-Cookie
/// - Port B (`/eportal/`): shares same-host cookie across ports, receives `${param.isp}` and `${wan.mac_plain}`
#[tokio::test]
async fn drcom_eportal_gbk_jsonp_cross_port_cookie_params_and_plain_mac() {
    let online = Arc::new(AtomicBool::new(false));
    let logged_out = Arc::new(AtomicBool::new(false));
    let login_query = Arc::new(std::sync::Mutex::new(BTreeMap::<String, String>::new()));
    let login_cookie = Arc::new(std::sync::Mutex::new(String::new()));

    let status_online = online.clone();
    let status_app = Router::new().fallback(move || {
        let online = status_online.clone();
        async move {
            let result = u8::from(online.load(Ordering::SeqCst));
            // Embed GBK Chinese text inside JSONP without charset header.
            let mut body = format!("dr1002({{\"result\":{result},\"NID\":\"").into_bytes();
            body.extend_from_slice(&[0xC8, 0xCF, 0xD6, 0xA4]); // GBK "认证"
            body.extend_from_slice(b"\"});");
            (StatusCode::OK, [("set-cookie", "drcom_sid=xyz; Path=/")], Bytes::from(body))
        }
    });

    let portal_online = online.clone();
    let portal_logout = logged_out.clone();
    let portal_query = login_query.clone();
    let portal_cookie = login_cookie.clone();
    let portal_app = Router::new().fallback(move |uri: Uri, headers: HeaderMap| {
        let online = portal_online.clone();
        let logged_out = portal_logout.clone();
        let query_store = portal_query.clone();
        let cookie_store = portal_cookie.clone();
        async move {
            let params: BTreeMap<String, String> =
                form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                    .into_owned()
                    .collect();
            match params.get("a").map(String::as_str) {
                Some("login") => {
                    *cookie_store.lock().unwrap() = headers
                        .get("cookie")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    *query_store.lock().unwrap() = params.clone();
                    if params.get("user_password").map(String::as_str) == Some("good-pw") {
                        online.store(true, Ordering::SeqCst);
                        let mut body = b"dr1004({\"result\":\"1\",\"msg\":\"".to_vec();
                        body.extend_from_slice(&[0xC8, 0xCF, 0xD6, 0xA4, 0xB3, 0xC9, 0xB9, 0xA6]);
                        body.extend_from_slice(b"\"})");
                        (StatusCode::OK, Bytes::from(body))
                    } else {
                        (
                            StatusCode::OK,
                            Bytes::from_static(b"dr1004({\"result\":\"0\",\"ret_code\":1})"),
                        )
                    }
                }
                Some("logout") => {
                    online.store(false, Ordering::SeqCst);
                    logged_out.store(true, Ordering::SeqCst);
                    (StatusCode::OK, Bytes::from_static(b"dr1005({\"result\":\"1\"})"))
                }
                _ => (StatusCode::NOT_FOUND, Bytes::new()),
            }
        }
    });

    let status_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let portal_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let status_addr = status_listener.local_addr().unwrap();
    let portal_addr = portal_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(status_listener, status_app).await.unwrap() });
    tokio::spawn(async move { axum::serve(portal_listener, portal_app).await.unwrap() });

    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let profiles = PortalProfileService::new(db.portal_profile_store());
    let prof: PortalProfile = serde_json::from_value(json!({
        "name": "Dr.COM Campus",
        "config": {
            "t": "http",
            "params": {"isp": "unicom"},
            "probe": {
                "request": {
                    "method": "GET",
                    "url": format!("http://{status_addr}/drcom/chkstatus"),
                    "query": {"callback": "dr1002", "v": "${random:4}"}
                },
                "online": {"t": "json_eq", "path": "/result", "value": 1},
                "login_required": {"t": "json_eq", "path": "/result", "value": 0}
            },
            "login": [{
                "name": "login",
                "request": {
                    "method": "GET",
                    "url": format!("http://{portal_addr}/eportal/"),
                    "query": {
                        "c": "Portal",
                        "a": "login",
                        "callback": "dr1004",
                        "v": "${random:4}",
                        "user_account": ",0,${username}@${param.isp}",
                        "user_password": "${password}",
                        "wlan_user_ip": "${wan.ipv4}",
                        "wlan_user_mac": "${wan.mac_plain}"
                    }
                },
                "expect": {"t": "json_eq", "path": "/result", "value": "1"},
                "rejected": {"t": "json_eq", "path": "/ret_code", "value": 1}
            }],
            "logout": {
                "name": "logout",
                "request": {
                    "method": "GET",
                    "url": format!("http://{portal_addr}/eportal/"),
                    "query": {"c": "Portal", "a": "logout", "wlan_user_ip": "${wan.ipv4}"}
                }
            }
        }
    }))
    .unwrap();
    let prof = profiles.insert(prof).await.unwrap();

    let cfg: WanLinkPortalConfig = serde_json::from_value(json!({
        "profile_id": prof.id,
        "enable": true,
        "interval_secs": 3,
        "retry_interval_secs": 1,
        "credentials": {"username": "1910000000", "password": "good-pw"},
        "params": {"isp": "cmcc"}
    }))
    .unwrap();

    let (link, _) = LinkStateHandle::new(None);
    link.session_up(
        SessionIface::new(1, "lo", Some(MacAddr(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff))),
        Some(WanV4Lease::new(1, Ipv4Addr::LOCALHOST)),
    );
    let status = ServiceHandle::new();
    status.just_change_status(ServiceStatus::Staring);
    let runtime = Arc::new(ArcSwap::default());
    let join = tokio::spawn(run(link, 0, cfg, profiles, status.clone(), runtime.clone()));
    wait_for(&runtime, PortalRuntime::Online).await;

    assert_eq!(*login_cookie.lock().unwrap(), "drcom_sid=xyz");
    let q = login_query.lock().unwrap().clone();
    assert!((1000..=9999).contains(&q["v"].parse::<u16>().unwrap()));
    assert_eq!(q.get("user_account").map(String::as_str), Some(",0,1910000000@cmcc"));
    assert_eq!(q.get("wlan_user_mac").map(String::as_str), Some("aabbccddeeff"));
    assert_eq!(q.get("wlan_user_ip").map(String::as_str), Some("127.0.0.1"));

    status.stop_token().cancel();
    join.await.unwrap();
    assert!(logged_out.load(Ordering::SeqCst));
}

#[tokio::test]
async fn http_mode_extracts_query_string_with_body_regex() {
    let online = Arc::new(AtomicBool::new(false));
    let seen_qs = Arc::new(std::sync::Mutex::new(String::new()));
    let app_online = online.clone();
    let app_qs = seen_qs.clone();
    let app = Router::new().fallback(move |uri: Uri, body: Bytes| {
        let online = app_online.clone();
        let qs_store = app_qs.clone();
        async move {
            match uri.path() {
                "/probe" => {
                    if online.load(Ordering::SeqCst) {
                        StatusCode::NO_CONTENT.into_response()
                    } else {
                        (
                            StatusCode::OK,
                            "<script>top.self.location.href='http://192.0.2.1/eportal/index.jsp?wlanuserip=10.1.2.3&mac=aabb'</script>",
                        )
                            .into_response()
                    }
                }
                "/login" => {
                    let form: BTreeMap<String, String> =
                        form_urlencoded::parse(&body).into_owned().collect();
                    *qs_store.lock().unwrap() =
                        form.get("queryString").cloned().unwrap_or_default();
                    online.store(true, Ordering::SeqCst);
                    axum::Json(json!({"result": "success"})).into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    });
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let profiles = PortalProfileService::new(db.portal_profile_store());
    let prof: PortalProfile = serde_json::from_value(json!({
        "name": "Regex HTML Captive",
        "config": {
            "t": "http",
            "probe": {
                "request": {"method":"GET", "url":format!("{base}/probe")},
                "online": {"t":"status", "code":204},
                "login_required": {"t":"body_contains", "text":"index.jsp?"},
                "extract": {
                    "qs": {"t":"body_regex", "pattern":"index\\.jsp\\?([^'\"]+)"}
                }
            },
            "login": [{
                "name": "login",
                "request": {
                    "method": "POST",
                    "url": format!("{base}/login"),
                    "body": {"t":"form", "fields":{"userId":"${username}", "queryString":"${probe.qs}"}}
                },
                "expect": {"t":"json_eq", "path":"/result", "value":"success"}
            }]
        }
    }))
    .unwrap();
    let prof = profiles.insert(prof).await.unwrap();
    let cfg: WanLinkPortalConfig = serde_json::from_value(json!({
        "profile_id": prof.id,
        "enable": true,
        "interval_secs": 3,
        "retry_interval_secs": 1,
        "credentials": {"username": "stu01", "password": "pw"}
    }))
    .unwrap();
    let (link, _) = LinkStateHandle::new(None);
    link.session_up(
        SessionIface::new(1, "lo", None),
        Some(WanV4Lease::new(1, Ipv4Addr::LOCALHOST)),
    );
    let status = ServiceHandle::new();
    status.just_change_status(ServiceStatus::Staring);
    let runtime = Arc::new(ArcSwap::default());
    let join = tokio::spawn(run(link, 0, cfg, profiles, status.clone(), runtime.clone()));
    wait_for(&runtime, PortalRuntime::Online).await;
    assert_eq!(*seen_qs.lock().unwrap(), "wlanuserip=10.1.2.3&mac=aabb");
    status.stop_token().cancel();
    join.await.unwrap();
}

#[test]
fn srun4000_crypto_matches_known_reference_vectors() {
    assert_eq!(srun4000::srun_base64(b"landscape"), "WCiK1N0kZcVp");
    assert_eq!(
        srun4000::srun_xencode(b"aaaaaaaaaaaa", b"bbbbbbbbbbbb"),
        b"\xd4\xeb24\xa6\xe5\x7dE_\xdc\xa5\xbc\xbe\xfb\x3a\xd1"
    );
    assert_eq!(
        srun4000::srun_hmac_md5(
            "123",
            "a765ff3138693dbfa6888f05726588de53db72e1679a9341f04f9195d2ee3b8e"
        ),
        "b4cc9d0fcff069fcd31afae0b7001434"
    );
    assert_eq!(srun4000::srun_sha1("a"), "86f7e437faa5a7fce15d1ddcb9eaeaea377667b8");
}

#[tokio::test]
async fn srun4000_end_to_end_login_host_override_rejection_and_logout() {
    const CHALLENGE: &str = "a765ff3138693dbfa6888f05726588de53db72e1679a9341f04f9195d2ee3b8e";
    let online = Arc::new(AtomicBool::new(false));
    let logged_out = Arc::new(AtomicBool::new(false));
    let seen_host = Arc::new(std::sync::Mutex::new(String::new()));

    let app_online = online.clone();
    let app_logout = logged_out.clone();
    let app_host = seen_host.clone();
    let app = Router::new().fallback(move |uri: Uri, headers: HeaderMap| {
        let online = app_online.clone();
        let logged_out = app_logout.clone();
        let seen_host = app_host.clone();
        async move {
            let params: BTreeMap<String, String> =
                form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                    .into_owned()
                    .collect();
            let cb = params.get("callback").map(String::as_str).unwrap_or("_");
            match uri.path() {
                "/cgi-bin/rad_user_info" => {
                    if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) {
                        *seen_host.lock().unwrap() = host.to_owned();
                    }
                    let payload = if online.load(Ordering::SeqCst) {
                        json!({"error": "ok", "user_name": "stu2026", "online_ip": "127.0.0.1"})
                    } else {
                        json!({"error": "not_online_error"})
                    };
                    (StatusCode::OK, format!("{cb}({payload})"))
                }
                "/cgi-bin/get_challenge" => {
                    let payload = json!({
                        "challenge": CHALLENGE,
                        "client_ip": "127.0.0.1",
                        "ecode": 0,
                        "error": "ok",
                        "res": "ok"
                    });
                    (StatusCode::OK, format!("{cb}({payload})"))
                }
                "/cgi-bin/srun_portal" => match params.get("action").map(String::as_str) {
                    Some("login") => {
                        let expected_hmd5 = srun4000::srun_hmac_md5("srun-secret", CHALLENGE);
                        let expected_info = srun4000::encode_user_info(
                            "stu2026",
                            "srun-secret",
                            "127.0.0.1",
                            "7",
                            CHALLENGE,
                        )
                        .unwrap();
                        let expected_chksum = srun4000::make_chksum(
                            CHALLENGE,
                            "stu2026",
                            &expected_hmd5,
                            "7",
                            "127.0.0.1",
                            "200",
                            "1",
                            &expected_info,
                        );
                        if params.get("username").map(String::as_str) == Some("stu2026")
                            && params.get("ac_id").map(String::as_str) == Some("7")
                            && params.get("password").map(String::as_str)
                                == Some(format!("{{MD5}}{expected_hmd5}").as_str())
                            && params.get("info").map(String::as_str) == Some(expected_info.as_str())
                            && params.get("chksum").map(String::as_str)
                                == Some(expected_chksum.as_str())
                        {
                            online.store(true, Ordering::SeqCst);
                            (StatusCode::OK, format!("{cb}({{\"error\":\"ok\",\"res\":\"ok\"}})"))
                        } else {
                            (
                                StatusCode::OK,
                                format!(
                                    "{cb}({{\"error\":\"login_error\",\"error_msg\":\"E2553: Password is error.\"}})"
                                ),
                            )
                        }
                    }
                    Some("logout") => {
                        online.store(false, Ordering::SeqCst);
                        logged_out.store(true, Ordering::SeqCst);
                        (StatusCode::OK, format!("{cb}({{\"error\":\"ok\"}})"))
                    }
                    _ => (StatusCode::BAD_REQUEST, String::new()),
                },
                _ => (StatusCode::NOT_FOUND, String::new()),
            }
        }
    });

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let profiles = PortalProfileService::new(db.portal_profile_store());
    // Use an unresolvable hostname with `server_ip = 127.0.0.1` to verify Host preservation.
    let prof: PortalProfile = serde_json::from_value(json!({
        "name": "SRun 4000 Mock",
        "config": {
            "t": "srun4000",
            "url": format!("http://srun.campus.invalid:{port}"),
            "ac_id": "2",
            "server_ip": "127.0.0.1"
        }
    }))
    .unwrap();
    let prof = profiles.insert(prof).await.unwrap();

    // 1. Successful login with `ac_id` param override + logout on stop.
    let cfg: WanLinkPortalConfig = serde_json::from_value(json!({
        "profile_id": prof.id,
        "enable": true,
        "interval_secs": 3,
        "retry_interval_secs": 1,
        "credentials": {"username": "stu2026", "password": "srun-secret"},
        "params": {"ac_id": "7"}
    }))
    .unwrap();
    let (link, _) = LinkStateHandle::new(None);
    link.session_up(
        SessionIface::new(1, "lo", None),
        Some(WanV4Lease::new(1, Ipv4Addr::LOCALHOST)),
    );
    let status = ServiceHandle::new();
    status.just_change_status(ServiceStatus::Staring);
    let runtime = Arc::new(ArcSwap::default());
    let join =
        tokio::spawn(run(link.clone(), 0, cfg, profiles.clone(), status.clone(), runtime.clone()));
    wait_for(&runtime, PortalRuntime::Online).await;
    assert_eq!(*seen_host.lock().unwrap(), format!("srun.campus.invalid:{port}"));
    status.stop_token().cancel();
    join.await.unwrap();
    assert!(logged_out.load(Ordering::SeqCst));

    // 2. Wrong password triggers Rejected.
    let bad_cfg: WanLinkPortalConfig = serde_json::from_value(json!({
        "profile_id": prof.id,
        "enable": true,
        "interval_secs": 3,
        "retry_interval_secs": 1,
        "credentials": {"username": "stu2026", "password": "wrong-password"},
        "params": {"ac_id": "7"}
    }))
    .unwrap();
    let status = ServiceHandle::new();
    status.just_change_status(ServiceStatus::Staring);
    let runtime = Arc::new(ArcSwap::default());
    let join = tokio::spawn(run(link, 0, bad_cfg, profiles, status.clone(), runtime.clone()));
    wait_for(&runtime, PortalRuntime::Rejected).await;
    status.stop_token().cancel();
    join.await.unwrap();
}

const TEST_RSA_E: &str = "10001";
const TEST_RSA_N: &str = "c4e8d2276e3726575d02caa4e295f2035f8eaa1ef99ef8d36a13e99443a8e4c6756196de3442caae2cdf5529af35e2ed20120c669e0068a3";
const TEST_RSA_D: &str = "6ed124aca23f91696b640dcdbbe36d5f6ea0e8a7240eceb494a77e3540f0a6ea6f4c2650a941e4c9ac39ec81b524f6309cf15eb194a08e59";
const TEST_RSA_CIPHER: &str = "3b3b45ef7cd376843f227030314b80bb5720e379c488a59d29bb1bf318fc152ba2039a2b7321c4579cf45819c0323e11c91b59b4beac9fed";

#[test]
fn ruijie_rsa_encrypt_matches_textbook_pow_vector() {
    let encrypted =
        ruijie::rsa_encrypt("secret-pw>aa:bb:cc:dd:ee:ff", TEST_RSA_E, TEST_RSA_N).unwrap();
    assert_eq!(encrypted, TEST_RSA_CIPHER);

    // Oversized, malformed, weak, even, or out-of-range RSA parameters fail fast.
    let huge_n = "f".repeat(1025);
    assert_eq!(ruijie::rsa_encrypt("pw", TEST_RSA_E, &huge_n), Err(Failure::Retry));
    let huge_e = "1".repeat(17);
    assert_eq!(ruijie::rsa_encrypt("pw", &huge_e, TEST_RSA_N), Err(Failure::Retry));
    assert_eq!(ruijie::rsa_encrypt("pw", "10001", "deadbeef"), Err(Failure::Retry));
    assert_eq!(ruijie::rsa_encrypt("pw", "2", TEST_RSA_N), Err(Failure::Retry));
    let even_n = format!("{}2", &TEST_RSA_N[..TEST_RSA_N.len() - 1]);
    assert_eq!(ruijie::rsa_encrypt("pw", TEST_RSA_E, &even_n), Err(Failure::Retry));
    let too_long_secret = "x".repeat(64);
    assert_eq!(ruijie::rsa_encrypt(&too_long_secret, TEST_RSA_E, TEST_RSA_N), Err(Failure::Retry));
}

#[test]
fn credential_rejection_classifiers_ignore_transient_gateway_errors() {
    assert!(srun4000::is_credential_rejection("login_error", "E2553: Password is error."));
    assert!(srun4000::is_credential_rejection("userid_error", ""));
    assert!(!srun4000::is_credential_rejection("login_error", "账号服务暂不可用"));
    assert!(!srun4000::is_credential_rejection(
        "E2532",
        "The two authentication interval is short"
    ));

    assert!(ruijie::is_credential_rejection("密码错误"));
    assert!(ruijie::is_credential_rejection("Invalid username or password"));
    assert!(!ruijie::is_credential_rejection("invalid queryString"));
    assert!(!ruijie::is_credential_rejection("账号服务繁忙，请稍后再试"));
}

#[tokio::test]
async fn transient_403_on_non_credential_init_step_retries_instead_of_rejecting() {
    let init_failed_once = Arc::new(AtomicBool::new(false));
    let online = Arc::new(AtomicBool::new(false));
    let f = init_failed_once.clone();
    let o = online.clone();
    let app = Router::new().fallback(move |uri: Uri| {
        let f = f.clone();
        let o = o.clone();
        async move {
            match uri.path() {
                "/probe" => {
                    if o.load(Ordering::SeqCst) {
                        StatusCode::NO_CONTENT.into_response()
                    } else {
                        StatusCode::FOUND.into_response()
                    }
                }
                "/init" => {
                    if !f.swap(true, Ordering::SeqCst) {
                        StatusCode::FORBIDDEN.into_response()
                    } else {
                        axum::Json(json!({"token": "tok1"})).into_response()
                    }
                }
                "/login" => {
                    o.store(true, Ordering::SeqCst);
                    StatusCode::OK.into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    });
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let profiles = PortalProfileService::new(db.portal_profile_store());
    let prof: PortalProfile = serde_json::from_value(json!({
        "name": "Init 403 Retry",
        "config": {
            "t": "http",
            "probe": {
                "request": {"method":"GET","url":format!("{base}/probe")},
                "online": {"t":"status","code":204},
                "login_required": {"t":"status","code":302}
            },
            "login": [
                {"name":"init","request":{"method":"GET","url":format!("{base}/init")},
                 "extract":{"token":{"t":"json","path":"/token"}}},
                {"name":"login","request":{"method":"POST","url":format!("{base}/login"),
                    "body":{"t":"form","fields":{"u":"${username}","p":"${password}","t":"${init.token}"}}}}
            ]
        }
    }))
    .unwrap();
    let prof = profiles.insert(prof).await.unwrap();
    let cfg: WanLinkPortalConfig = serde_json::from_value(json!({
        "profile_id": prof.id,
        "enable": true,
        "interval_secs": 3,
        "retry_interval_secs": 1,
        "credentials": {"username": "u", "password": "p"}
    }))
    .unwrap();
    let (link, _) = LinkStateHandle::new(None);
    link.session_up(
        SessionIface::new(1, "lo", None),
        Some(WanV4Lease::new(1, Ipv4Addr::LOCALHOST)),
    );
    let status = ServiceHandle::new();
    status.just_change_status(ServiceStatus::Staring);
    let runtime = Arc::new(ArcSwap::default());
    let join = tokio::spawn(run(link, 0, cfg, profiles, status.clone(), runtime.clone()));
    wait_for(&runtime, PortalRuntime::Online).await;
    status.stop_token().cancel();
    join.await.unwrap();
}

#[tokio::test]
async fn ruijie_eportal_end_to_end_rsa_login_rejection_and_logout() {
    let online = Arc::new(AtomicBool::new(false));
    let logged_out_index = Arc::new(std::sync::Mutex::new(String::new()));
    let seen_service = Arc::new(std::sync::Mutex::new(String::new()));

    let app_online = online.clone();
    let app_logout = logged_out_index.clone();
    let app_service = seen_service.clone();
    let app = Router::new().fallback(move |uri: Uri, body: Bytes| {
        let online = app_online.clone();
        let logged_out = app_logout.clone();
        let seen_service = app_service.clone();
        async move {
            let query: BTreeMap<String, String> =
                form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                    .into_owned()
                    .collect();
            let form: BTreeMap<String, String> =
                form_urlencoded::parse(&body).into_owned().collect();
            match uri.path() {
                "/probe" => {
                    if online.load(Ordering::SeqCst) {
                        StatusCode::NO_CONTENT.into_response()
                    } else {
                        (
                            StatusCode::OK,
                            "<script>top.self.location.href='http://192.0.2.20/eportal/index.jsp?mac=aa:bb:cc:dd:ee:ff&userip=127.0.0.1'</script>",
                        )
                            .into_response()
                    }
                }
                "/eportal/InterFace.do" => match query.get("method").map(String::as_str) {
                    Some("pageInfo") => axum::Json(json!({
                        "publicKeyExponent": TEST_RSA_E,
                        "publicKeyModulus": TEST_RSA_N
                    }))
                    .into_response(),
                    Some("login") => {
                        *seen_service.lock().unwrap() =
                            form.get("service").cloned().unwrap_or_default();
                        let cipher_hex = form.get("password").map(String::as_str).unwrap_or("");
                        let d = BigUint::parse_bytes(TEST_RSA_D.as_bytes(), 16).unwrap();
                        let n = BigUint::parse_bytes(TEST_RSA_N.as_bytes(), 16).unwrap();
                        let decrypted = BigUint::parse_bytes(cipher_hex.as_bytes(), 16)
                            .map(|c| c.modpow(&d, &n).to_bytes_be())
                            .and_then(|b| String::from_utf8(b).ok());
                        if form.get("userId").map(String::as_str) == Some("20260001")
                            && form.get("passwordEncrypt").map(String::as_str) == Some("true")
                            && decrypted.as_deref() == Some("secret-pw>aa:bb:cc:dd:ee:ff")
                        {
                            online.store(true, Ordering::SeqCst);
                            axum::Json(json!({
                                "result": "success",
                                "userIndex": "session-idx-42"
                            }))
                            .into_response()
                        } else {
                            axum::Json(json!({
                                "result": "fail",
                                "message": "密码错误"
                            }))
                            .into_response()
                        }
                    }
                    Some("logout") => {
                        *logged_out.lock().unwrap() =
                            form.get("userIndex").cloned().unwrap_or_default();
                        online.store(false, Ordering::SeqCst);
                        axum::Json(json!({"result": "success"})).into_response()
                    }
                    _ => StatusCode::NOT_FOUND.into_response(),
                },
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    });

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let db = LandscapeDBServiceProvider::mem_test_db().await;
    let profiles = PortalProfileService::new(db.portal_profile_store());
    let prof: PortalProfile = serde_json::from_value(json!({
        "name": "Ruijie RSA Mock",
        "config": {
            "t": "ruijie_eportal",
            "url": format!("{base}/eportal"),
            "probe_url": format!("{base}/probe"),
            "service": "default",
            "password_mode": "rsa_with_mac"
        }
    }))
    .unwrap();
    let prof = profiles.insert(prof).await.unwrap();

    // 1. Successful RSA login with `service` param override + logout carrying `userIndex`.
    let cfg: WanLinkPortalConfig = serde_json::from_value(json!({
        "profile_id": prof.id,
        "enable": true,
        "interval_secs": 3,
        "retry_interval_secs": 1,
        "credentials": {"username": "20260001", "password": "secret-pw"},
        "params": {"service": "dianxin"}
    }))
    .unwrap();
    let (link, _) = LinkStateHandle::new(None);
    link.session_up(
        SessionIface::new(1, "lo", None),
        Some(WanV4Lease::new(1, Ipv4Addr::LOCALHOST)),
    );
    let status = ServiceHandle::new();
    status.just_change_status(ServiceStatus::Staring);
    let runtime = Arc::new(ArcSwap::default());
    let join =
        tokio::spawn(run(link.clone(), 0, cfg, profiles.clone(), status.clone(), runtime.clone()));
    wait_for(&runtime, PortalRuntime::Online).await;
    assert_eq!(*seen_service.lock().unwrap(), "dianxin");
    status.stop_token().cancel();
    join.await.unwrap();
    assert_eq!(*logged_out_index.lock().unwrap(), "session-idx-42");

    // 2. Wrong password triggers Rejected.
    let bad_cfg: WanLinkPortalConfig = serde_json::from_value(json!({
        "profile_id": prof.id,
        "enable": true,
        "interval_secs": 3,
        "retry_interval_secs": 1,
        "credentials": {"username": "20260001", "password": "wrong"}
    }))
    .unwrap();
    let status = ServiceHandle::new();
    status.just_change_status(ServiceStatus::Staring);
    let runtime = Arc::new(ArcSwap::default());
    let join = tokio::spawn(run(link, 0, bad_cfg, profiles, status.clone(), runtime.clone()));
    wait_for(&runtime, PortalRuntime::Rejected).await;
    status.stop_token().cancel();
    join.await.unwrap();
}

#[test]
fn request_budget_covers_substitutions_across_fields_and_encoding() {
    let mut vars = Variables::default();
    vars.set("large", "x".repeat(8192));
    vars.set("escaped", "&".repeat(8192));
    vars.set("control", "\u{1}".repeat(8192));
    for body in [
        json!({"t":"raw","content_type":"text/plain","content":"${large}".repeat(1000)}),
        json!({"t":"json","value":["${large}","${large}".repeat(5)]}),
        json!({"t":"json","value":["${control}","${control}"]}),
        json!({"t":"form","fields":{"a":"${escaped}","b":"${escaped}"}}),
    ] {
        let req = serde_json::from_value(json!({
            "method":"POST","url":"https://portal.test",
            "headers":{"x-test":"${large}"},"query":{"q":"${large}"},"body":body
        }))
        .unwrap();
        assert_eq!(vars.build(&req).unwrap_err(), Failure::InvalidConfig);
    }
}

#[test]
fn extracts_multiple_jsonp_values_and_regex_from_one_response() {
    let mut vars = Variables::default();
    let rules = serde_json::from_value(json!({
        "user":{"t":"json","path":"/data/user"},
        "count":{"t":"json","path":"/count"},
        "callback":{"t":"body_regex","pattern":"^([a-z]+)"}
    }))
    .unwrap();
    let response =
        http::Response::new(Bytes::from_static(br#"cb({"data":{"user":"guest"},"count":3})"#));
    vars.extract("init", &rules, &response).unwrap();
    let request = serde_json::from_value(json!({
        "method":"GET","url":"https://portal.test/",
        "query":{"q":"${init.callback}-${init.user}-${init.count}"}
    }))
    .unwrap();
    assert_eq!(vars.build(&request).unwrap().uri().query(), Some("q=cb-guest-3"));
}

#[test]
fn ruijie_only_recognizes_redirect_headers_or_successful_script_redirects() {
    let url = "http://portal.test/eportal/index.jsp?a=1";
    let probe = |code, body: String| {
        let response = http::Response::builder()
            .status(code)
            .header("location", url)
            .body(Bytes::from(body))
            .unwrap();
        ruijie::extract_query_string(&response)
    };
    for code in [200, 403, 503] {
        assert_eq!(probe(code, format!(r#"<a href="{url}">login</a>"#)), None);
    }
    for html in [
        r#"<div data-location="/index.jsp?a=1"></div>"#.to_owned(),
        format!("location.href='{url}'"),
        format!("<script></script>window.location='{url}'"),
        format!("<script data-location='{url}'></script>"),
        format!("<script>unrelated.location.href='{url}'</script>"),
        format!("<script>// location.replace('{url}')\n</script>"),
        format!("<script>/* window.location='{url}'; */</script>"),
        format!(r#"<script type="application/json">{{"r":"location.href='{url}'"}}</script>"#),
        format!(r#"<script type="text/template">location.href='{url}'</script>"#),
        r#"<script>location.href='http://portal.test/error?next=index.jsp?a=1'</script>"#
            .to_owned(),
    ] {
        assert_eq!(probe(200, html.clone()), None, "{html}");
    }
    // Redirect Location header must actually target an index.jsp path, not a query parameter.
    let bad_location = http::Response::builder()
        .status(302)
        .header("location", "http://portal.test/error?next=index.jsp?a=1")
        .body(Bytes::new())
        .unwrap();
    assert_eq!(ruijie::extract_query_string(&bad_location), None);
    for method in ["replace", "assign"] {
        let script = format!(
            "<script>init()</script><SCRIPT type='text/javascript'>\nparent.location.{method}('{url}')</SCRIPT>"
        );
        assert_eq!(probe(200, script).as_deref(), Some("a=1"));
    }
    for target in ["location.href", "window.location", "top.self.location.href"] {
        let script = format!("<script>{target} = '{url}'</script>");
        assert_eq!(probe(503, script.clone()), None);
        assert_eq!(probe(200, script).as_deref(), Some("a=1"));
    }
    for code in [301, 302, 303, 307, 308] {
        assert_eq!(probe(code, String::new()).as_deref(), Some("a=1"));
    }
}

#[tokio::test]
async fn rejected_heartbeat_pauses_without_reprobe_and_stop_logs_out() {
    let (status, runtime, mut rx, join) = start(vec![302, 204], true, StatusCode::FORBIDDEN).await;
    wait_for(&runtime, PortalRuntime::Rejected).await;
    for path in ["/check", "/init?ssid=A%26B", "/login", "/check", "/heartbeat"] {
        assert_eq!(rx.try_recv().unwrap().path, path);
    }
    assert!(timeout(Duration::from_millis(1100), rx.recv()).await.is_err());
    status.stop_token().cancel();
    join.await.unwrap();
    let logout = rx.try_recv().unwrap();
    assert_eq!(logout.path, "/logout");
    assert_eq!(logout.headers["cookie"], "test=one");
    assert!(rx.try_recv().is_err());
}
