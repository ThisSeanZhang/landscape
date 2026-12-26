use super::*;
use axum::Router;
use axum::extract::ConnectInfo;
use axum::routing::{get, post};
use http::{HeaderMap, StatusCode};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn loopback() -> WanSocketBinding {
    WanSocketBinding {
        iface_name: "lo".into(),
        ifindex: 1,
        src: Ipv4Addr::LOCALHOST.into(),
        chain_id: 0,
    }
}

async fn serve(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    addr
}

#[tokio::test]
async fn requests_preserve_headers_body_and_redirects() {
    let app = Router::new()
        .route(
            "/post",
            post(|headers: HeaderMap, body: Bytes| async move {
                (StatusCode::CREATED, [("x-echo", headers["x-label"].clone())], body)
            }),
        )
        .route("/redirect", get(|| async { axum::response::Redirect::temporary("/next") }))
        .route("/echo", post(|body: Bytes| async move { body }));
    let addr = serve(app).await;
    let client = WanHttpClient::new(loopback()).unwrap();
    let request = Request::post(format!("http://{addr}/post"))
        .header("x-label", "test")
        .body(Bytes::from_static(b"test\0data"))
        .unwrap();
    let result = client.request(request).await.unwrap();
    assert_eq!(result.status(), StatusCode::CREATED);
    assert_eq!(result.headers()["x-echo"], "test");
    assert_eq!(result.body().as_ref(), b"test\0data");
    let result = client.post(&format!("http://{addr}/echo"), "example").await.unwrap();
    assert_eq!(result.body(), "example");
    let result = client.get(&format!("http://{addr}/redirect")).await.unwrap();
    assert_eq!(result.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(result.headers()["location"], "/next");
}

#[tokio::test]
async fn only_clones_share_connections_and_each_link_binds_its_source() {
    let addr = serve(Router::new().route(
        "/",
        get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
    ))
    .await;
    let url = format!("http://{addr}/");
    let a = WanHttpClient::new(loopback()).unwrap();
    let b =
        WanHttpClient::new(WanSocketBinding { src: "127.0.0.2".parse().unwrap(), ..loopback() })
            .unwrap();
    let first = a.get(&url).await.unwrap();
    let second = a.clone().get(&url).await.unwrap();
    assert_eq!(first.body(), second.body());
    assert!(first.body().starts_with(b"127.0.0.1:"));
    assert!(b.get(&url).await.unwrap().body().starts_with(b"127.0.0.2:"));
}

#[tokio::test]
async fn missing_interface_and_wrong_address_family_never_dial_unbound() {
    let addr = serve(Router::new().route("/", get(|| async { "unexpected" }))).await;
    let url = format!("http://{addr}/");
    for binding in [
        WanSocketBinding { iface_name: "missing-wan".into(), ..loopback() },
        WanSocketBinding { src: Ipv6Addr::LOCALHOST.into(), ..loopback() },
    ] {
        let client = WanHttpClient::new(binding).unwrap();
        assert!(
            matches!(client.get(&url).await, Err(WanHttpError::Transport(err)) if err.is_connect())
        );
    }
    for name in ["", "lo\0other", "a-name-longer-than-ifnamsiz"] {
        assert!(matches!(
            WanHttpClient::new(WanSocketBinding { iface_name: name.into(), ..loopback() }),
            Err(WanHttpError::InvalidBinding)
        ));
    }
}

#[tokio::test]
async fn invalid_uris_and_oversize_responses_are_rejected() {
    let client = WanHttpClient::with_options(
        loopback(),
        WanHttpOptions { max_response_bytes: 4, ..Default::default() },
    )
    .unwrap();
    for url in
        ["/relative", "ftp://example.com", "http://user@localhost/", "http://localhost:99999"]
    {
        assert!(matches!(client.get(url).await, Err(WanHttpError::InvalidUri)), "{url}");
    }
    let addr = serve(Router::new().route("/", get(|| async { "12345" }))).await;
    assert!(matches!(
        client.get(&format!("http://{addr}")).await,
        Err(WanHttpError::ResponseTooLarge(4))
    ));
}

#[tokio::test]
async fn connection_timeout_covers_tls_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = WanHttpClient::with_options(
        loopback(),
        WanHttpOptions {
            connect_timeout: Duration::from_millis(100),
            request_timeout: Duration::from_secs(2),
            ..Default::default()
        },
    )
    .unwrap();
    let result = client.get(&format!("https://{}", listener.local_addr().unwrap())).await;
    assert!(matches!(result, Err(WanHttpError::ConnectTimeout)), "{result:?}");
}

#[tokio::test]
async fn request_timeout_includes_stalled_response_body() {
    let app = Router::new().route(
        "/",
        get(|| async {
            axum::body::Body::from_stream(futures::stream::pending::<io::Result<Bytes>>())
        }),
    );
    let addr = serve(app).await;
    let client = WanHttpClient::with_options(
        loopback(),
        WanHttpOptions {
            request_timeout: Duration::from_millis(150),
            ..Default::default()
        },
    )
    .unwrap();
    let result = client.get(&format!("http://{addr}")).await;
    assert!(matches!(result, Err(WanHttpError::RequestTimeout)), "{result:?}");
}

#[tokio::test]
async fn ipv6_literal_bypasses_name_resolution() {
    let listener = match TcpListener::bind("[::1]:0").await {
        Ok(listener) => listener,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
            ) =>
        {
            return;
        }
        Err(err) => panic!("{err}"),
    };
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/", get(|| async { "v6" }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = WanHttpClient::with_options(
        WanSocketBinding { src: Ipv6Addr::LOCALHOST.into(), ..loopback() },
        WanHttpOptions {
            resolver: Arc::new(TestResolver),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(client.get(&format!("http://{addr}/")).await.unwrap().body(), "v6");
}

struct TestResolver;

#[async_trait::async_trait]
impl WanHttpResolver for TestResolver {
    async fn resolve(&self, binding: &WanSocketBinding, host: &str) -> io::Result<Vec<IpAddr>> {
        assert_eq!(binding.iface_name, "lo");
        assert_eq!(host, "portal.test");
        Ok(vec![Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()])
    }
}

#[tokio::test]
async fn https_verifies_certificate_and_preserves_hostname_with_custom_resolution() {
    let cert = rcgen::generate_simple_self_signed(vec!["portal.test".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(stream).await.is_err());
        let (stream, _) = listener.accept().await.unwrap();
        let stream = acceptor.accept(stream).await.unwrap();
        assert_eq!(stream.get_ref().1.server_name(), Some("portal.test"));
        let mut stream = BufReader::new(stream);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(stream.read_line(&mut headers).await.unwrap(), 0);
        }
        assert!(headers.to_lowercase().contains(&format!("host: portal.test:{port}\r\n")));
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let options = || WanHttpOptions {
        resolver: Arc::new(TestResolver),
        ..Default::default()
    };
    let url = format!("https://portal.test:{port}/");
    let client = WanHttpClient::with_options(loopback(), options()).unwrap();
    assert!(
        matches!(client.get(&url).await, Err(WanHttpError::Transport(err)) if err.is_connect())
    );
    let client = WanHttpClient::with_roots(loopback(), options(), roots).unwrap();
    assert_eq!(client.get(&url).await.unwrap().body(), "ok");
    task.await.unwrap();
}

#[tokio::test]
async fn portal_without_wan_dns_skips_names_but_allows_literals_and_host_overrides() {
    use landscape_common::domain::wan::link::{WanIpv4Lease, WanSessionIface};

    let addr = serve(Router::new().route("/", get(|| async { "ok" }))).await;
    let (link, _) = WanLinkStateHandle::new(None);
    link.session_up(
        WanSessionIface::new(1, "lo", None),
        Some(WanIpv4Lease::new(1, Ipv4Addr::LOCALHOST)),
    );
    let client =
        WanHttpClient::for_portal(&link, 0, &[], Some(("portal.test", Ipv4Addr::LOCALHOST)))
            .unwrap();
    // localhost resolves via the system even with no DNS servers on the WAN.
    let url = format!("http://localhost:{}/", addr.port());
    assert!(matches!(client.get(&url).await, Err(WanHttpError::Transport(e)) if e.is_connect()));
    assert_eq!(client.get(&format!("http://{addr}/")).await.unwrap().body(), "ok");
    let pinned = format!("http://portal.test:{}/", addr.port());
    assert_eq!(client.get(&pinned).await.unwrap().body(), "ok");
}

#[tokio::test]
async fn lease_revocation_permanently_invalidates_pooled_client() {
    use landscape_common::domain::wan::link::{WanIpv4Lease, WanSessionIface};
    let addr = serve(Router::new().route("/", get(|| async { "ok" }))).await;
    let url = format!("http://{addr}/");
    let (link, _) = WanLinkStateHandle::new(None);
    let lease = Some(WanIpv4Lease::new(1, Ipv4Addr::LOCALHOST));
    link.session_up(WanSessionIface::new(1, "lo", None), lease);
    let client = WanHttpClient::for_link(&link, 0).unwrap();
    link.set_v4_lease(lease);
    assert_eq!(client.get(&url).await.unwrap().body(), "ok");
    link.set_v4_lease(None);
    link.set_v4_lease(lease);
    assert!(matches!(client.get(&url).await, Err(WanHttpError::SessionChanged)));
    assert_eq!(WanHttpClient::for_link(&link, 0).unwrap().get(&url).await.unwrap().body(), "ok");
}

#[tokio::test]
async fn link_bound_client_enforces_session_epoch_across_literals_overrides_pool_and_inflight() {
    use landscape_common::domain::wan::link::{WanIpv4Lease, WanSessionIface};

    let app = Router::new().route("/fast", get(|| async { "ok" })).route(
        "/slow",
        get(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            "late"
        }),
    );
    let addr = serve(app).await;
    let port = addr.port();

    let (link, _) = WanLinkStateHandle::new(None);
    link.session_up(
        WanSessionIface::new(1, "lo", None),
        Some(WanIpv4Lease::new(1, Ipv4Addr::LOCALHOST)),
    );

    // IP literal host_override must be rejected instead of silently ignored.
    assert!(matches!(
        WanHttpClient::for_link_with_dns_and_override(
            &link,
            0,
            &[],
            Some(("127.0.0.1", Ipv4Addr::LOCALHOST)),
        ),
        Err(WanHttpError::InvalidUri)
    ));

    let client = WanHttpClient::for_link_with_dns_and_override(
        &link,
        0,
        &[],
        Some(("portal.test", Ipv4Addr::LOCALHOST)),
    )
    .unwrap();

    // Prime pooled connections for both IP literal and host override paths.
    assert_eq!(client.get(&format!("http://{addr}/fast")).await.unwrap().body(), "ok");
    assert_eq!(client.get(&format!("http://portal.test:{port}/fast")).await.unwrap().body(), "ok");

    // In-flight request cancels promptly when session changes.
    let inflight_client = client.clone();
    let inflight =
        tokio::spawn(async move { inflight_client.get(&format!("http://{addr}/slow")).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    link.session_down();
    link.session_up(
        WanSessionIface::new(1, "lo", None),
        Some(WanIpv4Lease::new(1, Ipv4Addr::LOCALHOST)),
    );
    assert!(matches!(inflight.await.unwrap(), Err(WanHttpError::SessionChanged)));

    // Subsequent requests over IP literal (pooled) and HostOverrideResolver also fail.
    assert!(matches!(
        client.get(&format!("http://{addr}/fast")).await,
        Err(WanHttpError::SessionChanged)
    ));
    assert!(matches!(
        client.get(&format!("http://portal.test:{port}/fast")).await,
        Err(WanHttpError::SessionChanged)
    ));
}
