use super::*;
use crate::wan_link_service::http_client::WanHttpClient;
use hickory_proto::op::OpCode;
use hickory_proto::rr::Record;
use hickory_proto::rr::rdata::{A, CNAME};
use landscape_common::domain::wan::link::{WanIpv4Lease, WanSessionIface};
use tokio::net::TcpListener;

const SOURCE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
const PRIMARY: Ipv4Addr = Ipv4Addr::LOCALHOST;
const SECONDARY: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

fn setup(
    servers: &[Ipv4Addr],
    port: u16,
) -> (WanLinkStateHandle, WanSocketBinding, WanLinkResolver) {
    let (link, _) = WanLinkStateHandle::new(None);
    link.session_up_with_dns(
        WanSessionIface::new(1, "lo", None),
        Some(WanIpv4Lease::new(1, SOURCE)),
        WanUpstreamDns::from_ipv4(servers.iter().copied()),
    );
    let binding = WanSocketBinding {
        iface_name: "lo".into(),
        ifindex: 1,
        src: SOURCE.into(),
        chain_id: 0,
    };
    let mut resolver = WanLinkResolver::new(&link, &link.snapshot().session);
    resolver.port = port;
    (link, binding, resolver)
}

async fn receive(server: &UdpSocket) -> (Message, SocketAddr) {
    let mut buf = [0; 512];
    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
    assert_eq!(peer.ip(), SOURCE);
    let request = Message::from_vec(&buf[..len]).unwrap();
    assert!(request.metadata.recursion_desired);
    assert_eq!(request.queries[0].query_type(), RecordType::A);
    let mut reply = Message::response(request.metadata.id, OpCode::Query);
    reply.queries = request.queries;
    (reply, peer)
}

async fn respond(server: &UdpSocket, code: ResponseCode) {
    let (mut reply, peer) = receive(server).await;
    reply.metadata.response_code = code;
    let name = reply.queries[0].name().clone();
    let ip = server.local_addr().unwrap().ip();
    if let (ResponseCode::NoError, IpAddr::V4(ip)) = (code, ip) {
        reply.answers.push(Record::from_rdata(name, 60, RData::A(A(ip))));
    }
    server.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
}

#[tokio::test]
async fn truncated_udp_retries_over_bound_tcp_and_only_accepts_the_alias_chain() {
    let tcp = TcpListener::bind((PRIMARY, 0)).await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let (_link, binding, resolver) = setup(&[PRIMARY], addr.port());
    let server = tokio::spawn(async move {
        let (mut reply, peer) = receive(&udp).await;
        let mut unrelated = reply.clone();
        unrelated.metadata.id ^= 1;
        udp.send_to(&unrelated.to_vec().unwrap(), peer).await.unwrap();
        reply.metadata.truncation = true;
        udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();

        let (mut stream, peer) = tcp.accept().await.unwrap();
        assert_eq!(peer.ip(), SOURCE);
        let mut buf = vec![0; stream.read_u16().await.unwrap() as usize];
        stream.read_exact(&mut buf).await.unwrap();
        let request = Message::from_vec(&buf).unwrap();
        assert_eq!(request.queries, reply.queries);
        assert_eq!(request.metadata.id, reply.metadata.id);
        reply.metadata.truncation = false;
        let alias = Name::from_ascii("login.test.").unwrap();
        reply.answers = vec![
            Record::from_rdata(
                Name::from_ascii("other.test.").unwrap(),
                60,
                RData::A(A(SECONDARY)),
            ),
            Record::from_rdata(alias.clone(), 60, RData::A(A(PRIMARY))),
            Record::from_rdata(reply.queries[0].name().clone(), 60, RData::CNAME(CNAME(alias))),
        ];
        let buf = reply.to_vec().unwrap();
        stream.write_u16(buf.len() as u16).await.unwrap();
        stream.write_all(&buf).await.unwrap();
    });
    let ips = resolver.resolve(&binding, "portal.test").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(PRIMARY)]);
    server.await.unwrap();
}

#[tokio::test]
async fn retries_server_failure_and_reads_renewed_dns_without_caching() {
    let first = UdpSocket::bind((PRIMARY, 0)).await.unwrap();
    let port = first.local_addr().unwrap().port();
    let second = UdpSocket::bind((SECONDARY, port)).await.unwrap();
    let (link, binding, resolver) = setup(&[PRIMARY], port);
    let resolver = resolver.with_dns_servers(&[]).unwrap();
    let server = tokio::spawn(async move {
        respond(&first, ResponseCode::NoError).await;
        respond(&first, ResponseCode::ServFail).await;
        respond(&second, ResponseCode::NoError).await;
    });
    let ips = resolver.resolve(&binding, "portal.test").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(PRIMARY)]);
    link.set_v4_lease_with_dns(
        Some(WanIpv4Lease::new(1, SOURCE)),
        WanUpstreamDns::from_ipv4([PRIMARY, SECONDARY]),
    );
    let ips = resolver.resolve(&binding, "portal.test").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(SECONDARY)]);
    server.await.unwrap();
}

#[tokio::test]
async fn manual_dns_retries_in_order_without_using_or_changing_link_dns() {
    let first = UdpSocket::bind((PRIMARY, 0)).await.unwrap();
    let port = first.local_addr().unwrap().port();
    let second = UdpSocket::bind((SECONDARY, port)).await.unwrap();
    let upstream = Ipv4Addr::new(127, 0, 0, 4);
    let unused = std::net::UdpSocket::bind((upstream, port)).unwrap();
    unused.set_nonblocking(true).unwrap();
    let (link, binding, resolver) = setup(&[upstream], port);
    let resolver = resolver.with_dns_servers(&[PRIMARY, PRIMARY, SECONDARY]).unwrap();
    let server = tokio::spawn(async move {
        respond(&first, ResponseCode::ServFail).await;
        respond(&second, ResponseCode::NoError).await;
        respond(&first, ResponseCode::ServFail).await;
        respond(&second, ResponseCode::ServFail).await;
    });

    let ips = resolver.resolve(&binding, "localhost").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(SECONDARY)]);
    let error = resolver.resolve(&binding, "localhost").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(unused.recv_from(&mut [0; 512]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    assert_eq!(link.snapshot().session.upstream_dns.ipv4, vec![upstream]);
    server.await.unwrap();
}

#[tokio::test]
async fn silent_servers_leave_time_for_last_dns_and_tcp_connect() {
    let ips = (4..=11).map(|n| Ipv4Addr::new(127, 0, 0, n)).collect::<Vec<_>>();
    let last = *ips.last().unwrap();
    let good = UdpSocket::bind((last, 0)).await.unwrap();
    let port = good.local_addr().unwrap().port();
    // Bind without reading so each failed lookup consumes its full timeout.
    let mut silent = Vec::new();
    for &ip in &ips[..ips.len() - 1] {
        silent.push(UdpSocket::bind((ip, port)).await.unwrap());
    }
    let (_link, binding, resolver) = setup(&ips, port);
    let listener = TcpListener::bind((last, 0)).await.unwrap();
    let http_port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        respond(&good, ResponseCode::NoError).await;
        let (mut client, _) = listener.accept().await.unwrap();
        let mut buf = [0; 512];
        assert!(client.read(&mut buf).await.unwrap() > 0);
        client.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
    });
    let client = WanHttpClient::with_options(
        binding,
        crate::wan_link_service::http_client::WanHttpOptions {
            resolver: Arc::new(resolver),
            connect_timeout: Duration::from_secs(2),
            ..Default::default()
        },
    )
    .unwrap();
    let response = client.get(&format!("http://portal.test:{http_port}/")).await.unwrap();
    assert_eq!(response.body(), "ok");
    server.await.unwrap();
}

#[tokio::test]
async fn wan_only_resolution_tracks_dns_arrival_and_removal() {
    let udp = UdpSocket::bind((PRIMARY, 0)).await.unwrap();
    let (link, binding, resolver) = setup(&[], udp.local_addr().unwrap().port());
    let resolver = resolver.without_system_dns();
    let lease = Some(WanIpv4Lease::new(1, SOURCE));
    assert_eq!(
        resolver.resolve(&binding, "localhost").await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    link.set_v4_lease_with_dns(lease, WanUpstreamDns::from_ipv4([PRIMARY]));
    let server = tokio::spawn(async move { respond(&udp, ResponseCode::NoError).await });
    let answer = resolver.resolve(&binding, "portal.test").await.unwrap();
    assert_eq!(answer, vec![IpAddr::V4(PRIMARY)]);
    server.await.unwrap();
    link.set_v4_lease(lease);
    assert_eq!(
        resolver.resolve(&binding, "localhost").await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn manual_dns_failure_with_no_link_dns_does_not_use_system_dns() {
    let udp = UdpSocket::bind((PRIMARY, 0)).await.unwrap();
    let (link, binding, resolver) = setup(&[], udp.local_addr().unwrap().port());
    let resolver = resolver.with_dns_servers(&[PRIMARY]).unwrap();
    let server = tokio::spawn(async move { respond(&udp, ResponseCode::ServFail).await });
    assert!(resolver.resolve(&binding, "localhost").await.is_err());
    server.await.unwrap();

    link.session_down();
    let error = resolver.resolve(&binding, "localhost").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

#[test]
fn invalid_manual_dns_is_rejected_instead_of_selecting_another_source() {
    let (link, _, _) = setup(&[PRIMARY], 53);
    for ip in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, Ipv4Addr::new(224, 0, 0, 1)] {
        assert!(matches!(
            WanHttpClient::for_link_with_dns(&link, 0, &[ip]),
            Err(WanHttpError::InvalidDnsServer(invalid)) if invalid == ip
        ));
    }
}

#[tokio::test]
async fn configured_dns_never_falls_back_to_system_even_for_localhost() {
    let udp = UdpSocket::bind((PRIMARY, 0)).await.unwrap();
    let (link, binding, resolver) = setup(&[PRIMARY], udp.local_addr().unwrap().port());
    let server = tokio::spawn(async move {
        respond(&udp, ResponseCode::NXDomain).await;
        respond(&udp, ResponseCode::ServFail).await;
    });
    let error = resolver.resolve(&binding, "localhost").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(resolver.resolve(&binding, "localhost").await.is_err());
    server.await.unwrap();

    link.set_v4_lease(Some(WanIpv4Lease::new(1, SOURCE)));
    let ips = resolver.resolve(&binding, "localhost").await.unwrap();
    assert!(ips.iter().any(IpAddr::is_loopback));
}

#[tokio::test]
async fn revoked_and_reacquired_address_cannot_revive_resolver() {
    let (link, binding, resolver) = setup(&[], 53);
    let lease = Some(WanIpv4Lease::new(1, SOURCE));
    link.set_v4_lease(lease);
    assert!(resolver.resolve(&binding, "localhost").await.is_ok());
    link.set_v4_lease(None);
    link.set_v4_lease(lease);
    assert_eq!(
        resolver.resolve(&binding, "localhost").await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn disconnected_or_redialed_link_cannot_use_old_resolver() {
    let (link, binding, resolver) = setup(&[], 53);
    link.session_down();
    assert!(matches!(WanHttpClient::for_link(&link, 0), Err(WanHttpError::InvalidBinding)));
    link.session_up(WanSessionIface::new(1, "lo", None), Some(WanIpv4Lease::new(1, SOURCE)));
    let error = resolver.resolve(&binding, "localhost").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

#[tokio::test(start_paused = true)]
async fn unreachable_dns_times_out_instead_of_using_system_resolution() {
    let udp = UdpSocket::bind((PRIMARY, 0)).await.unwrap();
    let (_link, binding, resolver) = setup(&[PRIMARY], udp.local_addr().unwrap().port());
    let error = resolver.resolve(&binding, "localhost").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn follows_an_incomplete_cname_chain_and_stops_on_a_loop() {
    let udp = UdpSocket::bind((PRIMARY, 0)).await.unwrap();
    let (_link, binding, resolver) = setup(&[PRIMARY], udp.local_addr().unwrap().port());
    let server = tokio::spawn(async move {
        let alias = Name::from_ascii("login.test.").unwrap();
        for expected in ["portal.test.", "login.test."] {
            let (mut reply, peer) = receive(&udp).await;
            let name = reply.queries[0].name().clone();
            assert_eq!(name, Name::from_ascii(expected).unwrap());
            reply.answers.push(Record::from_rdata(name, 60, RData::CNAME(CNAME(alias.clone()))));
            udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    let error = resolver.resolve(&binding, "portal.test").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    server.await.unwrap();
}
