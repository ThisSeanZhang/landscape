use tokio::sync::mpsc;
use tokio::time::Duration;

use landscape_common::net::MacAddr;
use landscape_common::net_proto::ppp::PointToPoint;
use landscape_common::net_proto::pppoe::{PPPoEFrame, PPPoETag};
use landscape_common::service::{ServiceHandle, ServiceStatus};

use super::PPPoEClientConfig;

use super::link::PppoeLink;
use super::ppp::lcp::AuthProtocol;
use super::rx::PppoeRx;
use super::test_support::{discover as run, run_lcp};
use super::{DEFAULT_TIMEOUT, ETH_P_PPOED, ETH_P_PPOES, MAX_LCP_RETRIES};

fn ensure_test_env() {
    unsafe { std::env::set_var("LANDSCAPE_IGNORE_CLI_ARGS", "1") };
}

fn test_config() -> PPPoEClientConfig {
    PPPoEClientConfig::new(
        uuid::Uuid::new_v4(),
        1,
        "eth0".into(),
        MacAddr::new(0x02, 0x03, 0x04, 0x05, 0x06, 0x07),
        "testuser".into(),
        "testpass".into(),
        1492,
        None,
    )
}

const SERVER_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
fn wrap_eth(dst: &[u8], src: &[u8], ethertype: u16, payload: Vec<u8>) -> Vec<u8> {
    let mut packet = dst.to_vec();
    packet.extend(src);
    packet.extend(ethertype.to_be_bytes());
    packet.extend(payload);
    packet
}

fn build_pado(host_uniq: u32) -> Vec<u8> {
    build_pado_with_ac_name(host_uniq, "test-ac")
}

fn build_pado_with_ac_name(host_uniq: u32, ac_name: &str) -> Vec<u8> {
    let mut frame = PPPoEFrame::get_offer_with_host_uniq(host_uniq);
    PPPoETag::ServiceName(vec![]).write_to(&mut frame.payload);
    frame.payload.extend(PPPoETag::AcName(ac_name.as_bytes().to_vec()).decode_options());
    frame.length = frame.payload.len() as u16;
    wrap_eth(&SERVER_MAC, &SERVER_MAC, ETH_P_PPOED, frame.convert_to_payload())
}

fn build_pads(host_uniq: u32, session_id: u16) -> Vec<u8> {
    let mut frame = PPPoEFrame {
        ver: 1,
        t: 1,
        code: 0x65,
        sid: session_id,
        length: 0,
        payload: vec![],
    };
    PPPoETag::ServiceName(vec![]).write_to(&mut frame.payload);
    frame.payload.extend(PPPoETag::HostUniq(host_uniq).decode_options());
    frame.length = frame.payload.len() as u16;
    wrap_eth(&SERVER_MAC, &SERVER_MAC, ETH_P_PPOED, frame.convert_to_payload())
}

fn build_pppoe_session(sid: u16, ppp_payload: Vec<u8>) -> Vec<u8> {
    let frame = PPPoEFrame {
        ver: 1,
        t: 1,
        code: 0,
        sid,
        length: ppp_payload.len() as u16,
        payload: ppp_payload,
    };
    wrap_eth(&SERVER_MAC, &SERVER_MAC, ETH_P_PPOES, frame.convert_to_payload())
}

fn build_lcp_config_request(id: u8, mru: u16, magic: u32, auth_type: u16) -> Vec<u8> {
    PointToPoint::request_mru_with_auth(id, mru, magic, auth_type)
}

fn build_lcp_config_nak(id: u8, mru: u16, magic: u32) -> Vec<u8> {
    PointToPoint::nak_mru(id, mru, magic)
}

/// LCP Config-Request with a caller-supplied Authentication-Protocol
/// option (MRU and Magic-Number are always included).
fn build_lcp_config_request_auth(id: u8, mru: u16, magic: u32, auth_option: &[u8]) -> Vec<u8> {
    let mut payload = vec![1, 4];
    payload.extend(mru.to_be_bytes());
    payload.extend(auth_option);
    payload.extend([5, 6]);
    payload.extend(magic.to_be_bytes());
    PointToPoint {
        protocol: 0xc021,
        code: 1,
        id,
        length: payload.len() as u16 + 4,
        payload,
    }
    .convert_to_payload()
}

fn extract_host_uniq(packet: &[u8]) -> Option<u32> {
    if packet.len() < 20 {
        return None;
    }
    let frame = PPPoEFrame::new(&packet[14..])?;
    for tag in PPPoETag::from_bytes(&frame.payload) {
        if let PPPoETag::HostUniq(id) = tag {
            return Some(id);
        }
    }
    None
}

fn extract_pppoe_code(packet: &[u8]) -> Option<u8> {
    if packet.len() < 15 {
        return None;
    }
    Some(packet[14 + 1])
}

fn extract_lcp_packet(packet: &[u8], expect_sid: u16) -> Option<PointToPoint> {
    if packet.len() < 16 {
        return None;
    }
    if u16::from_be_bytes([packet[12], packet[13]]) != ETH_P_PPOES {
        return None;
    }
    let frame = PPPoEFrame::new(&packet[14..])?;
    if frame.sid != expect_sid {
        return None;
    }
    PointToPoint::new(&frame.payload)
}

// ── unit tests ──────────────────────────────────────────────────────────

mod unit {
    use super::*;

    #[test]
    fn discovery_tag_error_formats_reason() {
        ensure_test_env();
        assert_eq!(
            super::super::link::discovery_tag_error(&PPPoETag::ServiceNameError(
                b"no such service".to_vec()
            ))
            .as_deref(),
            Some("Service-Name-Error: no such service")
        );
        // An empty message degrades to the bare tag name
        assert_eq!(
            super::super::link::discovery_tag_error(&PPPoETag::ACSystemError(vec![])).as_deref(),
            Some("AC-System-Error")
        );
        // Non-error tags are not errors
        assert_eq!(super::super::link::discovery_tag_error(&PPPoETag::AcName(vec![])), None);
        assert_eq!(super::super::link::discovery_tag_error(&PPPoETag::HostUniq(1)), None);
    }

    #[test]
    fn extract_l2_valid() {
        ensure_test_env();
        // dst(6) + src(6) + ethertype(2) + payload(2) = 16 bytes
        let data: Vec<u8> = [0xFFu8; 6]
            .into_iter() // dst
            .chain([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]) // src
            .chain([0x88, 0x63]) // ethertype
            .chain([0xaa, 0xbb]) // payload
            .collect();
        let (src, ethertype, payload) = super::super::link::extract_l2(&data).unwrap();
        assert_eq!(src, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(ethertype, 0x8863);
        assert_eq!(payload, &[0xaa, 0xbb]);
    }

    #[test]
    fn extract_l2_too_short() {
        ensure_test_env();
        assert!(super::super::link::extract_l2(&[0u8; 10]).is_none());
    }
}

// ── async integration tests ─────────────────────────────────────────────

mod integration {
    use super::*;

    #[tokio::test]
    async fn concurrent_discovery_matches_only_its_own_chain() {
        ensure_test_env();
        let dial = |chain_id| {
            let (mut tx, from_client) = mpsc::channel(16);
            let (to_client, mut rx) = mpsc::channel(16);
            let mut config = test_config();
            config.chain_id = chain_id;
            let task = tokio::spawn(async move {
                let status = ServiceHandle::new();
                status.just_change_status(ServiceStatus::Staring);
                status.just_change_status(ServiceStatus::Running);
                let mut rx = PppoeRx::merged(&mut rx);
                PppoeLink::new()
                    .discover(&config, &mut rx, &mut tx, &status)
                    .await
                    .unwrap()
                    .session_id
            });
            (to_client, from_client, task)
        };
        let (a, mut from_a, task_a) = dial(1);
        let (b, mut from_b, task_b) = dial(1023);
        let id_a = extract_host_uniq(&from_a.recv().await.unwrap()).unwrap();
        let id_b = extract_host_uniq(&from_b.recv().await.unwrap()).unwrap();
        assert_eq!(id_a >> 16, 1);
        assert_eq!(id_b >> 16, 1023);
        // Both listeners receive every discovery packet on this VLAN.
        for tx in [&a, &b] {
            tx.send(build_pado(id_a)).await.unwrap();
            tx.send(build_pado(id_b)).await.unwrap();
        }
        for (rx, id) in [(&mut from_a, id_a), (&mut from_b, id_b)] {
            let padr = rx.recv().await.unwrap();
            assert_eq!(extract_pppoe_code(&padr), Some(0x19));
            assert_eq!(extract_host_uniq(&padr), Some(id));
        }
        for tx in [&a, &b] {
            tx.send(build_pads(id_b, 22)).await.unwrap();
            tx.send(build_pads(id_a, 11)).await.unwrap();
        }
        assert_eq!(task_a.await.unwrap(), 11);
        assert_eq!(task_b.await.unwrap(), 22);
    }

    #[tokio::test]
    async fn test_discovery_success() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // 1. Read PADI
        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        assert_eq!(extract_pppoe_code(&padi), Some(0x09), "should be PADI");
        let host_uniq = extract_host_uniq(&padi).expect("PADI must have HostUniq");

        // 2. Send PADO
        to_client.send(build_pado(host_uniq)).await.unwrap();

        // 3. Read PADR
        let padr = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADR");
        assert_eq!(extract_pppoe_code(&padr), Some(0x19), "should be PADR");

        // 4. Send PADS
        to_client.send(build_pads(host_uniq, 0x0042)).await.unwrap();

        // Verify PADR/PADS exchange done — LCP phase would begin next.
        // We stop here to avoid needing LCP packet response.
        // Drop and let task die.
        drop(to_client);
        drop(handle);
    }

    /// For an unsupported algorithm, suggest CHAP/MD5 in a Configure-Nak
    /// (RFC 1661 §5.3). RFC 1994 §3 defines the five-byte option and MD5 code 5.
    #[tokio::test]
    async fn test_unsupported_chap_algorithm_naked_then_md5_acked() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        let padi = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();
        let session_id = 0x0042u16;
        to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

        // The client does not support algorithm 0x81.
        let req = build_lcp_config_request_auth(1, 1492, 0xDEAD_BEEF, &[3, 5, 0xc2, 0x23, 0x81]);
        to_client.send(build_pppoe_session(session_id, req)).await.unwrap();

        let initial = from_client.recv().await.unwrap();
        assert!(PointToPoint::new(&initial[20..]).unwrap().is_request());

        let nak = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected Nak for unsupported algorithm");
        let nak_ppp = extract_lcp_packet(&nak, session_id).unwrap();
        assert!(nak_ppp.is_nak(), "code {}", nak_ppp.code);
        assert_eq!(nak_ppp.id, 1, "nak must mirror the request id");
        assert_eq!(
            nak_ppp.payload,
            vec![3, 5, 0xc2, 0x23, 0x05],
            "nak must suggest CHAP/MD5 in its 5-byte form"
        );

        // Retry with MD5: must be Acked (and our own Config-Request follows)
        let req = build_lcp_config_request_auth(2, 1492, 0xDEAD_BEEF, &[3, 5, 0xc2, 0x23, 0x05]);
        to_client.send(build_pppoe_session(session_id, req)).await.unwrap();

        let ack = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected Ack for CHAP/MD5");
        let ack_ppp = extract_lcp_packet(&ack, session_id).unwrap();
        assert!(ack_ppp.is_ack(), "code {}", ack_ppp.code);
        assert_eq!(ack_ppp.id, 2);

        drop(to_client);
        drop(handle);
    }

    /// CHAP requires an algorithm byte (RFC 1994 §3). During initial LCP
    /// negotiation we suggest CHAP/MD5 for incomplete CHAP or unsupported EAP.
    #[tokio::test]
    async fn test_chap_without_algorithm_and_eap_are_naked() {
        ensure_test_env();

        // CHAP without an algorithm, followed by EAP (0xc227).
        for auth_option in [vec![3, 4, 0xc2, 0x23], vec![3, 4, 0xc2, 0x27]] {
            let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
            let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
            let config = test_config();
            let status = ServiceHandle::new();
            status.just_change_status(ServiceStatus::Staring);
            status.just_change_status(ServiceStatus::Running);

            let handle =
                tokio::spawn(
                    async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
                );

            let padi = from_client.recv().await.unwrap();
            let host_uniq = extract_host_uniq(&padi).unwrap();
            to_client.send(build_pado(host_uniq)).await.unwrap();
            let _padr = from_client.recv().await.unwrap();
            let session_id = 0x0042u16;
            to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

            let req = build_lcp_config_request_auth(7, 1492, 0xDEAD_BEEF, &auth_option);
            to_client.send(build_pppoe_session(session_id, req)).await.unwrap();

            let initial = from_client.recv().await.unwrap();
            assert!(PointToPoint::new(&initial[20..]).unwrap().is_request());

            let nak = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
                .await
                .unwrap()
                .expect("expected Nak");
            let nak_ppp = extract_lcp_packet(&nak, session_id).unwrap();
            assert!(nak_ppp.is_nak(), "auth {auth_option:?} must be naked");
            assert_eq!(nak_ppp.payload, vec![3, 5, 0xc2, 0x23, 0x05]);

            drop(to_client);
            drop(handle);
        }
    }

    /// We fail LCP when unsupported authentication persists past the
    /// Max-Failure threshold (RFC 1661 §4.6).
    #[tokio::test]
    async fn test_unsupported_auth_nak_cap_fails_lcp() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        let padi = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();
        let session_id = 0x0042u16;
        to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

        let initial = from_client.recv().await.unwrap();
        assert!(PointToPoint::new(&initial[20..]).unwrap().is_request());
        let rounds = super::super::MAX_NAK_LOOPS;
        for i in 1..=rounds {
            let req =
                build_lcp_config_request_auth(i, 1492, 0xDEAD_BEEF, &[3, 5, 0xc2, 0x23, 0x81]);
            to_client.send(build_pppoe_session(session_id, req)).await.unwrap();

            let nak = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
                .await
                .unwrap()
                .expect("expected Nak");
            assert!(extract_lcp_packet(&nak, session_id).unwrap().is_nak());
        }

        // Past the cap the phase fails fatally instead of naking again.
        let req = build_lcp_config_request_auth(9, 1492, 0xDEAD_BEEF, &[3, 5, 0xc2, 0x23, 0x81]);
        to_client.send(build_pppoe_session(session_id, req)).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");
        assert!(matches!(result, Err(super::super::error::PppoeError::LcpConfigRejected)));
    }

    /// RFC 2516 Appendix A defines Service-Name-Error. We also treat it
    /// as a refusal in PADO, although §5.4 describes it in PADS.
    #[tokio::test]
    async fn test_pado_service_name_error_rejected() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        let padi = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi).unwrap();

        let mut frame = PPPoEFrame::get_offer_with_host_uniq(host_uniq);
        frame
            .payload
            .extend(PPPoETag::ServiceNameError(b"no such service".to_vec()).decode_options());
        frame.length = frame.payload.len() as u16;
        to_client
            .send(wrap_eth(&SERVER_MAC, &SERVER_MAC, ETH_P_PPOED, frame.convert_to_payload()))
            .await
            .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");
        assert!(
            matches!(
                &result,
                Err(super::super::error::PppoeError::DiscoveryRejected(reason))
                    if reason.contains("Service-Name-Error")
            ),
            "expected DiscoveryRejected, got {:?}",
            result.err()
        );
    }

    /// A Generic-Error in PADS (RFC 2516 §5.4 and Appendix A) ends
    /// discovery before LCP starts.
    #[tokio::test]
    async fn test_pads_generic_error_rejected() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        let padi = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();

        let mut frame = PPPoEFrame {
            ver: 1,
            t: 1,
            code: 0x65,
            sid: 0,
            length: 0,
            payload: vec![],
        };
        frame.payload.extend(PPPoETag::HostUniq(host_uniq).decode_options());
        frame.payload.extend(PPPoETag::GenericError(b"no resources".to_vec()).decode_options());
        frame.length = frame.payload.len() as u16;
        to_client
            .send(wrap_eth(&SERVER_MAC, &SERVER_MAC, ETH_P_PPOED, frame.convert_to_payload()))
            .await
            .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");
        assert!(
            matches!(
                &result,
                Err(super::super::error::PppoeError::DiscoveryRejected(reason))
                    if reason.contains("Generic-Error")
            ),
            "expected DiscoveryRejected, got {:?}",
            result.err()
        );
    }

    /// Host-Uniq associates PADO with its PADI (RFC 2516 Appendix A).
    /// Ignore an unrelated error and keep waiting for our offer.
    #[tokio::test]
    async fn test_pado_error_tag_with_wrong_host_uniq_ignored() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        let padi = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi).unwrap();

        let mut frame = PPPoEFrame::get_offer_with_host_uniq(host_uniq.wrapping_add(1));
        frame
            .payload
            .extend(PPPoETag::ServiceNameError(b"no such service".to_vec()).decode_options());
        frame.length = frame.payload.len() as u16;
        to_client
            .send(wrap_eth(&SERVER_MAC, &SERVER_MAC, ETH_P_PPOED, frame.convert_to_payload()))
            .await
            .unwrap();

        // The error-tagged PADO is not for us: the client keeps discovering
        // and a matching PADO is still answered with a PADR.
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .expect("discovery should survive a foreign error-tagged PADO")
            .expect("channel should stay open");

        drop(to_client);
        drop(handle);
    }

    /// Host-Uniq associates PADS with its PADR (RFC 2516 Appendix A).
    /// Only a matching confirmation can end discovery.
    #[tokio::test]
    async fn test_pads_error_tag_with_wrong_host_uniq_ignored() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        let padi = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();

        let mut frame = PPPoEFrame {
            ver: 1,
            t: 1,
            code: 0x65,
            sid: 0,
            length: 0,
            payload: vec![],
        };
        frame.payload.extend(PPPoETag::HostUniq(host_uniq.wrapping_add(1)).decode_options());
        frame.payload.extend(PPPoETag::GenericError(b"no resources".to_vec()).decode_options());
        frame.length = frame.payload.len() as u16;
        to_client
            .send(wrap_eth(&SERVER_MAC, &SERVER_MAC, ETH_P_PPOED, frame.convert_to_payload()))
            .await
            .unwrap();

        // The error-tagged PADS is not for us: a correct PADS still enters
        // the LCP phase, proven by answering a peer Config-Request with an
        // Ack.
        let session_id = 0x0042u16;
        to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

        let lcp_req = build_lcp_config_request(1, 1492, 0xDEAD_BEEF, 0xc023);
        to_client.send(build_pppoe_session(session_id, lcp_req)).await.unwrap();

        let initial = from_client.recv().await.unwrap();
        assert!(PointToPoint::new(&initial[20..]).unwrap().is_request());

        let ack = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .expect("LCP phase should start after a foreign error-tagged PADS")
            .expect("channel should stay open");
        let ppp = extract_lcp_packet(&ack, session_id).unwrap();
        assert!(ppp.is_lcp_config() && ppp.is_ack());

        drop(to_client);
        drop(handle);
    }

    #[tokio::test]
    async fn test_discovery_wrong_host_uniq_ignored() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // Read PADI to get host_uniq
        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let real_uniq = extract_host_uniq(&padi).unwrap();

        // Send PADO with WRONG HostUniq — should be ignored
        to_client.send(build_pado(real_uniq.wrapping_add(1))).await.unwrap();

        // There should be NO PADR in response (verify with a short timeout)
        let result = tokio::time::timeout(Duration::from_millis(200), from_client.recv()).await;
        assert!(
            result.is_err() || result.unwrap().is_none(),
            "PADR should NOT be sent for wrong HostUniq"
        );

        drop(to_client);
        drop(handle);
    }

    #[tokio::test(start_paused = true)]
    async fn test_discovery_timeout() {
        check_discovery_timeout(false).await;
        check_discovery_timeout(true).await;
    }

    async fn check_discovery_timeout(send_offer: bool) {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        async fn expect_attempts(rx: &mut mpsc::Receiver<Vec<u8>>, code: u8) -> u32 {
            let start = tokio::time::Instant::now();
            let first = rx.recv().await.unwrap();
            assert_eq!(extract_pppoe_code(&first), Some(code));
            for at in [3, 9, 21, 36, 51] {
                assert_eq!(rx.recv().await.unwrap(), first);
                assert_eq!(start.elapsed().as_secs(), at);
            }
            extract_host_uniq(&first).unwrap()
        }

        let host_uniq = expect_attempts(&mut from_client, 0x09).await;
        if send_offer {
            // Offer a session on the last PADI so PADR must restart at 3s.
            to_client.send(build_pado(host_uniq)).await.unwrap();
            assert_eq!(expect_attempts(&mut from_client, 0x19).await, host_uniq);
        }

        let last_send = tokio::time::Instant::now();
        let result = handle.await.expect("task should not panic");
        assert!(matches!(result, Err(super::super::error::PppoeError::DiscoveryTimeout)));
        assert_eq!(last_send.elapsed().as_secs(), 15);
        assert!(from_client.recv().await.is_none());
    }

    #[tokio::test]
    async fn test_full_lcp_success() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // Discovery
        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();

        let padr = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADR");
        assert_eq!(extract_pppoe_code(&padr), Some(0x19));

        let session_id = 0x0042u16;
        to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

        // LCP: send peer Config-Request
        let peer_mru = 1492u16;
        let peer_magic = 0xDEAD_BEEFu32;
        let auth_type = 0xc023u16;
        let lcp_req = build_lcp_config_request(1, peer_mru, peer_magic, auth_type);
        to_client.send(build_pppoe_session(session_id, lcp_req)).await.unwrap();

        // Read our LCP Config-Request
        let our_req = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected our LCP Config-Request");
        let req_ppp = extract_lcp_packet(&our_req, session_id).expect("valid LCP Request packet");
        assert!(req_ppp.is_request());
        let our_ack = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected our LCP Ack");
        let ack_ppp = extract_lcp_packet(&our_ack, session_id).expect("valid LCP Ack packet");
        assert!(ack_ppp.is_lcp_config());
        assert!(ack_ppp.is_ack());
        // Send Ack to our Config-Request
        let ack_to_us = req_ppp.gen_ack();
        to_client.send(build_pppoe_session(session_id, ack_to_us)).await.unwrap();

        // Wait for lcp::run to complete
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");

        let lcp_result = result.expect("LCP phase should succeed");
        assert_eq!(lcp_result.ctx.session_id, session_id);
        assert_eq!(lcp_result.ctx.server_mac, SERVER_MAC.to_vec());
        assert_eq!(lcp_result.lcp.local.mru, 1492);
        assert_eq!(lcp_result.lcp.peer.auth, AuthProtocol::Pap);
    }

    /// Regression: the AC often sends its first LCP Configure-Request right
    /// after PADS. With the two independent protocol sockets that frame can be
    /// read before PADS is processed; discovery must buffer it instead of
    /// dropping it, then hand it to LCP once the session is confirmed.
    #[tokio::test]
    async fn test_lcp_request_before_pads_is_not_dropped() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // Discovery: PADI -> PADO -> PADR
        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();

        let padr = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADR");
        assert_eq!(extract_pppoe_code(&padr), Some(0x19));

        let session_id = 0x0042u16;
        let peer_mru = 1492u16;
        let peer_magic = 0xDEAD_BEEFu32;
        let auth_type = 0xc023u16;

        // The peer's LCP Configure-Request arrives *before* PADS.
        let lcp_req = build_lcp_config_request(1, peer_mru, peer_magic, auth_type);
        to_client.send(build_pppoe_session(session_id, lcp_req)).await.unwrap();
        to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

        let our_req = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected our LCP Config-Request");
        let req_ppp = extract_lcp_packet(&our_req, session_id).expect("valid LCP Request packet");
        assert!(req_ppp.is_request());
        let our_ack = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected our LCP Ack for the pre-PADS request");
        let ack_ppp = extract_lcp_packet(&our_ack, session_id).expect("valid LCP Ack packet");
        assert!(ack_ppp.is_lcp_config());
        assert!(ack_ppp.is_ack());

        let ack_to_us = req_ppp.gen_ack();
        to_client.send(build_pppoe_session(session_id, ack_to_us)).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");

        let lcp_result = result.expect("LCP phase should succeed without losing the first request");
        assert_eq!(lcp_result.ctx.session_id, session_id);
        assert_eq!(lcp_result.lcp.peer.auth, AuthProtocol::Pap);
    }

    /// Production path regression: discovery runs on its own `0x8863` channel
    /// while session frames wait on the `0x8864` channel. A Configure-Request
    /// already queued there before PADS must be handed to LCP afterwards.
    #[tokio::test]
    async fn test_split_lcp_request_before_pads_is_not_dropped() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (disc_tx, mut disc_rx) = mpsc::channel::<Vec<u8>>(16);
        let (ses_tx, mut ses_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle = tokio::spawn(async move {
            let mut rx = PppoeRx::split(&mut disc_rx, &mut ses_rx);
            let mut link = PppoeLink::new();
            let ctx = link.discover(&config, &mut rx, &mut client_tx, &status).await?;
            run_lcp(&config, &ctx, &mut rx, &mut link, &mut client_tx, &status).await
        });

        // Discovery: PADI -> PADO -> PADR, all on the discovery socket.
        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).unwrap();
        disc_tx.send(build_pado(host_uniq)).await.unwrap();

        let padr = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADR");
        assert_eq!(extract_pppoe_code(&padr), Some(0x19));

        let session_id = 0x0042u16;
        let peer_mru = 1492u16;
        let peer_magic = 0xDEAD_BEEFu32;
        let auth_type = 0xc023u16;

        // The peer's LCP Configure-Request arrives on the session socket
        // before PADS is processed on the discovery socket.
        let lcp_req = build_lcp_config_request(1, peer_mru, peer_magic, auth_type);
        ses_tx.send(build_pppoe_session(session_id, lcp_req)).await.unwrap();
        disc_tx.send(build_pads(host_uniq, session_id)).await.unwrap();

        let our_req = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected our LCP Config-Request");
        let req_ppp = extract_lcp_packet(&our_req, session_id).expect("valid LCP Request packet");
        assert!(req_ppp.is_request());
        let our_ack = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected our LCP Ack for the pre-PADS request");
        let ack_ppp = extract_lcp_packet(&our_ack, session_id).expect("valid LCP Ack packet");
        assert!(ack_ppp.is_lcp_config());
        assert!(ack_ppp.is_ack());

        let ack_to_us = req_ppp.gen_ack();
        ses_tx.send(build_pppoe_session(session_id, ack_to_us)).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");

        let lcp_result = result.expect("LCP phase should succeed over split channels");
        assert_eq!(lcp_result.ctx.session_id, session_id);
        assert_eq!(lcp_result.lcp.peer.auth, AuthProtocol::Pap);
    }

    #[tokio::test]
    async fn test_lcp_config_rejected() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // Discovery
        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();

        let session_id = 0x0042u16;
        to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

        // Send peer Config-Request
        let lcp_req = build_lcp_config_request(1, 1492, 0xDEAD_BEEF, 0xc023);
        to_client.send(build_pppoe_session(session_id, lcp_req)).await.unwrap();

        // Read our Ack + our Config-Request
        let our_req = from_client.recv().await.unwrap();
        let _our_ack = from_client.recv().await.unwrap();
        let req_ppp = extract_lcp_packet(&our_req, session_id).unwrap();
        let our_req_id = req_ppp.id;

        // Send LCP Config-Reject
        let reject = [0xc0u8, 0x21, 4, our_req_id, 0, 8, 1, 4, 5, 212];
        to_client.send(build_pppoe_session(session_id, reject.to_vec())).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");

        assert!(matches!(result, Err(super::super::error::PppoeError::LcpConfigRejected)));
    }

    #[tokio::test]
    async fn test_lcp_request_missing_auth_type_rejected() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // Discovery
        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();

        let session_id = 0x0042u16;
        to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

        // Build a peer LCP Config-Request with only MRU + magic (no auth-type option)
        // Header: 0xc0 0x21 code=1 id=1 length=14
        // Options: MRU(1,4,0x05d4) + magic-number(5,6,0xDEADBEEF)
        let partial_request: Vec<u8> = [
            0xc0u8, 0x21, 1, 1, // protocol + code + id
            0x00, 14, // length = 4(header) + 4(MRU) + 6(magic) = 14
            1, 4, 0x05, 0xd4, // MRU = 1492
            5, 6, 0xDE, 0xAD, 0xBE, 0xEF, // magic number
        ]
        .to_vec();
        to_client.send(build_pppoe_session(session_id, partial_request)).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");

        assert!(matches!(result, Err(super::super::error::PppoeError::LcpConfigRejected)));
    }

    #[tokio::test]
    async fn test_lcp_config_nak_then_ack() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // Discovery
        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();

        let session_id = 0x0042u16;
        to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

        // Send peer Config-Request
        let lcp_req = build_lcp_config_request(1, 1492, 0xDEAD_BEEF, 0xc023);
        to_client.send(build_pppoe_session(session_id, lcp_req)).await.unwrap();

        // Read our Ack + our Config-Request
        let our_req = from_client.recv().await.unwrap();
        let _our_ack = from_client.recv().await.unwrap();
        let req_ppp = extract_lcp_packet(&our_req, session_id).unwrap();
        let our_req_id = req_ppp.id;

        // Send Config-Nak with suggested MRU=1400, magic=0xCAFE
        let nak = build_lcp_config_nak(our_req_id, 1400, 0xCAFE_0000);
        to_client.send(build_pppoe_session(session_id, nak)).await.unwrap();

        // Read our adjusted Config-Request (should use min(1492, 1400) = 1400)
        let our_adj_req = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected adjusted Config-Request");
        let adj_ppp = extract_lcp_packet(&our_adj_req, session_id).unwrap();
        assert!(adj_ppp.is_request());

        let mru = Some(u16::from_be_bytes([adj_ppp.payload[2], adj_ppp.payload[3]]));
        assert_eq!(mru, Some(1400), "MRU should be min(1492, 1400) = 1400");

        // Send Ack to adjusted request
        assert_eq!(adj_ppp.id, our_req_id + 1);
        let ack = adj_ppp.gen_ack();
        to_client.send(build_pppoe_session(session_id, ack)).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");

        let lcp_result = result.expect("LCP phase should succeed after Nak");
        assert_eq!(lcp_result.lcp.local.mru, 1400);
    }

    #[tokio::test]
    async fn test_channel_closed() {
        ensure_test_env();

        let (mut client_tx, _from_client) = mpsc::channel::<Vec<u8>>(2);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(2);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        // Drop the sender — rx.recv() will return None
        drop(to_client);

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            run(&config, &mut client_tx, &mut client_rx, &status),
        )
        .await
        .expect("should complete quickly");

        assert!(matches!(result, Err(super::super::error::PppoeError::ChannelClosed)));
    }

    #[tokio::test]
    async fn test_service_stopped_during_discovery() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (_to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let status_for_spawn = status.clone();
        let handle = tokio::spawn(async move {
            run(&config, &mut client_tx, &mut client_rx, &status_for_spawn).await
        });

        // Wait for PADI
        let _padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");

        // Simulate service stop
        status.just_change_status(ServiceStatus::Stopping);

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");

        assert!(matches!(result, Err(super::super::error::PppoeError::ServiceStopped)));
    }

    #[tokio::test]
    async fn test_lcp_timeout_after_discovery() {
        ensure_test_env();
        tokio::time::pause();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // Complete discovery quickly
        let padi = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();
        to_client.send(build_pads(host_uniq, 0x0042)).await.unwrap();

        // Advance past all LCP retries (no LCP response sent)
        for _ in 0..(MAX_LCP_RETRIES + 2) {
            tokio::time::advance(Duration::from_secs(DEFAULT_TIMEOUT + 1)).await;
        }

        let result = handle.await.expect("task should not panic");

        assert!(matches!(result, Err(super::super::error::PppoeError::LcpTimeout)));
    }

    /// PADT ends the session (RFC 2516 §5.5), so LCP negotiation stops
    /// immediately instead of waiting for a timeout.
    #[tokio::test]
    async fn test_padt_during_lcp_negotiation() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // Discovery up to the LCP negotiation state
        let padi = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();
        let session_id = 0x0042u16;
        to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

        // Server tears the not-yet-negotiated session down via PADT
        let padt = wrap_eth(
            &SERVER_MAC,
            &SERVER_MAC,
            ETH_P_PPOED,
            PPPoEFrame::get_padt(session_id).convert_to_payload(),
        );
        to_client.send(padt).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");

        assert!(matches!(result, Err(super::super::error::PppoeError::PadtReceived)));
    }

    /// Production path: a PADT read on the discovery channel must stop LCP
    /// negotiation with `PadtReceived` instead of waiting for timeouts.
    #[tokio::test]
    async fn test_split_padt_during_lcp_negotiation() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (disc_tx, mut disc_rx) = mpsc::channel::<Vec<u8>>(16);
        let (_ses_tx, mut ses_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle = tokio::spawn(async move {
            let mut rx = PppoeRx::split(&mut disc_rx, &mut ses_rx);
            let mut link = PppoeLink::new();
            let ctx = link.discover(&config, &mut rx, &mut client_tx, &status).await?;
            run_lcp(&config, &ctx, &mut rx, &mut link, &mut client_tx, &status).await
        });

        // Discovery up to LCP negotiation.
        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).unwrap();
        disc_tx.send(build_pado(host_uniq)).await.unwrap();
        let _padr = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADR");

        let session_id = 0x0042u16;
        disc_tx.send(build_pads(host_uniq, session_id)).await.unwrap();

        // The AC tears the not-yet-negotiated session down via PADT.
        let padt = wrap_eth(
            &SERVER_MAC,
            &SERVER_MAC,
            ETH_P_PPOED,
            PPPoEFrame::get_padt(session_id).convert_to_payload(),
        );
        disc_tx.send(padt).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");

        assert!(matches!(result, Err(super::super::error::PppoeError::PadtReceived)));
    }

    /// A PADT for a different session id must not disturb our negotiation.
    #[tokio::test]
    async fn test_padt_wrong_sid_ignored_during_lcp_negotiation() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // Discovery up to the LCP negotiation state
        let padi = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();
        let session_id = 0x0042u16;
        to_client.send(build_pads(host_uniq, session_id)).await.unwrap();

        // PADT for another session: ignored
        let padt = wrap_eth(
            &SERVER_MAC,
            &SERVER_MAC,
            ETH_P_PPOED,
            PPPoEFrame::get_padt(session_id + 1).convert_to_payload(),
        );
        to_client.send(padt).await.unwrap();

        // The LCP negotiation still works: peer Config-Request gets an Ack
        let lcp_req = build_lcp_config_request(1, 1492, 0xDEAD_BEEF, 0xc023);
        to_client.send(build_pppoe_session(session_id, lcp_req)).await.unwrap();

        let initial = from_client.recv().await.unwrap();
        assert!(PointToPoint::new(&initial[20..]).unwrap().is_request());

        let ack = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected LCP Ack after unrelated PADT");
        let ppp = extract_lcp_packet(&ack, session_id).unwrap();
        assert!(ppp.is_lcp_config() && ppp.is_ack());

        drop(to_client);
        drop(handle);
    }

    #[tokio::test]
    async fn test_discovery_retry_then_succeed() {
        ensure_test_env();
        tokio::time::pause();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        // First PADI (will timeout)
        let padi1 = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi1).unwrap();

        // Advance past first timeout → PADI resent
        tokio::time::advance(Duration::from_secs(DEFAULT_TIMEOUT + 1)).await;
        let padi2 = from_client.recv().await.unwrap();
        assert_eq!(extract_host_uniq(&padi2), Some(host_uniq), "same HostUniq on retry");

        // Now send PADO to the retry
        to_client.send(build_pado(host_uniq)).await.unwrap();

        // Verify PADR follows
        let padr = from_client.recv().await.expect("expected PADR after PADO");
        assert_eq!(extract_pppoe_code(&padr), Some(0x19));

        drop(to_client);
        drop(handle);
    }

    #[tokio::test]
    async fn test_pads_wrong_host_uniq_ignored() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle = tokio::spawn(async move {
            let _ = run(&config, &mut client_tx, &mut client_rx, &status).await;
        });

        // Discovery: read PADI, send PADO, read PADR
        let padi = from_client.recv().await.unwrap();
        let host_uniq = extract_host_uniq(&padi).unwrap();
        to_client.send(build_pado(host_uniq)).await.unwrap();
        let _padr = from_client.recv().await.unwrap();

        // Send PADS with WRONG HostUniq — should be ignored
        to_client.send(build_pads(host_uniq.wrapping_add(1), 0x0042)).await.unwrap();

        // No state change expected. Wait briefly and verify no LCP request arrives.
        let response = tokio::time::timeout(Duration::from_millis(200), from_client.recv()).await;
        assert!(response.is_err(), "no LCP activity expected for wrong PADS HostUniq");

        // Send correct PADS — should enter LCP phase
        to_client.send(build_pads(host_uniq, 0x0042)).await.unwrap();

        // LCP phase would begin — verify by sending peer Config-Request and reading Ack
        let lcp_req = build_lcp_config_request(1, 1492, 0xDEAD_BEEF, 0xc023);
        to_client.send(build_pppoe_session(0x0042, lcp_req)).await.unwrap();

        let initial = from_client.recv().await.unwrap();
        assert!(PointToPoint::new(&initial[20..]).unwrap().is_request());

        let ack = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected LCP Ack after correct PADS");
        let ppp = extract_lcp_packet(&ack, 0x0042).unwrap();
        assert!(ppp.is_lcp_config() && ppp.is_ack());

        drop(to_client);
        drop(handle);
    }

    #[tokio::test]
    async fn test_ac_name_matching() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let mut config = test_config();
        config.ac_name = Some("desired-ac".into());
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).expect("PADI must have HostUniq");

        to_client.send(build_pado_with_ac_name(host_uniq, "desired-ac")).await.unwrap();

        let padr = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADR for matching AC name");
        assert_eq!(extract_pppoe_code(&padr), Some(0x19), "should be PADR");

        drop(to_client);
        drop(handle);
    }

    #[tokio::test]
    async fn test_ac_name_mismatch_ignored() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let mut config = test_config();
        config.ac_name = Some("desired-ac".into());
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).expect("PADI must have HostUniq");

        to_client.send(build_pado_with_ac_name(host_uniq, "wrong-ac")).await.unwrap();
        // A refusal from a different AC must not abort the selected AC's discovery.
        let mut offer =
            PPPoEFrame::new(&build_pado_with_ac_name(host_uniq, "wrong-ac")[14..]).unwrap();
        PPPoETag::GenericError(b"busy".to_vec()).write_to(&mut offer.payload);
        offer.length = offer.payload.len() as u16;
        to_client
            .send(wrap_eth(&SERVER_MAC, &SERVER_MAC, ETH_P_PPOED, offer.convert_to_payload()))
            .await
            .unwrap();

        let result = tokio::time::timeout(Duration::from_millis(200), from_client.recv()).await;
        assert!(
            result.is_err() || result.unwrap().is_none(),
            "PADR should NOT be sent for mismatched AC name"
        );

        to_client.send(build_pado_with_ac_name(host_uniq, "desired-ac")).await.unwrap();

        let padr = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADR for matching AC name after mismatch");
        assert_eq!(extract_pppoe_code(&padr), Some(0x19));

        drop(to_client);
        drop(handle);
    }

    #[tokio::test]
    async fn test_ac_name_not_configured_any_accepted() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (to_client, mut client_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle =
            tokio::spawn(
                async move { run(&config, &mut client_tx, &mut client_rx, &status).await },
            );

        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).expect("PADI must have HostUniq");

        to_client.send(build_pado_with_ac_name(host_uniq, "any-ac")).await.unwrap();

        let padr = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADR when AC name not configured");
        assert_eq!(extract_pppoe_code(&padr), Some(0x19));

        drop(to_client);
        drop(handle);
    }

    #[tokio::test]
    async fn test_peer_termination_request_during_lcp_is_acked_and_aborts() {
        ensure_test_env();

        let (mut client_tx, mut from_client) = mpsc::channel::<Vec<u8>>(16);
        let (disc_tx, mut disc_rx) = mpsc::channel::<Vec<u8>>(16);
        let (ses_tx, mut ses_rx) = mpsc::channel::<Vec<u8>>(16);
        let config = test_config();
        let status = ServiceHandle::new();
        status.just_change_status(ServiceStatus::Staring);
        status.just_change_status(ServiceStatus::Running);

        let handle = tokio::spawn(async move {
            let mut rx = PppoeRx::split(&mut disc_rx, &mut ses_rx);
            let mut link = PppoeLink::new();
            let ctx = link.discover(&config, &mut rx, &mut client_tx, &status).await?;
            run_lcp(&config, &ctx, &mut rx, &mut link, &mut client_tx, &status).await
        });

        let padi = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADI");
        let host_uniq = extract_host_uniq(&padi).unwrap();
        disc_tx.send(build_pado(host_uniq)).await.unwrap();
        let _padr = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected PADR");

        let session_id = 0x0042u16;
        disc_tx.send(build_pads(host_uniq, session_id)).await.unwrap();

        let term_req = PointToPoint {
            protocol: 0xc021,
            code: 5,
            id: 7,
            length: 4,
            payload: vec![],
        }
        .convert_to_payload();
        ses_tx.send(build_pppoe_session(session_id, term_req)).await.unwrap();

        let initial = from_client.recv().await.unwrap();
        assert!(PointToPoint::new(&initial[20..]).unwrap().is_request());

        let ack_raw = tokio::time::timeout(Duration::from_secs(2), from_client.recv())
            .await
            .unwrap()
            .expect("expected LCP Terminate-Ack");
        let ack = extract_lcp_packet(&ack_raw, session_id).expect("valid LCP Terminate-Ack");
        assert!(ack.is_termination_ack());
        assert_eq!(ack.id, 7);

        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("task should complete")
            .expect("task should not panic");
        assert!(matches!(result, Err(super::super::error::PppoeError::PeerTerminated)));
    }
}

#[tokio::test(start_paused = true)]
async fn discovery_preserves_relay_on_retry_and_ignores_reserved_session_ids() {
    ensure_test_env();
    let (mut tx, mut outbound) = mpsc::channel(16);
    let (inbound, mut rx) = mpsc::channel(16);
    let status = ServiceHandle::new();
    status.just_change_status(ServiceStatus::Staring);
    status.just_change_status(ServiceStatus::Running);
    let task = tokio::spawn(async move {
        PppoeLink::new()
            .discover(&test_config(), &mut PppoeRx::merged(&mut rx), &mut tx, &status)
            .await
    });
    let padi = outbound.recv().await.unwrap();
    let host = extract_host_uniq(&padi).unwrap();
    let mut offer = PPPoEFrame::new(&build_pado(host)[14..]).unwrap();
    PPPoETag::RelaySessionId(vec![0, 0xff, 2]).write_to(&mut offer.payload);
    offer.length = offer.payload.len() as u16;
    inbound
        .send(wrap_eth(&SERVER_MAC, &SERVER_MAC, ETH_P_PPOED, offer.convert_to_payload()))
        .await
        .unwrap();
    let padr = outbound.recv().await.unwrap();
    let frame = PPPoEFrame::parse(&padr[14..]).unwrap();
    assert!(
        PPPoETag::from_bytes(frame.payload)
            .iter()
            .any(|tag| matches!(tag, PPPoETag::RelaySessionId(v) if v == &[0, 0xff, 2]))
    );
    for seconds in [DEFAULT_TIMEOUT, DEFAULT_TIMEOUT * 2] {
        let before = tokio::time::Instant::now();
        assert_eq!(outbound.recv().await.unwrap(), padr);
        assert_eq!(before.elapsed(), Duration::from_secs(seconds));
    }
    for sid in [0, 0xffff, 42] {
        inbound.send(build_pads(host, sid)).await.unwrap();
    }
    assert_eq!(task.await.unwrap().unwrap().session_id, 42);
}
