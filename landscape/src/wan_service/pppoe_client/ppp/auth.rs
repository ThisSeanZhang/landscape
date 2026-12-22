use super::lcp::AuthProtocol;
use landscape_common::net_proto::ppp::PointToPoint;

pub(super) enum AuthResult {
    Ignore,
    Respond(Vec<u8>),
    Accepted,
    Rejected,
}

// Match PAP results to our request (RFC 1334 §2.2.2) and CHAP results to
// the challenge ID echoed in our response (RFC 1994 §§4.1–4.2).
// Keep credentials in the service configuration, never in an error or Debug output.
pub(super) enum Auth {
    Pap { pending: Option<u8> },
    Chap { challenge: Option<u8> },
}

impl Auth {
    pub fn new(protocol: AuthProtocol, id: u8) -> Self {
        match protocol {
            AuthProtocol::Pap => Self::Pap { pending: Some(id) },
            AuthProtocol::ChapMd5 => Self::Chap { challenge: None },
        }
    }

    fn protocol(&self) -> AuthProtocol {
        match self {
            Self::Pap { .. } => AuthProtocol::Pap,
            Self::Chap { .. } => AuthProtocol::ChapMd5,
        }
    }

    pub fn outgoing_packet(&self, user: &str, password: &str) -> Option<Vec<u8>> {
        let Self::Pap { pending: Some(id) } = self else { return None };
        let mut p = PointToPoint::gen_pap(user, password)?;
        p.id = *id;
        Some(p.convert_to_payload())
    }

    pub fn retry(&mut self, user: &str, password: &str) -> Option<Vec<u8>> {
        // RFC 1334 §2.2.1. A delayed Ack for the previous request is stale.
        if let Self::Pap { pending: Some(id) } = self {
            *id = id.wrapping_add(1);
        }
        self.outgoing_packet(user, password)
    }

    pub fn handle_incoming(
        &mut self,
        user: &str,
        password: &str,
        pkt: &PointToPoint,
    ) -> AuthResult {
        if pkt.protocol != self.protocol().number() {
            return AuthResult::Ignore;
        }
        match self {
            Self::Pap { pending } if *pending == Some(pkt.id) && matches!(pkt.code, 2 | 3) => {
                *pending = None;
                if pkt.is_ack() { AuthResult::Accepted } else { AuthResult::Rejected }
            }
            Self::Chap { challenge } if pkt.is_challenge() => {
                let Some((&len, rest)) = pkt.payload.split_first() else {
                    return AuthResult::Ignore;
                };
                let Some(value) = rest.get(..len as usize).filter(|v| !v.is_empty()) else {
                    return AuthResult::Ignore;
                };
                *challenge = Some(pkt.id);
                AuthResult::Respond(PointToPoint::gen_chap_response(pkt.id, user, password, value))
            }
            Self::Chap { challenge } if *challenge == Some(pkt.id) && pkt.is_chap_success() => {
                *challenge = None;
                AuthResult::Accepted
            }
            Self::Chap { challenge } if *challenge == Some(pkt.id) && pkt.is_chap_failure() => {
                AuthResult::Rejected
            }
            _ => AuthResult::Ignore,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pap_pkt(code: u8) -> PointToPoint {
        PointToPoint {
            protocol: 0xc023,
            code,
            id: 1,
            length: 4,
            payload: vec![],
        }
    }

    fn make_chap_challenge(id: u8, value: &[u8]) -> PointToPoint {
        let mut payload = vec![value.len() as u8];
        payload.extend(value);
        payload.extend(b"server");
        let length = payload.len() as u16 + 4;
        PointToPoint { protocol: 0xc223, code: 1, id, length, payload }
    }

    fn make_chap_success(id: u8) -> PointToPoint {
        PointToPoint {
            protocol: 0xc223,
            code: 3,
            id,
            length: 9,
            payload: vec![7, b'W', b'e', b'l', b'c', b'o', b'm', b'e'],
        }
    }

    fn make_chap_failure(id: u8) -> PointToPoint {
        PointToPoint {
            protocol: 0xc223,
            code: 4,
            id,
            length: 4,
            payload: vec![],
        }
    }

    mod pap {
        use super::*;

        #[test]
        fn ack_sets_done() {
            let mut auth = Auth::new(AuthProtocol::Pap, 1);
            assert!(auth.outgoing_packet("user", "pass").is_some());
            let result = auth.handle_incoming("peer", "secret", &make_pap_pkt(2));
            assert!(matches!(result, AuthResult::Accepted));
            assert!(auth.outgoing_packet("user", "pass").is_none());
        }

        #[test]
        fn nak_sets_failed() {
            let mut auth = Auth::new(AuthProtocol::Pap, 1);
            let result = auth.handle_incoming("peer", "secret", &make_pap_pkt(3));
            assert!(matches!(result, AuthResult::Rejected));
        }

        #[test]
        fn outgoing_returns_request_then_none_after_done() {
            let mut auth = Auth::new(AuthProtocol::Pap, 1);
            let req = auth.outgoing_packet("user", "pass");
            assert!(req.is_some(), "should return PAP request when not done");
            let req = req.unwrap();
            assert_eq!(req[0], 0xc0);
            assert_eq!(req[1], 0x23);
            assert_eq!(req[2], 1);

            auth.handle_incoming("peer", "secret", &make_pap_pkt(2));
            assert!(auth.outgoing_packet("user", "pass").is_none(), "should return None after ack");
        }
    }

    mod chap {
        use super::*;

        #[test]
        fn invalid_challenge_and_unmatched_status_do_not_authenticate() {
            let mut auth = Auth::new(AuthProtocol::ChapMd5, 1);
            for value in [vec![], vec![0], vec![4, 1, 2]] {
                let mut challenge = make_chap_challenge(9, &[]);
                challenge.length = value.len() as u16 + 4;
                challenge.payload = value;
                assert!(matches!(
                    auth.handle_incoming("peer", "secret", &challenge),
                    AuthResult::Ignore
                ));
            }
            assert!(matches!(
                auth.handle_incoming("peer", "secret", &make_chap_success(9)),
                AuthResult::Ignore
            ));
            auth.handle_incoming("peer", "secret", &make_chap_challenge(10, &[1, 2, 3]));
            assert!(matches!(
                auth.handle_incoming("peer", "secret", &make_chap_failure(9)),
                AuthResult::Ignore
            ));
        }

        #[test]
        fn challenge_generates_correct_response() {
            let mut auth = Auth::new(AuthProtocol::ChapMd5, 1);
            let challenge_bytes = vec![0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
            let pkt = make_chap_challenge(0x02, &challenge_bytes);
            let result = auth.handle_incoming("peer", "secret", &pkt);

            let AuthResult::Respond(resp) = result else { panic!("expected CHAP response") };
            assert_eq!(resp[0], 0xc2, "protocol CHAP");
            assert_eq!(resp[1], 0x23);
            assert_eq!(resp[2], 2, "code=Response");
            assert_eq!(resp[3], 0x02, "id matches challenge");
            assert_eq!(resp[6], 16, "value-size=16");
            let hash = &resp[7..23];
            let name = &resp[23..];
            assert_eq!(name, b"peer", "name in response");
            assert_eq!(hash.len(), 16);

            use md5::{Digest, Md5};
            let mut hasher = Md5::new();
            hasher.update([0x02u8]);
            hasher.update(b"secret");
            hasher.update(&challenge_bytes);
            let expected = hasher.finalize();
            assert_eq!(hash, expected.as_slice(), "MD5 hash is correct");
        }

        #[test]
        fn success_after_challenge() {
            let mut auth = Auth::new(AuthProtocol::ChapMd5, 1);
            let challenge_result =
                auth.handle_incoming("peer", "secret", &make_chap_challenge(1, &[1, 2, 3]));
            assert!(matches!(challenge_result, AuthResult::Respond(_)));

            let result = auth.handle_incoming("peer", "secret", &make_chap_success(1));
            assert!(matches!(result, AuthResult::Accepted));
        }

        #[test]
        fn failure_sets_failed() {
            let mut auth = Auth::new(AuthProtocol::ChapMd5, 1);
            auth.handle_incoming("peer", "secret", &make_chap_challenge(1, &[1, 2, 3]));

            let result = auth.handle_incoming("peer", "secret", &make_chap_failure(1));
            assert!(matches!(result, AuthResult::Rejected));
        }

        #[test]
        fn outgoing_always_none() {
            let mut auth = Auth::new(AuthProtocol::ChapMd5, 1);
            assert!(auth.outgoing_packet("user", "pass").is_none());
            auth.handle_incoming("peer", "secret", &make_chap_challenge(1, &[1, 2, 3]));
            assert!(auth.outgoing_packet("user", "pass").is_none());
            auth.handle_incoming("peer", "secret", &make_chap_success(1));
            assert!(auth.outgoing_packet("user", "pass").is_none());
        }

        #[test]
        fn unknown_code_is_noop() {
            let mut auth = Auth::new(AuthProtocol::ChapMd5, 1);
            let pkt = PointToPoint {
                protocol: 0xc223,
                code: 99,
                id: 1,
                length: 4,
                payload: vec![],
            };
            let result = auth.handle_incoming("peer", "secret", &pkt);
            assert!(matches!(result, AuthResult::Ignore));
        }
    }
}
