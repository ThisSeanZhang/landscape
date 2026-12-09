//! Cheap fixed-prefix signatures for protocols without a name to extract.

use crate::{L7Proto, Parse};

const SSH_PREFIX: &[u8] = b"SSH-";
const BT_HANDSHAKE: &[u8] = b"\x13BitTorrent protocol";

/// TCP stream signatures.
pub fn match_tcp(stream: &[u8]) -> Parse<L7Proto> {
    for (sig, proto) in [(SSH_PREFIX, L7Proto::Ssh), (BT_HANDSHAKE, L7Proto::BitTorrent)] {
        let n = sig.len().min(stream.len());
        if n > 0 && stream[..n] == sig[..n] {
            return if n == sig.len() { Parse::Done(proto) } else { Parse::NeedMore };
        }
    }
    Parse::NoMatch
}

/// UDP datagram signatures (single datagram, no state).
pub fn match_udp(datagram: &[u8]) -> Parse<L7Proto> {
    if is_quic_initial(datagram) {
        return Parse::Done(L7Proto::Quic);
    }
    Parse::NoMatch
}

/// QUIC v1 / v2 long-header Initial packet. SNI extraction requires
/// decrypting the Initial (HKDF + AES-GCM) and is left for a later step.
fn is_quic_initial(d: &[u8]) -> bool {
    if d.len() < 1200 {
        // RFC 9000 §14.1: client Initials are padded to >= 1200 bytes.
        return false;
    }
    let first = d[0];
    if first & 0x80 == 0 || first & 0x40 == 0 {
        return false;
    }
    let version = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
    let packet_type = (first >> 4) & 0x03;
    match version {
        0x0000_0001 => packet_type == 0b00,
        0x6b33_43cf => packet_type == 0b01, // QUIC v2 Initial type
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_and_bt() {
        assert_eq!(match_tcp(b"SSH-2.0-OpenSSH_9.6\r\n"), Parse::Done(L7Proto::Ssh));
        assert_eq!(match_tcp(b"SS"), Parse::NeedMore);
        let mut bt = BT_HANDSHAKE.to_vec();
        bt.extend_from_slice(&[0; 8]);
        assert_eq!(match_tcp(&bt), Parse::Done(L7Proto::BitTorrent));
        assert_eq!(match_tcp(b"GET /"), Parse::NoMatch);
    }

    #[test]
    fn quic_initial() {
        let mut pkt = vec![0u8; 1200];
        pkt[0] = 0xc3;
        pkt[1..5].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(match_udp(&pkt), Parse::Done(L7Proto::Quic));
        pkt[0] = 0xe3; // 0-RTT type
        assert_eq!(match_udp(&pkt), Parse::NoMatch);
        assert_eq!(match_udp(&pkt[..100]), Parse::NoMatch);
    }
}
