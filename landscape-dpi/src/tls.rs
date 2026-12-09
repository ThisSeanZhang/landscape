//! TLS ClientHello parser (SNI / ALPN / supported_versions / ECH).
//!
//! Operates on the contiguous client->server byte stream starting at the first
//! TLS record. A ClientHello may be split over several TCP segments (post-
//! quantum key shares push it past one MSS) and, rarely, over several TLS
//! records; both are handled as long as the bytes are contiguous.

use crate::{Classification, L7Proto, Parse};

const CONTENT_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_ECH: u16 = 0xfe0d;

/// Upper bound for a ClientHello we are willing to wait for.
const MAX_CLIENT_HELLO: usize = 16 * 1024;

/// Quick check on the first bytes: TLS handshake record header.
pub fn looks_like_tls(buf: &[u8]) -> bool {
    match buf {
        [] => false,
        [t] => *t == CONTENT_HANDSHAKE,
        [t, major, ..] => *t == CONTENT_HANDSHAKE && *major == 0x03,
    }
}

/// Parse a ClientHello out of `stream` (bytes from the start of the
/// connection).
pub fn parse_client_hello(stream: &[u8]) -> Parse<Classification> {
    if !looks_like_tls(stream) {
        return Parse::NoMatch;
    }

    // Strip TLS record headers to obtain the handshake byte stream.
    let mut handshake = Vec::new();
    let mut rest = stream;
    loop {
        if rest.len() < 5 {
            break;
        }
        if rest[0] != CONTENT_HANDSHAKE || rest[1] != 0x03 {
            // Next record is not handshake: whatever we have is all we get.
            if handshake.is_empty() {
                return Parse::NoMatch;
            }
            break;
        }
        let len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if len == 0 || len > 1 << 14 {
            return Parse::NoMatch;
        }
        let avail = &rest[5..];
        if avail.len() < len {
            handshake.extend_from_slice(avail);
            break;
        }
        handshake.extend_from_slice(&avail[..len]);
        rest = &avail[len..];
        if hello_complete(&handshake) {
            break;
        }
    }

    if handshake.len() < 4 {
        return Parse::NeedMore;
    }
    if handshake[0] != HANDSHAKE_CLIENT_HELLO {
        return Parse::NoMatch;
    }
    let body_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
    if !(38..=MAX_CLIENT_HELLO).contains(&body_len) {
        return Parse::NoMatch;
    }
    if handshake.len() < 4 + body_len {
        return Parse::NeedMore;
    }

    match parse_body(&handshake[4..4 + body_len]) {
        Some(c) => Parse::Done(c),
        None => Parse::NoMatch,
    }
}

fn hello_complete(handshake: &[u8]) -> bool {
    handshake.len() >= 4
        && handshake.len()
            >= 4 + u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize
}

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.buf.len() < n {
            return None;
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

fn parse_body(body: &[u8]) -> Option<Classification> {
    let mut c = Cursor { buf: body };
    let _legacy_version = c.u16()?;
    let _random = c.take(32)?;
    let _session_id = c.vec8()?;
    let _cipher_suites = c.vec16()?;
    let _compression = c.vec8()?;

    let mut out = Classification::proto_only(L7Proto::Tls);
    if c.is_empty() {
        // Extension-less (SSLv3-era) hello: still TLS, just no SNI.
        return Some(out);
    }

    let mut exts = Cursor { buf: c.vec16()? };
    while !exts.is_empty() {
        let ty = exts.u16()?;
        let data = exts.vec16()?;
        match ty {
            EXT_SERVER_NAME => out.server_name = parse_sni(data),
            EXT_ALPN => out.alpn = parse_alpn(data).unwrap_or_default(),
            EXT_SUPPORTED_VERSIONS => out.tls13 = parse_supported_versions(data),
            EXT_ECH => out.ech = true,
            _ => {}
        }
    }
    Some(out)
}

fn parse_sni(data: &[u8]) -> Option<String> {
    let mut c = Cursor { buf: data };
    let mut list = Cursor { buf: c.vec16()? };
    while !list.is_empty() {
        let name_type = list.u8()?;
        let name = list.vec16()?;
        if name_type == 0 {
            return sanitize_hostname(name);
        }
    }
    None
}

fn parse_alpn(data: &[u8]) -> Option<Vec<String>> {
    let mut c = Cursor { buf: data };
    let mut list = Cursor { buf: c.vec16()? };
    let mut out = Vec::new();
    while !list.is_empty() {
        let proto = list.vec8()?;
        out.push(String::from_utf8_lossy(proto).into_owned());
    }
    Some(out)
}

fn parse_supported_versions(data: &[u8]) -> bool {
    let mut c = Cursor { buf: data };
    let Some(list) = c.vec8() else { return false };
    list.as_chunks::<2>().0.contains(&[0x03, 0x04])
}

/// Accept only printable DNS-ish names; lower-case them.
pub(crate) fn sanitize_hostname(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    if !raw.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
        return None;
    }
    Some(String::from_utf8_lossy(raw).to_ascii_lowercase())
}

#[cfg(test)]
pub(crate) mod test_util {
    /// Build a TLS record containing a ClientHello. `pad` adds a padding
    /// extension so the hello can be pushed past one MSS.
    pub(crate) fn client_hello(
        sni: Option<&str>,
        alpn: &[&str],
        tls13: bool,
        pad: usize,
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        let mut push_ext = |ty: u16, data: &[u8]| {
            exts.extend_from_slice(&ty.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(data);
        };
        // Padding first so SNI lands in the second segment when split.
        if pad > 0 {
            push_ext(0x0015, &vec![0u8; pad]);
        }
        if let Some(name) = sni {
            let mut d = Vec::new();
            d.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
            d.push(0);
            d.extend_from_slice(&(name.len() as u16).to_be_bytes());
            d.extend_from_slice(name.as_bytes());
            push_ext(0x0000, &d);
        }
        if !alpn.is_empty() {
            let mut list = Vec::new();
            for p in alpn {
                list.push(p.len() as u8);
                list.extend_from_slice(p.as_bytes());
            }
            let mut d = (list.len() as u16).to_be_bytes().to_vec();
            d.extend_from_slice(&list);
            push_ext(0x0010, &d);
        }
        if tls13 {
            push_ext(0x002b, &[4, 0x03, 0x04, 0x03, 0x03]);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
        body.push(32);
        body.extend_from_slice(&[0x22; 32]);
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::client_hello;
    use super::*;

    #[test]
    fn parses_sni_alpn_tls13() {
        let rec = client_hello(Some("Example.COM"), &["h2", "http/1.1"], true, 0);
        let Parse::Done(c) = parse_client_hello(&rec) else { panic!("expected Done") };
        assert_eq!(c.proto, L7Proto::Tls);
        assert_eq!(c.server_name.as_deref(), Some("example.com"));
        assert_eq!(c.alpn, vec!["h2", "http/1.1"]);
        assert!(c.tls13);
        assert!(!c.ech);
    }

    #[test]
    fn truncated_hello_needs_more() {
        let rec = client_hello(Some("a.example"), &[], false, 1800);
        for cut in [1, 3, 5, 9, 100, 1400, rec.len() - 1] {
            assert_eq!(parse_client_hello(&rec[..cut]), Parse::NeedMore, "cut at {cut}");
        }
        assert!(matches!(parse_client_hello(&rec), Parse::Done(_)));
    }

    #[test]
    fn hello_split_across_records() {
        let rec = client_hello(Some("split.example"), &[], false, 300);
        let hs = &rec[5..];
        let (a, b) = hs.split_at(100);
        let mut stream = Vec::new();
        for part in [a, b] {
            stream.extend_from_slice(&[0x16, 0x03, 0x03]);
            stream.extend_from_slice(&(part.len() as u16).to_be_bytes());
            stream.extend_from_slice(part);
        }
        let Parse::Done(c) = parse_client_hello(&stream) else { panic!("expected Done") };
        assert_eq!(c.server_name.as_deref(), Some("split.example"));
    }

    #[test]
    fn rejects_non_tls() {
        assert_eq!(parse_client_hello(b"GET / HTTP/1.1\r\n"), Parse::NoMatch);
        assert_eq!(parse_client_hello(&[0x16, 0x01, 0x00]), Parse::NoMatch);
        // Handshake record that is a ServerHello, not ClientHello.
        let mut rec = client_hello(Some("x"), &[], false, 0);
        rec[5] = 0x02;
        assert_eq!(parse_client_hello(&rec), Parse::NoMatch);
    }

    #[test]
    fn rejects_garbage_sni() {
        let rec = client_hello(Some("bad\u{1}name"), &[], false, 0);
        let Parse::Done(c) = parse_client_hello(&rec) else { panic!("expected Done") };
        assert_eq!(c.server_name, None);
    }
}
