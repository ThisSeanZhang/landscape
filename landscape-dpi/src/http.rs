//! Plain HTTP/1.x request parser: extracts the Host header.

use crate::tls::sanitize_hostname;
use crate::{Classification, L7Proto, Parse};

const METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"CONNECT ",
    b"PATCH ",
    b"TRACE ",
];

/// Request headers larger than this are not worth waiting for.
const MAX_HEADER: usize = 8 * 1024;

pub fn parse_request(stream: &[u8]) -> Parse<Classification> {
    let method_match = METHODS.iter().any(|m| {
        let n = m.len().min(stream.len());
        stream[..n] == m[..n]
    });
    if stream.is_empty() || !method_match {
        return Parse::NoMatch;
    }
    if !METHODS.iter().any(|m| stream.starts_with(m)) {
        return Parse::NeedMore;
    }

    let window = &stream[..stream.len().min(MAX_HEADER)];
    let header_end = find(window, b"\r\n\r\n");
    let headers = &window[..header_end.unwrap_or(window.len())];

    let mut out = Classification::proto_only(L7Proto::Http);
    for line in headers.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let value = trim(&line[5..]);
            let host = strip_port(value);
            out.server_name = sanitize_hostname(host);
            return Parse::Done(out);
        }
    }

    if header_end.is_some() || stream.len() >= MAX_HEADER {
        // Complete headers without Host (HTTP/1.0): still HTTP.
        Parse::Done(out)
    } else {
        Parse::NeedMore
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn trim(v: &[u8]) -> &[u8] {
    let start = v.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(v.len());
    let end = v.iter().rposition(|b| !b.is_ascii_whitespace()).map_or(start, |e| e + 1);
    &v[start..end]
}

fn strip_port(host: &[u8]) -> &[u8] {
    if host.first() == Some(&b'[') {
        // IPv6 literal: not a hostname we can classify by name.
        return &[];
    }
    match host.iter().rposition(|&b| b == b':') {
        Some(i) => &host[..i],
        None => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_host() {
        let req = b"GET /x HTTP/1.1\r\nUser-Agent: t\r\nHOST: Www.Example.org:8080\r\n\r\n";
        let Parse::Done(c) = parse_request(req) else { panic!("expected Done") };
        assert_eq!(c.proto, L7Proto::Http);
        assert_eq!(c.server_name.as_deref(), Some("www.example.org"));
    }

    #[test]
    fn partial_request_needs_more() {
        assert_eq!(parse_request(b"GE"), Parse::NeedMore);
        assert_eq!(parse_request(b"GET / HTTP/1.1\r\nAccept: */*\r\n"), Parse::NeedMore);
    }

    #[test]
    fn non_http() {
        assert_eq!(parse_request(b"\x16\x03\x01"), Parse::NoMatch);
        assert_eq!(parse_request(b"SSH-2.0-OpenSSH"), Parse::NoMatch);
    }
}
