//! Built-in Ruijie ePortal client (`InterFace.do?method=pageInfo|login|logout`).
use std::sync::LazyLock;

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use landscape_common::domain::wan::link::RuijiePasswordMode;
use num_bigint::BigUint;
use regex::Regex;
use url::form_urlencoded;

use super::super::http_client::WanHttpClient;
use super::step::{Failure, decode_body, parse_json_or_jsonp};

static SCRIPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Consume complete HTML comments before looking for a script within them.
    Regex::new(concat!(
        r"(?is)<!--.*?(?:-->|\z)|",
        r#"<script(\s+(?:[^>"']|"[^"]*"|'[^']*')*)?>(.*?)</script\s*>"#,
    ))
    .expect("valid script element regex")
});

static SCRIPT_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|\s)type\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#)
        .expect("valid script type attribute regex")
});

static LOCATION_REDIRECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    // A literal outside a redirect consumes its entire contents without
    // capturing a target. Escapes and unterminated literals stay inside it.
    Regex::new(concat!(
        r#"(?s)"(?:\\.|[^"\\])*(?:"|\z)|"#,
        r"'(?:\\.|[^'\\])*(?:'|\z)|",
        r"`(?:\\.|[^`\\])*(?:`|\z)|",
        r"(?:^|[\s;{(])(?:(?:window|top|self|parent)\.)*location",
        r##"(?:(?:\.href)?\s*=\s*['"]([^'"]+)['"]"##,
        r##"|\.(?:replace|assign)\s*\(\s*['"]([^'"]+)['"]\s*\))"##,
    ))
    .expect("valid Ruijie location redirect regex")
});

fn is_executable_script(attrs: &str) -> bool {
    let Some(caps) = SCRIPT_TYPE_RE.captures(attrs) else {
        return true;
    };
    let raw = caps.get(1).or_else(|| caps.get(2)).or_else(|| caps.get(3)).map(|m| m.as_str());
    let mime = raw.unwrap_or_default().split(';').next().unwrap_or_default().trim();
    mime.is_empty()
        || mime.eq_ignore_ascii_case("text/javascript")
        || mime.eq_ignore_ascii_case("application/javascript")
        || mime.eq_ignore_ascii_case("application/ecmascript")
        || mime.eq_ignore_ascii_case("text/ecmascript")
        || mime.eq_ignore_ascii_case("module")
}

/// Strip JS comments while keeping quoted strings and template literals intact.
fn strip_js_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                let quote = bytes[i];
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                out.push_str(&src[start..i]);
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push(' ');
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                out.push(' ');
            }
            _ => {
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn query_string_from_index_jsp(target: &str) -> Option<String> {
    let trimmed = target.trim();
    let without_fragment = trimmed.split('#').next()?;
    let (before_query, qs) = without_fragment.split_once('?')?;
    if qs.is_empty() {
        return None;
    }
    let path = if let Some((_, after_scheme)) = before_query.split_once("://") {
        after_scheme.split_once('/').map(|(_, p)| p).unwrap_or_default()
    } else if let Some(after_slashes) = before_query.strip_prefix("//") {
        after_slashes.split_once('/').map(|(_, p)| p).unwrap_or_default()
    } else {
        before_query
    };
    let last_segment = path.rsplit('/').next().unwrap_or_default();
    if !last_segment.eq_ignore_ascii_case("index.jsp") {
        return None;
    }
    Some(qs.to_owned())
}

const MIN_RSA_MODULUS_BITS: u64 = 256;
const MAX_RSA_MODULUS_BITS: u64 = 4096;
const MAX_RSA_MODULUS_HEX_LEN: usize = 1024;
const MAX_RSA_EXPONENT_HEX_LEN: usize = 16;

/// Textbook unpadded RSA encryption `secret^e mod n` formatted as lowercase hex
/// left-padded to the modulus byte length (matching Ruijie ePortal's `security.js`).
pub(super) fn rsa_encrypt(secret: &str, e_hex: &str, n_hex: &str) -> Result<String, Failure> {
    let e_hex = e_hex.trim();
    let n_hex = n_hex.trim();
    if e_hex.is_empty()
        || n_hex.is_empty()
        || e_hex.len() > MAX_RSA_EXPONENT_HEX_LEN
        || n_hex.len() > MAX_RSA_MODULUS_HEX_LEN
        || !e_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !n_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Failure::Retry);
    }
    let e = BigUint::parse_bytes(e_hex.as_bytes(), 16).ok_or(Failure::Retry)?;
    let n = BigUint::parse_bytes(n_hex.as_bytes(), 16).ok_or(Failure::Retry)?;
    let n_bits = n.bits();
    if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&n_bits)
        || !n.bit(0)
        || e < BigUint::from(3u8)
        || !e.bit(0)
    {
        return Err(Failure::Retry);
    }
    if secret.is_empty() {
        return Err(Failure::InvalidConfig);
    }
    let s = BigUint::from_bytes_be(secret.as_bytes());
    if s >= n {
        return Err(Failure::Retry);
    }
    let encrypted = s.modpow(&e, &n);
    let hex_width = (n_bits as usize).div_ceil(8) * 2;
    Ok(format!("{encrypted:0>hex_width$x}"))
}

pub(super) fn extract_query_string(response: &Response<Bytes>) -> Option<String> {
    if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        let location = response.headers().get(header::LOCATION)?.to_str().ok()?;
        return query_string_from_index_jsp(location);
    }
    if response.status() != StatusCode::OK {
        return None;
    }
    let body = decode_body(response);
    SCRIPT_RE.captures_iter(&body).find_map(|script| {
        let source = script.get(2)?.as_str();
        let attrs = script.get(1).map(|m| m.as_str()).unwrap_or_default();
        if !is_executable_script(attrs) {
            return None;
        }
        let code = strip_js_comments(source);
        LOCATION_REDIRECT_RE.captures_iter(&code).find_map(|redirect| {
            let target = redirect.get(1).or_else(|| redirect.get(2))?.as_str();
            query_string_from_index_jsp(target)
        })
    })
}

/// Probe connectivity for Ruijie ePortal.
/// Returns `Ok(None)` when online (HTTP 204), `Ok(Some(query_string))` when captive.
pub(super) async fn probe(
    client: &WanHttpClient,
    probe_url: &str,
) -> Result<Option<String>, Failure> {
    let req = Request::get(probe_url).body(Bytes::new()).map_err(|_| Failure::InvalidConfig)?;
    let resp = client.request(req).await.map_err(|_| Failure::Retry)?;
    if resp.status().as_u16() == 204 {
        return Ok(None);
    }
    if let Some(qs) = extract_query_string(&resp) {
        return Ok(Some(qs));
    }
    Err(Failure::Retry)
}

fn encode_form(fields: &[(&str, &str)]) -> Bytes {
    let mut encoded = form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
        encoded.append_pair(k, v);
    }
    Bytes::from(encoded.finish())
}

pub(super) fn is_credential_rejection(message: &str) -> bool {
    let msg = message.to_ascii_lowercase();
    [
        "密码错误",
        "密码不正确",
        "用户名或密码",
        "账号或密码",
        "账号不存在",
        "用户不存在",
        "wrong password",
        "invalid password",
        "incorrect password",
        "password error",
        "invalid username",
        "invalid credentials",
        "user not found",
        "user does not exist",
        "userid error",
    ]
    .iter()
    .any(|needle| msg.contains(needle))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn login(
    client: &WanHttpClient,
    base_url: &str,
    service: &str,
    password_mode: RuijiePasswordMode,
    username: &str,
    password: &str,
    query_string: &str,
    wan_mac: Option<&str>,
) -> Result<Option<String>, Failure> {
    let base = base_url.trim_end_matches('/');
    let (submitted_password, password_encrypt) = match password_mode {
        RuijiePasswordMode::Plain => (password.to_owned(), "false"),
        RuijiePasswordMode::RsaWithMac | RuijiePasswordMode::Rsa => {
            let page_info_req = Request::post(format!("{base}/InterFace.do?method=pageInfo"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded; charset=UTF-8")
                .body(encode_form(&[("queryString", query_string)]))
                .map_err(|_| Failure::InvalidConfig)?;
            let page_info_resp = client.request(page_info_req).await.map_err(|_| Failure::Retry)?;
            if !page_info_resp.status().is_success() {
                return Err(Failure::Retry);
            }
            let page_info_text = decode_body(&page_info_resp);
            let page_info = parse_json_or_jsonp(&page_info_text).ok_or(Failure::Retry)?;
            let rsa_e = page_info
                .get("publicKeyExponent")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or(Failure::Retry)?;
            let rsa_n = page_info
                .get("publicKeyModulus")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or(Failure::Retry)?;
            let secret = if password_mode == RuijiePasswordMode::RsaWithMac {
                let mac = form_urlencoded::parse(query_string.as_bytes())
                    .find(|(k, _)| k == "mac")
                    .map(|(_, v)| v.into_owned())
                    .filter(|s| !s.is_empty())
                    .or_else(|| wan_mac.map(str::to_owned))
                    .unwrap_or_default();
                format!("{password}>{mac}")
            } else {
                password.to_owned()
            };
            let e_owned = rsa_e.to_owned();
            let n_owned = rsa_n.to_owned();
            let encrypted =
                tokio::task::spawn_blocking(move || rsa_encrypt(&secret, &e_owned, &n_owned))
                    .await
                    .map_err(|_| Failure::Retry)??;
            (encrypted, "true")
        }
    };

    let mut builder = Request::post(format!("{base}/InterFace.do?method=login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded; charset=UTF-8");
    if let Ok(referer) = http::HeaderValue::from_str(&format!("{base}/index.jsp?{query_string}")) {
        builder = builder.header(header::REFERER, referer);
    }
    let login_req = builder
        .body(encode_form(&[
            ("userId", username),
            ("password", &submitted_password),
            ("service", service),
            ("queryString", query_string),
            ("operatorPwd", ""),
            ("operatorUserId", ""),
            ("validcode", ""),
            ("passwordEncrypt", password_encrypt),
        ]))
        .map_err(|_| Failure::InvalidConfig)?;

    let login_resp = client.request(login_req).await.map_err(|_| Failure::Retry)?;
    if matches!(login_resp.status().as_u16(), 401 | 403) {
        return Err(Failure::Rejected);
    }
    if !login_resp.status().is_success() {
        return Err(Failure::Retry);
    }
    let login_text = decode_body(&login_resp);
    let json = parse_json_or_jsonp(&login_text).ok_or(Failure::Retry)?;
    let result = json.get("result").and_then(|v| v.as_str()).unwrap_or_default();
    if result == "success" {
        let user_index = json
            .get("userIndex")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        return Ok(user_index);
    }
    if result == "fail" {
        let msg = json.get("message").and_then(|v| v.as_str()).unwrap_or_default();
        if is_credential_rejection(msg) {
            return Err(Failure::Rejected);
        }
    }
    Err(Failure::Retry)
}

pub(super) async fn logout(
    client: &WanHttpClient,
    base_url: &str,
    user_index: &str,
) -> Result<(), Failure> {
    let base = base_url.trim_end_matches('/');
    let req = Request::post(format!("{base}/InterFace.do?method=logout"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded; charset=UTF-8")
        .body(encode_form(&[("userIndex", user_index)]))
        .map_err(|_| Failure::InvalidConfig)?;
    let _ = client.request(req).await.map_err(|_| Failure::Retry)?;
    Ok(())
}
