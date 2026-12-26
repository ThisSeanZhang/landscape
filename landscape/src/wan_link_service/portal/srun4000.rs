//! Built-in SRun 4000 campus Portal client (`get_challenge` + `xencode`/`HMAC-MD5`/`SHA1` + `srun_portal`).
use std::net::Ipv4Addr;

use base64::Engine;
use base64::alphabet::Alphabet;
use base64::engine::{GeneralPurpose, general_purpose::PAD};
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use http::Request;
use md5::Md5;
use serde::Serialize;
use sha1::{Digest, Sha1};
use url::form_urlencoded;

use super::super::http_client::WanHttpClient;
use super::step::{Failure, decode_body, parse_json_or_jsonp};

const SRUN_BASE64_ALPHABET: &str =
    "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";

pub(super) struct Srun4000Params<'a> {
    pub url: &'a str,
    pub ac_id: &'a str,
    pub n: &'a str,
    pub enc_type: &'a str,
    pub os: &'a str,
    pub device_name: &'a str,
    pub double_stack: &'a str,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(super) fn srun_base64(data: &[u8]) -> String {
    let alphabet = Alphabet::new(SRUN_BASE64_ALPHABET).expect("valid srun base64 alphabet");
    GeneralPurpose::new(&alphabet, PAD).encode(data)
}

pub(super) fn srun_hmac_md5(password: &str, challenge: &str) -> String {
    let mut mac =
        Hmac::<Md5>::new_from_slice(challenge.as_bytes()).expect("HMAC accepts any key size");
    mac.update(password.as_bytes());
    hex_lower(&mac.finalize().into_bytes())
}

pub(super) fn srun_sha1(content: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(content.as_bytes());
    hex_lower(&hasher.finalize())
}

fn pack_u32_le(data: &[u8], include_len: bool) -> Vec<u32> {
    let mut out = Vec::with_capacity(data.len().div_ceil(4) + usize::from(include_len));
    for chunk in data.chunks(4) {
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        out.push(u32::from_le_bytes(buf));
    }
    if include_len {
        out.push(data.len() as u32);
    }
    out
}

/// SRun 4000 XXTEA-like `xencode` cipher.
pub(super) fn srun_xencode(msg: &[u8], key: &[u8]) -> Vec<u8> {
    if msg.is_empty() {
        return Vec::new();
    }
    let mut pwd = pack_u32_le(msg, true);
    let mut pwdk = pack_u32_le(key, false);
    while pwdk.len() < 4 {
        pwdk.push(0);
    }
    let n = pwd.len() - 1;
    let mut z = pwd[n];
    let c: u32 = 0x8601_4019 | 0x1836_39A0;
    let mut q = 6 + 52 / (n + 1);
    let mut d: u32 = 0;

    while q > 0 {
        d = d.wrapping_add(c);
        let e = ((d >> 2) & 3) as usize;
        for p in 0..n {
            let y = pwd[p + 1];
            let m = ((z >> 5) ^ (y << 2))
                .wrapping_add(((y >> 3) ^ (z << 4)) ^ (d ^ y))
                .wrapping_add(pwdk[(p & 3) ^ e] ^ z);
            pwd[p] = pwd[p].wrapping_add(m);
            z = pwd[p];
        }
        let y = pwd[0];
        let m = ((z >> 5) ^ (y << 2))
            .wrapping_add(((y >> 3) ^ (z << 4)) ^ (d ^ y))
            .wrapping_add(pwdk[(n & 3) ^ e] ^ z);
        pwd[n] = pwd[n].wrapping_add(m);
        z = pwd[n];
        q -= 1;
    }

    let mut out = Vec::with_capacity(pwd.len() * 4);
    for word in pwd {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

#[derive(Serialize)]
struct SrunUserInfo<'a> {
    username: &'a str,
    password: &'a str,
    ip: &'a str,
    acid: &'a str,
    enc_ver: &'a str,
}

pub(super) fn encode_user_info(
    username: &str,
    password: &str,
    ip: &str,
    ac_id: &str,
    challenge: &str,
) -> Result<String, Failure> {
    let json = serde_json::to_vec(&SrunUserInfo {
        username,
        password,
        ip,
        acid: ac_id,
        enc_ver: "srun_bx1",
    })
    .map_err(|_| Failure::InvalidConfig)?;
    let encoded = srun_xencode(&json, challenge.as_bytes());
    Ok(format!("{{SRBX1}}{}", srun_base64(&encoded)))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn make_chksum(
    challenge: &str,
    username: &str,
    hmd5: &str,
    ac_id: &str,
    ip: &str,
    n: &str,
    enc_type: &str,
    info: &str,
) -> String {
    let mut buf = String::new();
    for field in [username, hmd5, ac_id, ip, n, enc_type, info] {
        buf.push_str(challenge);
        buf.push_str(field);
    }
    srun_sha1(&buf)
}

fn build_get(
    base_url: &str,
    path: &str,
    params: &[(&str, &str)],
) -> Result<Request<Bytes>, Failure> {
    let mut query = form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        query.append_pair(k, v);
    }
    let url = format!("{}{}?{}", base_url.trim_end_matches('/'), path, query.finish());
    Request::get(url).body(Bytes::new()).map_err(|_| Failure::InvalidConfig)
}

pub(super) async fn probe_status(client: &WanHttpClient, base_url: &str) -> Result<bool, Failure> {
    let req = build_get(base_url, "/cgi-bin/rad_user_info", &[("callback", "_")])?;
    let resp = client.request(req).await.map_err(|_| Failure::Retry)?;
    if !resp.status().is_success() {
        return Err(Failure::Retry);
    }
    let text = decode_body(&resp);
    let json = parse_json_or_jsonp(&text).ok_or(Failure::Retry)?;
    let error = json.get("error").and_then(|v| v.as_str()).unwrap_or_default();
    if error == "ok"
        || json.get("user_name").and_then(|v| v.as_str()).is_some_and(|u| !u.is_empty())
    {
        return Ok(true);
    }
    if error == "not_online_error" {
        return Ok(false);
    }
    Err(Failure::Retry)
}

pub(super) fn is_credential_rejection(error: &str, error_msg: &str) -> bool {
    let err = error.to_ascii_lowercase();
    let msg = error_msg.to_ascii_lowercase();
    [
        "e2553",
        "e2531",
        "userid_error",
        "password is error",
        "wrong password",
        "invalid password",
        "password error",
        "user not found",
        "account does not exist",
        "密码错误",
        "密码不正确",
        "用户名或密码",
        "账号或密码",
        "账号不存在",
        "用户不存在",
    ]
    .iter()
    .any(|needle| err.contains(needle) || msg.contains(needle))
}

pub(super) async fn login(
    client: &WanHttpClient,
    params: &Srun4000Params<'_>,
    username: &str,
    password: &str,
    wan_ip: Ipv4Addr,
) -> Result<String, Failure> {
    let wan_ip_str = wan_ip.to_string();
    let challenge_req = build_get(
        params.url,
        "/cgi-bin/get_challenge",
        &[("callback", "_"), ("username", username), ("ip", &wan_ip_str)],
    )?;
    let challenge_resp = client.request(challenge_req).await.map_err(|_| Failure::Retry)?;
    if !challenge_resp.status().is_success() {
        return Err(Failure::Retry);
    }
    let challenge_text = decode_body(&challenge_resp);
    let challenge_json = parse_json_or_jsonp(&challenge_text).ok_or(Failure::Retry)?;
    let challenge = challenge_json
        .get("challenge")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or(Failure::Retry)?;
    let effective_ip = match challenge_json
        .get("client_ip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => raw.parse::<Ipv4Addr>().map_err(|_| Failure::Retry)?.to_string(),
        None => wan_ip_str,
    };

    let hmd5 = srun_hmac_md5(password, challenge);
    let password_field = format!("{{MD5}}{hmd5}");
    let info = encode_user_info(username, password, &effective_ip, params.ac_id, challenge)?;
    let chksum = make_chksum(
        challenge,
        username,
        &hmd5,
        params.ac_id,
        &effective_ip,
        params.n,
        params.enc_type,
        &info,
    );

    let login_req = build_get(
        params.url,
        "/cgi-bin/srun_portal",
        &[
            ("callback", "_"),
            ("action", "login"),
            ("username", username),
            ("password", &password_field),
            ("os", params.os),
            ("name", params.device_name),
            ("double_stack", params.double_stack),
            ("info", &info),
            ("chksum", &chksum),
            ("ac_id", params.ac_id),
            ("ip", &effective_ip),
            ("n", params.n),
            ("type", params.enc_type),
        ],
    )?;
    let login_resp = client.request(login_req).await.map_err(|_| Failure::Retry)?;
    if matches!(login_resp.status().as_u16(), 401 | 403) {
        return Err(Failure::Rejected);
    }
    if !login_resp.status().is_success() {
        return Err(Failure::Retry);
    }
    let login_text = decode_body(&login_resp);
    let login_json = parse_json_or_jsonp(&login_text).ok_or(Failure::Retry)?;
    let error = login_json.get("error").and_then(|v| v.as_str()).unwrap_or_default();
    let res = login_json.get("res").and_then(|v| v.as_str()).unwrap_or_default();
    let error_msg = login_json.get("error_msg").and_then(|v| v.as_str()).unwrap_or_default();
    if error == "ok" || res == "ok" {
        return Ok(effective_ip);
    }
    if is_credential_rejection(error, error_msg) {
        return Err(Failure::Rejected);
    }
    Err(Failure::Retry)
}

pub(super) async fn logout(
    client: &WanHttpClient,
    base_url: &str,
    ac_id: &str,
    username: &str,
    ip: &str,
) -> Result<(), Failure> {
    let req = build_get(
        base_url,
        "/cgi-bin/srun_portal",
        &[
            ("callback", "_"),
            ("action", "logout"),
            ("username", username),
            ("ac_id", ac_id),
            ("ip", ip),
        ],
    )?;
    let _ = client.request(req).await.map_err(|_| Failure::Retry)?;
    Ok(())
}
