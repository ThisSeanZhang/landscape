//! Template substitution is single pass. A value supplied by the remote
//! server can never become a template, a request target or a header name.
use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::BTreeMap;
use std::time::SystemTime;

use bytes::Bytes;
use encoding_rs::{Encoding, GB18030};
use http::{Request, Response, header};
use landscape_common::domain::wan::link::{
    PortalExtract, PortalHttpMethod, PortalHttpRequest, PortalHttpStep, PortalRequestBody,
    PortalResponseMatch, portal_random_range,
};
use serde_json::Value;
use url::form_urlencoded;

use super::super::http_client::WanHttpClient;

// No response, URI or submitted data is included in errors or runtime status.
#[derive(Debug, PartialEq)]
pub(super) enum Failure {
    Retry,
    Rejected,
    InvalidConfig,
}

const MAX_REQUEST_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct Budget(usize);

impl Budget {
    fn charge(&mut self, bytes: usize) -> Result<(), Failure> {
        self.0 = self.0.checked_sub(bytes).ok_or(Failure::InvalidConfig)?;
        Ok(())
    }

    fn append(&mut self, output: &mut String, text: &str) -> Result<(), Failure> {
        self.charge(text.len())?;
        output.push_str(text);
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Variables {
    values: BTreeMap<String, String>,
    regexes: BTreeMap<String, regex::Regex>,
}

impl Variables {
    pub fn set(&mut self, name: &str, value: String) {
        self.values.insert(name.to_owned(), value);
    }

    pub fn precompile_extracts(
        &mut self,
        fields: &BTreeMap<String, PortalExtract>,
    ) -> Result<(), Failure> {
        for source in fields.values() {
            if let PortalExtract::BodyRegex { pattern, .. } = source
                && !self.regexes.contains_key(pattern)
            {
                let re = regex::RegexBuilder::new(pattern)
                    .size_limit(64 * 1024)
                    .build()
                    .map_err(|_| Failure::InvalidConfig)?;
                self.regexes.insert(pattern.clone(), re);
            }
        }
        Ok(())
    }

    fn render(&self, mut input: &str, budget: &mut Budget) -> Result<String, Failure> {
        let mut result = String::new();
        while let Some((prefix, rest)) = input.split_once("${") {
            budget.append(&mut result, prefix)?;
            let (key, tail) = rest.split_once('}').ok_or(Failure::InvalidConfig)?;
            if key == "timestamp" {
                let secs = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                budget.append(&mut result, &secs.to_string())?;
            } else if let Some(range) = portal_random_range(key) {
                budget.append(&mut result, &rand::random_range(range).to_string())?;
            } else {
                budget.append(&mut result, self.values.get(key).ok_or(Failure::InvalidConfig)?)?;
            }
            input = tail;
        }
        budget.append(&mut result, input)?;
        Ok(result)
    }

    fn render_json(&self, value: &mut Value, budget: &mut Budget) -> Result<(), Failure> {
        match value {
            Value::String(s) => *s = self.render(s, budget)?,
            Value::Array(items) => {
                for item in items {
                    self.render_json(item, budget)?;
                }
            }
            Value::Object(map) => {
                for item in map.values_mut() {
                    self.render_json(item, budget)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn encode(
        &self,
        fields: &BTreeMap<String, String>,
        budget: &mut Budget,
    ) -> Result<String, Failure> {
        let mut encoded = String::new();
        for (name, template) in fields {
            if !encoded.is_empty() {
                budget.append(&mut encoded, "&")?;
            }
            for chunk in form_urlencoded::byte_serialize(name.as_bytes()) {
                budget.append(&mut encoded, chunk)?;
            }
            budget.append(&mut encoded, "=")?;
            // Bound the temporary value, charging the shared budget only for encoded bytes.
            let value = self.render(template, &mut Budget(budget.0))?;
            for chunk in form_urlencoded::byte_serialize(value.as_bytes()) {
                budget.append(&mut encoded, chunk)?;
            }
        }
        Ok(encoded)
    }

    pub fn build(&self, request: &PortalHttpRequest) -> Result<Request<Bytes>, Failure> {
        let mut budget = Budget(MAX_REQUEST_BYTES);
        budget.charge(request.url.len())?;
        let mut url = request.url.clone();
        if !request.query.is_empty() {
            budget.charge(1)?;
            url.push(if url.contains('?') { '&' } else { '?' });
            url.push_str(&self.encode(&request.query, &mut budget)?);
        }
        let mut builder = match request.method {
            PortalHttpMethod::Get => Request::get(url),
            PortalHttpMethod::Post => Request::post(url),
        };
        for (name, template) in &request.headers {
            budget.charge(name.len() + 4)?;
            let rendered = self.render(template, &mut budget)?;
            // Static header syntax is validated at config load; an invalid rendered
            // header value here comes from a remote extracted value (e.g. newlines).
            let mut value = http::HeaderValue::from_str(&rendered).map_err(|_| Failure::Retry)?;
            value.set_sensitive(true);
            builder = builder.header(name, value);
        }
        let (content_type, bytes) = match &request.body {
            PortalRequestBody::None => (None, Bytes::new()),
            PortalRequestBody::Form { fields } => (
                Some("application/x-www-form-urlencoded"),
                Bytes::from(self.encode(fields, &mut budget)?),
            ),
            PortalRequestBody::Json { value } => {
                let mut value = value.clone();
                // Limit expansion across all strings, then bound escaping, keys and
                // structural bytes by serializing into the remaining space.
                let mut expansion = budget;
                self.render_json(&mut value, &mut expansion)?;
                let mut bytes = vec![0; budget.0];
                let mut output = bytes.as_mut_slice();
                serde_json::to_writer(&mut output, &value).map_err(|_| Failure::InvalidConfig)?;
                let len = budget.0 - output.len();
                budget.charge(len)?;
                bytes.truncate(len);
                (Some("application/json"), Bytes::from(bytes))
            }
            PortalRequestBody::Raw { content_type, content } => {
                (Some(content_type.as_str()), Bytes::from(self.render(content, &mut budget)?))
            }
        };
        if let Some(kind) = content_type
            && !request.headers.keys().any(|k| k.eq_ignore_ascii_case("content-type"))
        {
            budget.charge("content-type".len() + 4 + kind.len())?;
            builder = builder.header(header::CONTENT_TYPE, kind);
        }
        builder.body(bytes).map_err(|_| Failure::Retry)
    }

    pub fn extract(
        &mut self,
        name: &str,
        fields: &BTreeMap<String, PortalExtract>,
        response: &Response<Bytes>,
    ) -> Result<(), Failure> {
        let text = LazyCell::new(|| decode_body(response));
        let json = LazyCell::new(|| parse_json_or_jsonp(&text));
        let mut extracted = BTreeMap::new();
        for (key, source) in fields {
            let value = match source {
                PortalExtract::LocationQuery { key } => {
                    let location = response
                        .headers()
                        .get(header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or(Failure::Retry)?;
                    // Only decode the query, including for relative Locations.
                    let query = location
                        .split('#')
                        .next()
                        .and_then(|s| s.split_once('?'))
                        .ok_or(Failure::Retry)?
                        .1;
                    form_urlencoded::parse(query.as_bytes())
                        .find(|(k, _)| k == key)
                        .map(|(_, v)| v.into_owned())
                }
                PortalExtract::Header { name } => {
                    response.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned)
                }
                PortalExtract::Json { path } => {
                    match json.as_ref().ok_or(Failure::Retry)?.pointer(path) {
                        Some(Value::String(s)) => Some(s.clone()),
                        Some(v @ (Value::Bool(_) | Value::Number(_))) => Some(v.to_string()),
                        _ => None,
                    }
                }
                PortalExtract::BodyRegex { pattern, group } => {
                    if let Some(re) = self.regexes.get(pattern) {
                        re.captures(&text)
                            .and_then(|caps| caps.get(*group))
                            .map(|m| m.as_str().to_owned())
                    } else {
                        let re = regex::RegexBuilder::new(pattern)
                            .size_limit(64 * 1024)
                            .build()
                            .map_err(|_| Failure::InvalidConfig)?;
                        re.captures(&text)
                            .and_then(|caps| caps.get(*group))
                            .map(|m| m.as_str().to_owned())
                    }
                }
            }
            .ok_or(Failure::Retry)?;
            if value.len() > 8192 {
                return Err(Failure::Retry);
            }
            extracted.insert(format!("{name}.{key}"), value);
        }
        self.values.extend(extracted);
        Ok(())
    }

    pub async fn execute(
        &mut self,
        client: &WanHttpClient,
        step: &PortalHttpStep,
    ) -> Result<(), Failure> {
        let response =
            client.request(self.build(&step.request)?).await.map_err(|_| Failure::Retry)?;
        if step.rejected.as_ref().is_some_and(|rule| matches_response(rule, &response)) {
            return Err(Failure::Rejected);
        }
        if step.expect.as_ref().map_or_else(
            || response.status().is_success(),
            |rule| matches_response(rule, &response),
        ) {
            return self.extract(&step.name, &step.extract, &response);
        }
        // Only treat HTTP 401/403 as a definitive credential rejection on steps
        // that actually submit credentials; transient 403s on init steps retry.
        if step.request.uses_credentials() && matches!(response.status().as_u16(), 401 | 403) {
            return Err(Failure::Rejected);
        }
        Err(Failure::Retry)
    }
}

/// Decode an HTTP response body into text. Honors an explicit `charset` in
/// `Content-Type`, falls back to UTF-8, and finally GB18030 for legacy GBK
/// campus gateways that omit a charset header.
pub(super) fn decode_body(response: &Response<Bytes>) -> Cow<'_, str> {
    if let Some(content_type) =
        response.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok())
        && let Some(encoding) = charset_from_content_type(content_type)
    {
        return encoding.decode(response.body()).0;
    }
    match std::str::from_utf8(response.body()) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => GB18030.decode(response.body()).0,
    }
}

fn charset_from_content_type(content_type: &str) -> Option<&'static Encoding> {
    for part in content_type.split(';').skip(1) {
        let Some((name, value)) = part.split_once('=') else { continue };
        if name.trim().eq_ignore_ascii_case("charset") {
            let label = value.trim().trim_matches('"').trim_matches('\'');
            if let Some(encoding) = Encoding::for_label(label.as_bytes()) {
                return Some(encoding);
            }
        }
    }
    None
}

fn is_valid_js_identifier(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_' || first == b'$')
        && bytes[1..].iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

fn is_valid_jsonp_callback(callback: &str) -> bool {
    !callback.is_empty() && callback.len() <= 128 && callback.split('.').all(is_valid_js_identifier)
}

/// Parse strict JSON, or unwrap a single `<callback>(<json>);?` JSONP envelope.
pub(super) fn parse_json_or_jsonp(text: &str) -> Option<Value> {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return Some(value);
    }
    let body = trimmed.strip_suffix(';').unwrap_or(trimmed).trim_end();
    let (prefix, rest) = body.split_once('(')?;
    if !is_valid_jsonp_callback(prefix.trim()) {
        return None;
    }
    let inner = rest.strip_suffix(')')?.trim();
    serde_json::from_str::<Value>(inner).ok()
}

pub(super) fn matches_response(rule: &PortalResponseMatch, response: &Response<Bytes>) -> bool {
    match rule {
        PortalResponseMatch::Status { code } => response.status().as_u16() == *code,
        PortalResponseMatch::BodyContains { text } => decode_body(response).contains(text),
        PortalResponseMatch::JsonEq { path, value } => {
            let text = decode_body(response);
            parse_json_or_jsonp(&text).is_some_and(|json| json.pointer(path) == Some(value))
        }
    }
}
