//! Small, in-memory, host-scoped cookie jar for WAN clients. Follows RFC 6265
//! port sharing for the same scheme and host, and never shares cookies across
//! schemes or sibling/parent hosts, even with Domain set.
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use http::{HeaderMap, HeaderValue, Uri, header::SET_COOKIE};

#[derive(Default)]
pub(super) struct CookieJar(Mutex<Vec<Cookie>>);

struct Cookie {
    origin: String,
    name: String,
    pair: String,
    path: String,
    expires: Option<SystemTime>,
}

fn scope(uri: &Uri) -> String {
    let scheme = uri.scheme_str().unwrap_or_default();
    format!("{scheme}://{}", uri.host().unwrap_or_default().to_ascii_lowercase())
}

fn cookie_expiry(value: &str) -> Option<SystemTime> {
    if let Ok(time) = httpdate::parse_http_date(value) {
        return Some(time);
    }
    // Legacy gateways also emit Netscape dates such as
    // "Thu, 01-Jan-1970 00:00:00 GMT" when deleting a session cookie.
    let (_, date) = value.split_once(',')?;
    let date = date.trim();
    let year = date.split_ascii_whitespace().next()?.rsplit_once('-')?.1;
    let format = match year.len() {
        2 => "%d-%b-%y %H:%M:%S GMT",
        4 => "%d-%b-%Y %H:%M:%S GMT",
        _ => return None,
    };
    let expiry = chrono::NaiveDateTime::parse_from_str(date, format).ok()?;
    Some(expiry.and_utc().into())
}

impl Cookie {
    fn parse(uri: &Uri, value: &HeaderValue) -> Option<Self> {
        if value.len() > 4096 {
            return None;
        }
        let mut parts = value.to_str().ok()?.split(';').map(str::trim);
        let pair = parts.next()?;
        let (name, _) = pair.split_once('=')?;
        name.parse::<http::HeaderName>().ok()?;
        let mut path = None;
        let mut expires = None;
        let mut max_age = None;
        let mut secure = false;
        let mut domain = false;
        for part in parts {
            let (key, val) = part.split_once('=').unwrap_or((part, ""));
            let val = val.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "path" if val.starts_with('/') => path = Some(val),
                "domain" => {
                    domain = true;
                    if !uri.host()?.eq_ignore_ascii_case(val.trim_start_matches('.')) {
                        return None;
                    }
                }
                "secure" => secure = true,
                "expires" => expires = cookie_expiry(val),
                "max-age" => max_age = val.parse::<i64>().ok(),
                _ => {}
            }
        }
        let lower_name = name.to_ascii_lowercase();
        if (secure && uri.scheme_str() != Some("https"))
            || (lower_name.starts_with("__secure-") && !secure)
            || (lower_name.starts_with("__host-") && (!secure || domain || path != Some("/")))
        {
            return None;
        }
        if let Some(seconds) = max_age {
            expires = SystemTime::now().checked_add(Duration::from_secs(seconds.max(0) as u64));
        }
        let path = path.unwrap_or_else(|| {
            uri.path().rsplit_once('/').map(|(p, _)| p).filter(|p| !p.is_empty()).unwrap_or("/")
        });
        Some(Self {
            origin: scope(uri),
            name: name.into(),
            pair: pair.into(),
            path: path.into(),
            expires,
        })
    }

    fn valid(&self) -> bool {
        self.expires.is_none_or(|time| time > SystemTime::now())
    }
}

impl CookieJar {
    pub fn store(&self, uri: &Uri, headers: &HeaderMap) {
        let mut cookies = self.0.lock().unwrap();
        cookies.retain(Cookie::valid);
        for value in headers.get_all(SET_COOKIE) {
            let Some(new) = Cookie::parse(uri, value) else { continue };
            cookies.retain(|c| c.origin != new.origin || c.name != new.name || c.path != new.path);
            if new.valid() && cookies.len() < 32 {
                cookies.push(new);
            }
        }
    }

    pub fn header(&self, uri: &Uri) -> Option<HeaderValue> {
        let origin = scope(uri);
        let cookies = self.0.lock().unwrap();
        let mut matching: Vec<_> = cookies
            .iter()
            .filter(|c| {
                c.origin == origin
                    && c.valid()
                    && uri.path().strip_prefix(&c.path).is_some_and(|tail| {
                        tail.is_empty() || c.path.ends_with('/') || tail.starts_with('/')
                    })
            })
            .collect();
        if matching.is_empty() {
            return None;
        }
        matching.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
        let pairs = matching.into_iter().map(|c| c.pair.as_str()).collect::<Vec<_>>().join("; ");
        let mut value = HeaderValue::from_str(&pairs).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_expires_deletes_cookie_unless_max_age_overrides_it() {
        let jar = CookieJar::default();
        let uri = "https://portal.test/".parse().unwrap();
        let mut headers = HeaderMap::new();
        for date in ["Thu, 01-Jan-1970 00:00:00 GMT", "Thu, 01-Jan-70 00:00:00 GMT"] {
            assert_eq!(cookie_expiry(date), Some(SystemTime::UNIX_EPOCH));
            headers.insert(
                SET_COOKIE,
                format!("sid=one; Max-Age=60; Expires={date}").parse().unwrap(),
            );
            jar.store(&uri, &headers);
            assert_eq!(jar.header(&uri).unwrap(), "sid=one");
            headers.insert(SET_COOKIE, format!("sid=removed; Expires={date}").parse().unwrap());
            jar.store(&uri, &headers);
            assert!(jar.header(&uri).is_none());
        }
    }

    #[test]
    fn honors_origin_path_secure_expiration_and_deletion() {
        let jar = CookieJar::default();
        let uri = "https://portal.test/auth/init".parse().unwrap();
        let mut headers = HeaderMap::new();
        for pair in
            ["a=one; Secure", "b=two; Path=/", "bad=x; Domain=other.test", "expired=x; Max-Age=0"]
        {
            headers.append(SET_COOKIE, pair.parse().unwrap());
        }
        jar.store(&uri, &headers);
        assert_eq!(jar.header(&uri).unwrap(), "a=one; b=two");
        assert_eq!(jar.header(&"https://portal.test/author".parse().unwrap()).unwrap(), "b=two");
        assert_eq!(
            jar.header(&"https://portal.test:801/auth/init".parse().unwrap()).unwrap(),
            "a=one; b=two"
        );
        for other in
            ["http://portal.test/auth", "https://other.test/auth", "https://sub.portal.test/auth"]
        {
            assert!(jar.header(&other.parse().unwrap()).is_none());
        }
        headers.clear();
        headers.insert(SET_COOKIE, "a=; Max-Age=0".parse().unwrap());
        jar.store(&uri, &headers);
        assert_eq!(jar.header(&uri).unwrap(), "b=two");
    }

    #[test]
    fn enforces_secure_and_host_cookie_prefixes_case_insensitively() {
        let jar = CookieJar::default();
        let https_uri = "https://portal.test/auth/init".parse().unwrap();
        let http_uri = "http://portal.test/auth/init".parse().unwrap();

        let mut headers = HeaderMap::new();
        for invalid in [
            "__Secure-no-flag=1; Path=/",
            "__secure-lower=1; Path=/",
            "__SECURE-upper=1; Path=/",
            "__Host-no-secure=1; Path=/",
            "__host-with-domain=1; Secure; Path=/; Domain=portal.test",
            "__HOST-wrong-path=1; Secure; Path=/auth",
            "__Host-missing-path=1; Secure",
        ] {
            headers.append(SET_COOKIE, invalid.parse().unwrap());
        }
        jar.store(&https_uri, &headers);
        assert!(jar.header(&https_uri).is_none());

        // Prefixed cookies with Secure must still be rejected on plain HTTP.
        headers.clear();
        for pair in ["__Secure-http=1; Secure; Path=/", "__Host-http=1; Secure; Path=/"] {
            headers.append(SET_COOKIE, pair.parse().unwrap());
        }
        jar.store(&http_uri, &headers);
        assert!(jar.header(&http_uri).is_none());

        // Valid __Secure- and __Host- cookies on HTTPS are accepted.
        headers.clear();
        for valid in [
            "__Secure-ok=1; Secure; Path=/",
            "__secure-ok2=2; Secure; Path=/",
            "__Host-ok=3; Secure; Path=/",
            "__host-ok2=4; Secure; Path=/",
        ] {
            headers.append(SET_COOKIE, valid.parse().unwrap());
        }
        jar.store(&https_uri, &headers);
        assert_eq!(
            jar.header(&https_uri).unwrap(),
            "__Secure-ok=1; __secure-ok2=2; __Host-ok=3; __host-ok2=4"
        );
    }
}
