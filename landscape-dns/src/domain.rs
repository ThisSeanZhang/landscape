use std::sync::{Arc, OnceLock};

use hickory_proto::rr::Name;
use landscape_common::domain::dns::error::DnsConfigError;

pub(crate) use landscape_common::domain::dns::domain::normalize_domain_text;

/// Canonical per-request representation of a DNS name. Parsed once per query
/// and shared unchanged across the whole resolution chain (local resolver,
/// redirect engine, resolve engine, cache), so no stage re-normalizes or
/// re-copies the name.
#[derive(Clone)]
pub struct ParsedDomain {
    dns_name: Name,
    text: DomainText,
}

// Most queries only borrow the spelling. Allocate an Arc lazily for cache
// writes and enabled metrics, and share it if a query needs both.
const INLINE_LEN: usize = 64;

#[derive(Clone)]
enum DomainText {
    Inline { bytes: [u8; INLINE_LEN], len: u8, shared: OnceLock<Arc<str>> },
    Shared(Arc<str>),
}

impl DomainText {
    fn from_name(name: &Name) -> Self {
        if name.len() <= INLINE_LEN && !name.is_root() {
            let mut bytes = [0; INLINE_LEN];
            let mut len = 0;
            for label in name {
                // Restrict the fast path to labels Hickory writes verbatim.
                // Let it handle wildcards, escapes and arbitrary wire bytes.
                if label.first() == Some(&b'-') {
                    return Self::escaped(name);
                }
                for &byte in label {
                    if !byte.is_ascii_alphanumeric() && !matches!(byte, b'-' | b'_') {
                        return Self::escaped(name);
                    }
                    bytes[len] = byte.to_ascii_lowercase();
                    len += 1;
                }
                bytes[len] = b'.';
                len += 1;
            }
            return Self::Inline { bytes, len: len as u8, shared: OnceLock::new() };
        }
        Self::escaped(name)
    }

    fn escaped(name: &Name) -> Self {
        let mut raw = name.to_ascii();
        raw.truncate(raw.trim_end_matches('.').len());
        raw.make_ascii_lowercase();
        raw.push('.');
        Self::Shared(Arc::from(raw))
    }

    fn raw(&self) -> &str {
        match self {
            Self::Inline { bytes, len, .. } => {
                str::from_utf8(&bytes[..usize::from(*len)]).expect("ASCII labels")
            }
            Self::Shared(raw) => raw,
        }
    }
}

impl ParsedDomain {
    pub fn new(fqdn: &str) -> Result<Self, DnsConfigError> {
        let normalized = normalize_domain_text(fqdn);
        let dns_name = parse_dns_name(normalized.as_ref(), fqdn)?;
        Ok(Self::canonicalize(dns_name))
    }

    pub fn from_wire_name(name: Name) -> Self {
        Self::from_question(&name)
    }

    pub(crate) fn from_question(name: &Name) -> Self {
        Self::canonicalize(name.to_lowercase())
    }

    // Hickory parses Unicode labels as IDNA and stores their ASCII/Punycode
    // form. Keep that canonical representation everywhere downstream so
    // byte-oriented matchers and suffix checks never see UTF-8 labels.
    fn canonicalize(mut dns_name: Name) -> Self {
        // Wire names include the root label. Hickory also compares it when matching questions.
        dns_name.set_fqdn(true);
        let text = DomainText::from_name(&dns_name);
        Self { dns_name, text }
    }

    pub fn as_dns_name(&self) -> &Name {
        &self.dns_name
    }

    pub fn raw(&self) -> &str {
        self.text.raw()
    }

    pub fn raw_arc(&self) -> &Arc<str> {
        match &self.text {
            DomainText::Inline { shared, .. } => shared.get_or_init(|| Arc::from(self.raw())),
            DomainText::Shared(raw) => raw,
        }
    }

    pub fn name(&self) -> &str {
        let raw = self.raw();
        &raw[..raw.len() - 1]
    }

    pub fn tld(&self) -> &str {
        self.name().rsplit('.').next().unwrap_or_default()
    }

    pub fn arpa_sld(&self) -> Option<&str> {
        self.arpa_prefix()?.rsplit('.').next()
    }

    pub fn arpa_prefix(&self) -> Option<&str> {
        self.name().strip_suffix(".arpa")
    }

    pub fn hostname_for_tld(&self, tld: &str) -> Option<&str> {
        self.name().strip_suffix(tld)?.strip_suffix('.').filter(|h| !h.is_empty())
    }
}

/// Parse domain text into a DNS name, keeping IDNA for Unicode labels while
/// also accepting DNS-only labels such as `xxx_xxx`.
///
/// `Name::from_str_relaxed` is whole-name: it falls back from IDNA to the
/// ASCII parser only when the entire name fails IDNA, so a mix of IDNA and
/// underscore labels fails both passes. Normalize that mixed case to ASCII
/// with the (non-strict) `idna` crate and parse the result as plain labels.
fn parse_dns_name(normalized: &str, original: &str) -> Result<Name, DnsConfigError> {
    if let Ok(name) = Name::from_str_relaxed(normalized) {
        return Ok(name);
    }

    let ascii = idna::domain_to_ascii(normalized)
        .map_err(|_| DnsConfigError::Invalid { domain: original.to_string() })?;
    Name::from_ascii(ascii).map_err(|_| DnsConfigError::Invalid { domain: original.to_string() })
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::Name;

    use super::ParsedDomain;

    #[test]
    fn canonicalizes_unicode_labels_to_ascii_punycode() {
        let domain = ParsedDomain::new("载.example.").unwrap();

        assert!(domain.name().is_ascii());
        assert!(domain.name().starts_with("xn--"));
        assert_eq!(domain.raw(), format!("{}.", domain.name()));
    }

    #[test]
    fn keeps_ascii_domains_lowercase_and_without_duplicate_root_dots() {
        let domain = ParsedDomain::new("WWW.Example.COM...").unwrap();

        assert_eq!(domain.name(), "www.example.com");
        assert_eq!(domain.raw(), "www.example.com.");
    }

    #[test]
    fn accepts_underscore_labels_after_the_first_character() {
        let domain = ParsedDomain::new("xxx_xxx.example.com.").unwrap();

        assert_eq!(domain.name(), "xxx_xxx.example.com");
        assert_eq!(domain.raw(), "xxx_xxx.example.com.");
        assert_eq!(domain.as_dns_name().to_ascii().trim_end_matches('.'), "xxx_xxx.example.com");
    }

    #[test]
    fn accepts_mixed_idna_and_underscore_labels() {
        let domain = ParsedDomain::new("xxx_xxx.测试.com.").unwrap();

        assert!(domain.name().is_ascii());
        assert!(domain.name().starts_with("xxx_xxx.xn--"));
        assert!(domain.name().ends_with(".com"));
        assert_eq!(domain.raw(), format!("{}.", domain.name()));
    }

    #[test]
    fn accepts_underscore_inside_unicode_labels() {
        let domain = ParsedDomain::new("测试_foo.com.").unwrap();

        assert!(domain.name().is_ascii());
        assert!(domain.name().starts_with("xn--"));
        assert!(domain.name().ends_with(".com"));
    }

    #[test]
    fn from_wire_name_matches_string_construction() {
        let wire = ParsedDomain::from_wire_name(Name::from_ascii("WWW.Example.COM.").unwrap());
        for input in ["www.example.com", "WWW.Example.COM."] {
            let text = ParsedDomain::new(input).unwrap();
            assert_eq!(wire.as_dns_name(), text.as_dns_name());
            assert_eq!(wire.raw(), text.raw());
            assert_eq!(wire.name(), text.name());
        }
    }

    #[test]
    fn wire_spelling_matches_hickory_including_escaped_and_long_labels() {
        for label in [
            b"Host-1_A".as_slice(),
            b"*",
            b"-start",
            b"b.c",
            b"trailing.",
            b"back\\slash",
            b"a\x00\xff",
            &[b'A'; 63],
        ] {
            let name = Name::from_labels([label, b"Example"]).unwrap();
            let expected = name.to_ascii().trim_end_matches('.').to_ascii_lowercase();
            let domain = ParsedDomain::from_question(&name);
            assert_eq!(domain.name(), expected);
            assert_eq!(domain.raw(), format!("{expected}."));
            assert_eq!(&**domain.raw_arc(), domain.raw());
            assert!(domain.as_dns_name().eq_case(&name.to_lowercase()));
        }
    }

    #[test]
    fn borrowed_label_views_handle_root_apex_and_multilabel_suffixes() {
        let root = ParsedDomain::from_wire_name(Name::root());
        assert_eq!((root.raw(), root.name(), root.tld()), (".", "", ""));
        assert_eq!(root.arpa_sld(), None);
        let domain = ParsedDomain::new("Printer.Home.ARPA").unwrap();
        assert_eq!(domain.tld(), "arpa");
        assert_eq!(domain.arpa_sld(), Some("home"));
        assert_eq!(domain.hostname_for_tld("home.arpa"), Some("printer"));
        assert_eq!(domain.hostname_for_tld("ome.arpa"), None);
        assert_eq!(domain.hostname_for_tld("printer.home.arpa"), None);
        assert_eq!(ParsedDomain::new("arpa.").unwrap().arpa_sld(), None);
    }
}
