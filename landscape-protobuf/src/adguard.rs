use std::{
    borrow::Cow,
    io::{BufRead, Cursor},
    net::Ipv4Addr,
};

use landscape_common::domain::dns::rule::DomainMatchType;
use landscape_common::domain::geo::{GeoError, GeoServiceError, GeoSiteFileConfig};

mod keyed;
mod regex_rules;
mod set;
mod wildcard;

use keyed::AdditionalRules;
pub use keyed::{stream_adguard_keys, stream_adguard_keys_with_fallback};

use set::RuleSet;
use wildcard::{Wildcard, WildcardExceptions, WildcardSet, is_valid_wildcard, parent_domain};

const MAX_DOMAIN_LEN: usize = 253;

/// Rules that cancel blocking rules anywhere in the same list.
#[derive(Debug, Default)]
pub struct AdguardNegativeRules {
    /// Active `@@` rules, deduplicated in first-seen order.
    exceptions: RuleSet,
    wildcard_exceptions: WildcardExceptions,
    /// Blocking rules turned off by `$badfilter`, which only applies to rules
    /// that agree on `$important`. The second set holds those that have it.
    disabled: [RuleSet; 2],
    disabled_wildcards: [WildcardSet; 2],
    /// The original key predates wildcard exceptions, bare end anchors and
    /// importance-sensitive badfilter. Keep its exclusions stable on refresh.
    legacy_exceptions: RuleSet,
}

fn modifier_name(modifier: &str) -> Option<&str> {
    let modifier = modifier.trim().trim_start_matches('$').trim_start_matches('~').trim();
    let name = modifier.split_once('=').map_or(modifier, |(name, _)| name).trim();
    (!name.is_empty()).then_some(name)
}

// The final '$' determines whether this is a `$badfilter`, even when an earlier
// modifier value contains '$'. A malformed list invalidates the whole check.
fn line_contains_badfilter(line: &str) -> bool {
    let Some((_, modifiers)) = line.rsplit_once('$') else {
        return false;
    };
    let mut found = false;
    for modifier in modifiers.split(',') {
        let Some(name) = modifier_name(modifier) else {
            return false;
        };
        found |= name == "badfilter";
    }
    found
}

/// Only modifiers that do not narrow the matched address set or change the action
/// can be preserved at DNS domain level. Input lines are already ASCII-lowercased.
fn modifiers_are_dns_safe(modifiers: &str, allow_badfilter: bool) -> bool {
    modifiers.split(',').all(|part| match modifier_name(part) {
        Some("important" | "reason" | "noop") => true,
        Some("badfilter") => allow_badfilter,
        _ => false,
    })
}

fn is_important(modifiers: Option<&str>) -> bool {
    modifiers.is_some_and(|m| m.split(',').any(|part| modifier_name(part) == Some("important")))
}

fn hosts_domains(line: &str) -> Option<&str> {
    if !line.starts_with(['0', '1', ':']) {
        return None;
    }
    let (ip, rest) = line.split_once(|c: char| c.is_ascii_whitespace())?;
    if !matches!(ip, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
        return None;
    }
    Some(rest.split_once('#').map_or(rest, |(before, _)| before))
}

/// `anchored` tells whether the rule started with `||` or `|`. A final `|`
/// without `^` only counts for exceptions, where it cannot block too much.
fn parse_domain_and_modifiers(
    line: &str,
    anchored: bool,
    exception: bool,
) -> Option<(&str, Option<&str>)> {
    let domain_end = line.find(['^', '$', '|']).unwrap_or(line.len());
    let (domain, rest) = line.split_at(domain_end);
    let after_end = match rest.strip_prefix('^') {
        // A hostname always ends at `^`, so an end anchor adds nothing.
        Some(rest) => Some(rest.strip_prefix('|').unwrap_or(rest)),
        None if exception => rest.strip_prefix('|'),
        None => None,
    };

    // Without an end or a final `*`, the text after a `*` may belong to a path.
    let covers_hostname = anchored && (after_end.is_some() || domain.ends_with('*'));
    if !is_valid_dns_domain(domain) && !is_valid_wildcard(domain, covers_hostname) {
        return None;
    }

    let rest = after_end.unwrap_or(rest);
    let modifiers = if rest.is_empty() { None } else { Some(rest.strip_prefix('$')?) };

    if modifiers == Some("") {
        return None;
    }

    Some((domain, modifiers))
}

fn parse_bare_domain_rule(line: &str) -> Option<(&str, Option<&str>)> {
    let (domain, modifiers) = match line.split_once('$') {
        Some((domain, modifiers)) => {
            if modifiers.is_empty() {
                return None;
            }
            (domain, Some(modifiers))
        }
        None => (line, None),
    };

    (is_valid_dns_domain(domain) || is_valid_wildcard(domain, false)).then_some((domain, modifiers))
}

struct HostnameRule<'a> {
    full: bool,
    pattern: Cow<'a, str>,
    important: bool,
}

/// Parse a negative rule that covers whole hostnames. Rules narrowed by a path
/// or by a request-context modifier have no DNS equivalent and yield `None`.
/// Input lines are already ASCII-lowercased.
fn parse_adguard_hostname_rule(line: &str, exception: bool) -> Option<HostnameRule<'_>> {
    let (full, anchored, line) = if let Some(rest) = line.strip_prefix("||") {
        (false, true, rest)
    } else if let Some(rest) = line.strip_prefix('|') {
        // A single `|` anchors the start of the hostname, excluding subdomains.
        (true, true, rest)
    } else {
        (false, false, line)
    };
    let (domain, modifiers) = parse_domain_and_modifiers(line, anchored, exception)?;
    if !modifiers.is_none_or(|m| modifiers_are_dns_safe(m, true)) {
        return None;
    }
    let pattern = if exception && !anchored && domain.contains('*') && !domain.starts_with('*') {
        // Without an anchor the match may start inside a label.
        format!("*{domain}").into()
    } else {
        domain.into()
    };
    Some(HostnameRule { full, pattern, important: is_important(modifiers) })
}

fn is_valid_dns_domain(domain: &str) -> bool {
    let bytes = domain.as_bytes();
    if !(3..=MAX_DOMAIN_LEN).contains(&bytes.len()) {
        return false;
    }

    let mut start = 0;
    let mut all_digits_or_dots = true;
    for (i, &byte) in bytes.iter().enumerate() {
        match byte {
            b'0'..=b'9' => {}
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => all_digits_or_dots = false,
            b'-' if i > start => all_digits_or_dots = false,
            b'.' if (1..=63).contains(&(i - start)) && bytes[i - 1] != b'-' => start = i + 1,
            _ => return false,
        }
    }
    // Colons (including all forms of IPv6) were already rejected above.
    start != 0
        && (1..=63).contains(&(bytes.len() - start))
        && !bytes.ends_with(b"-")
        && !(all_digits_or_dots && bytes.len() <= 15 && domain.parse::<Ipv4Addr>().is_ok())
}

fn check_cancelled(should_stop: impl Fn() -> bool) -> Result<(), GeoError> {
    if should_stop() { Err(GeoError::Service(GeoServiceError::TaskCancelled)) } else { Ok(()) }
}

fn read_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> Result<bool, GeoError> {
    buf.clear();
    let read = reader.read_until(b'\n', buf).map_err(|error| {
        GeoError::Service(GeoServiceError::raw_dat_read_failed(format_args!(
            "adguard read failed: {error}"
        )))
    })?;
    if read == 0 {
        return Ok(false);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    Ok(true)
}

/// Parse AdGuard Home format rules into GeoSiteFileConfig domain list.
///
/// Conversion rules:
/// - `||domain^` -> Domain match (subdomain-aware)
/// - `||domain^$important` -> Domain match
/// - `|domain^` -> Full exact match
/// - resource/request-context/rewrite modifiers -> skipped
/// - `0.0.0.0 domain` / `127.0.0.1 domain` / `:: domain` / `::1 domain` -> Full exact match
/// - Bare domain lines (e.g. "example.com") -> Domain match
/// - `*` in any of these except hosts lines -> Regex match
/// - `@@...` -> removes the rules it fully covers; an exception for part of a
///   kept rule is emitted with [`landscape_common::domain::geo::GEO_SITE_EXCEPTION_ATTRIBUTE`]
/// - `$badfilter` -> removes the rule it repeats, `$important` included
/// - Rules with paths -> skipped
/// - Cosmetic/regex rules -> skipped
/// - Comments (`!`/`#`) and rules shorter than 4 chars -> skipped
pub fn parse_adguard_rules(contents: &[u8]) -> Vec<GeoSiteFileConfig> {
    parse_adguard_rules_with(contents, &|| false).unwrap_or_default()
}

pub fn parse_adguard_rules_with(
    contents: &[u8],
    should_stop: &dyn Fn() -> bool,
) -> Result<Vec<GeoSiteFileConfig>, GeoError> {
    let negative_rules = parse_adguard_negative_rules(Cursor::new(contents), should_stop)?;
    let (seen, wildcards, negative_rules) = {
        let mut stream = stream_adguard_rules(Cursor::new(contents), negative_rules, should_stop);
        loop {
            check_cancelled(should_stop)?;
            if !stream.read_candidates(None)? {
                break;
            }
        }
        (stream.seen, stream.wildcards.into_compilable_or_skip(), stream.negative_rules)
    };
    seen.into_rules_with_exceptions(&wildcards, &negative_rules, should_stop)
}

/// First pass for AdGuard input: collect only rules that can cancel positive
/// candidates (`@@` exceptions and `$badfilter` rules). This pass keeps at
/// most the negative-rule set in memory, not the full candidate list.
pub fn parse_adguard_negative_rules<R, F>(
    reader: R,
    should_stop: F,
) -> Result<AdguardNegativeRules, GeoError>
where
    R: BufRead,
    F: Fn() -> bool,
{
    let (rules, wildcard_error) = collect_negative_rules(reader, should_stop)?;
    // The flat importer applies wildcard exceptions to every hostname.
    if let Some(reason) = wildcard_error {
        return Err(GeoError::Service(GeoServiceError::raw_dat_read_failed(format_args!(
            "adguard exceptions rejected: {reason}"
        ))));
    }
    Ok(rules)
}

// Only the keyed importer can keep using the independent rules when the
// wildcard exception set fails. Input and cancellation errors remain fatal.
fn collect_negative_rules(
    mut reader: impl BufRead,
    should_stop: impl Fn() -> bool,
) -> Result<(AdguardNegativeRules, Option<String>), GeoError> {
    let mut line_bytes = Vec::new();
    // Without and with `$important`.
    let mut raw_exceptions = <[RuleSet; 2]>::default();
    let mut disabled_exceptions = <[RuleSet; 2]>::default();
    let mut disabled = <[RuleSet; 2]>::default();
    let mut legacy_exceptions = RuleSet::default();
    let mut legacy_disabled_exceptions = RuleSet::default();
    let mut raw_wildcard_exceptions = <[WildcardSet; 2]>::default();
    let mut disabled_wildcard_exceptions = <[WildcardSet; 2]>::default();
    let mut disabled_wildcards = <[WildcardSet; 2]>::default();
    loop {
        check_cancelled(&should_stop)?;
        if !read_line(&mut reader, &mut line_bytes)? {
            break;
        }
        // The vast majority of blocklist lines cannot be negative. Avoid
        // lowercasing, decoding, trimming and parsing them in this pass.
        if !line_bytes.contains(&b'$') && !line_bytes.contains(&b'@') {
            continue;
        }
        line_bytes.make_ascii_lowercase();
        let line = String::from_utf8_lossy(&line_bytes);
        let Some(line) = preprocess_adguard_line(&line) else {
            continue;
        };
        let (exception, pattern) = match line.strip_prefix("@@") {
            Some(pattern) => (true, pattern),
            None => (false, line),
        };
        let badfilter = line_contains_badfilter(pattern);
        if !exception && !badfilter {
            continue;
        }
        let Some(rule) = parse_adguard_hostname_rule(pattern, exception) else {
            continue;
        };
        let important = usize::from(rule.important);
        if rule.pattern.contains('*') {
            let wildcards = match (exception, badfilter) {
                (true, true) => &mut disabled_wildcard_exceptions,
                (true, false) => &mut raw_wildcard_exceptions,
                (false, _) => &mut disabled_wildcards,
            };
            wildcards[important].insert(rule.full, &rule.pattern);
            continue;
        }
        if exception {
            let hostname = pattern.split('$').next().unwrap_or_default();
            if !hostname.ends_with('|') || hostname.ends_with("^|") {
                let set = if badfilter {
                    &mut legacy_disabled_exceptions
                } else {
                    &mut legacy_exceptions
                };
                set.insert(rule.full, rule.pattern.as_bytes());
            }
        }
        let rules = match (exception, badfilter) {
            (true, true) => &mut disabled_exceptions,
            (true, false) => &mut raw_exceptions,
            (false, _) => &mut disabled,
        };
        rules[important].insert(rule.full, rule.pattern.as_bytes());
    }
    let mut exceptions = RuleSet::default();
    if !legacy_disabled_exceptions.is_empty() {
        let all = std::mem::take(&mut legacy_exceptions);
        legacy_exceptions.extend_without(&all, &legacy_disabled_exceptions);
    }
    for (raw, disabled) in raw_exceptions.iter().zip(&disabled_exceptions) {
        exceptions.extend_without(raw, disabled);
    }
    let mut wildcard_exceptions = WildcardSet::default();
    for (mut raw, disabled) in
        raw_wildcard_exceptions.into_iter().zip(&disabled_wildcard_exceptions)
    {
        raw.remove_all(disabled);
        wildcard_exceptions.append(raw);
    }
    let (wildcard_exceptions, wildcard_error) = match WildcardExceptions::new(wildcard_exceptions) {
        Ok(compiled) => (compiled, None),
        Err(reason) => (WildcardExceptions::default(), Some(reason)),
    };
    let rules = AdguardNegativeRules {
        legacy_exceptions,
        exceptions,
        wildcard_exceptions,
        disabled,
        disabled_wildcards,
    };
    Ok((rules, wildcard_error))
}

/// Second pass for AdGuard input. Positive rules are parsed and emitted one at
/// a time while applying the negative rules and deduplication, followed by the
/// wildcard rules and the exceptions for part of an emitted rule.
pub struct AdguardRuleStream<R, F> {
    reader: R,
    negative_rules: AdguardNegativeRules,
    seen: RuleSet,
    seen_offset: usize,
    exception_offset: usize,
    /// Collected until the end of the input, then moved to `compiled_wildcards`.
    wildcards: WildcardSet,
    compiled_wildcards: Vec<Wildcard>,
    wildcard_offset: usize,
    wildcard_exception_offset: usize,
    should_stop: F,
    line_bytes: Vec<u8>,
    eof: bool,
    finished: bool,
}

pub fn stream_adguard_rules<R, F>(
    reader: R,
    negative_rules: AdguardNegativeRules,
    should_stop: F,
) -> AdguardRuleStream<R, F>
where
    R: BufRead,
    F: Fn() -> bool,
{
    AdguardRuleStream {
        reader,
        negative_rules,
        seen: RuleSet::default(),
        seen_offset: 0,
        exception_offset: 0,
        wildcards: WildcardSet::default(),
        compiled_wildcards: Vec::new(),
        wildcard_offset: 0,
        wildcard_exception_offset: 0,
        should_stop,
        line_bytes: Vec::new(),
        eof: false,
        finished: false,
    }
}

impl<R: BufRead, F: Fn() -> bool> AdguardRuleStream<R, F> {
    // Scan a line once for both the buffered and streaming APIs. Borrow all
    // candidates from it and copy only distinct, unblocked names into `seen`.
    fn read_candidates(
        &mut self,
        mut extra: Option<&mut AdditionalRules>,
    ) -> Result<bool, GeoError> {
        if !read_line(&mut self.reader, &mut self.line_bytes)? {
            return Ok(false);
        }
        // Lowercasing a regex changes escapes such as \D into \d.
        if let Some(extra) = extra.as_deref_mut()
            && self.line_bytes.contains(&b'/')
            && let Ok(line) = std::str::from_utf8(&self.line_bytes)
            && extra.regex.read(line.trim())
        {
            return Ok(true);
        }
        self.line_bytes.make_ascii_lowercase();
        let line = String::from_utf8_lossy(&self.line_bytes);
        let negative_rules = &self.negative_rules;
        let seen = &mut self.seen;
        let split = extra.is_some();
        let consider = |target: &mut RuleSet,
                        full: bool,
                        domain: &str,
                        important: bool,
                        legacy: bool| {
            let bytes = domain.as_bytes();
            let exceptions =
                if legacy { &negative_rules.legacy_exceptions } else { &negative_rules.exceptions };
            let disabled = negative_rules.disabled[usize::from(important)].contains(full, bytes)
                || (legacy
                    && negative_rules.disabled[usize::from(!important)].contains(full, bytes));
            if disabled
                || full && exceptions.contains(true, bytes)
                || exceptions.covers_domain(bytes)
                || !split && negative_rules.wildcard_exceptions.cover(full, domain)
            {
                return;
            }
            target.insert(full, bytes);
        };
        match preprocess_adguard_line(&line).and_then(parse_candidates) {
            Some(Candidates::Hosts(domains)) => {
                for domain in domains.split_ascii_whitespace() {
                    check_cancelled(&self.should_stop)?;
                    if is_valid_dns_domain(domain) {
                        consider(seen, true, domain, false, split);
                    }
                }
            }
            Some(Candidates::Domain { full, pattern, important }) if pattern.contains('*') => {
                if !extra.is_some_and(|extra| extra.skip_wildcards)
                    && !negative_rules.disabled_wildcards[usize::from(important)]
                        .contains(full, pattern)
                    && !negative_rules.exceptions.covers_domain(parent_domain(pattern).as_bytes())
                    && !negative_rules.wildcard_exceptions.cover(full, pattern)
                {
                    self.wildcards.insert(full, pattern);
                }
            }
            Some(Candidates::Domain { full, pattern, important }) => match extra {
                Some(extra) if full => consider(&mut extra.exact, true, pattern, important, false),
                _ => consider(seen, full, pattern, important, split),
            },
            None => {}
        }
        Ok(true)
    }

    fn next_partial_exception(&mut self) -> Result<Option<GeoSiteFileConfig>, GeoError> {
        while let Some(key) = self.negative_rules.exceptions.next_key(&mut self.exception_offset) {
            check_cancelled(&self.should_stop)?;
            if self.seen.covers_domain(key.domain)
                || self.compiled_wildcards.iter().any(|wildcard| wildcard.reaches(key.domain))
            {
                return Ok(Some(key.into_exception_config()));
            }
        }
        if self.seen.is_empty() && self.compiled_wildcards.is_empty() {
            return Ok(None);
        }
        let exception =
            self.negative_rules.wildcard_exceptions.rules.get(self.wildcard_exception_offset);
        self.wildcard_exception_offset += 1;
        Ok(exception.map(Wildcard::to_exception_config))
    }

    fn next_rule(&mut self) -> Result<Option<GeoSiteFileConfig>, GeoError> {
        loop {
            check_cancelled(&self.should_stop)?;
            if let Some(key) = self.seen.next_key(&mut self.seen_offset) {
                return Ok(Some(key.into_config()));
            }
            if self.eof {
                if let Some(wildcard) = self.compiled_wildcards.get(self.wildcard_offset) {
                    self.wildcard_offset += 1;
                    return Ok(Some(wildcard.to_config()));
                }
                return self.next_partial_exception();
            }
            if !self.read_candidates(None)? {
                self.eof = true;
                self.negative_rules.disabled = Default::default();
                self.compiled_wildcards =
                    std::mem::take(&mut self.wildcards).into_compilable_or_skip();
            }
        }
    }
}

impl<R: BufRead, F: Fn() -> bool> Iterator for AdguardRuleStream<R, F> {
    type Item = Result<GeoSiteFileConfig, GeoError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let next = self.next_rule().transpose();
        self.finished = !matches!(next, Some(Ok(_)));
        next
    }
}

fn preprocess_adguard_line(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('!') || line.starts_with('#') || line.len() < 4 {
        return None;
    }
    Some(line)
}

enum Candidates<'a> {
    Domain { full: bool, pattern: &'a str, important: bool },
    Hosts(&'a str),
}

fn parse_candidates(line: &str) -> Option<Candidates<'_>> {
    if line.starts_with("@@") || line.starts_with('/') {
        return None;
    }
    if line.contains('#') && (line.contains("##") || line.contains("#@#") || line.contains("#?#")) {
        return None;
    }
    if let Some(domains) = hosts_domains(line) {
        return (!line_contains_badfilter(line)).then_some(Candidates::Hosts(domains));
    }

    // Rules for one exact URL (`|https://host|`) fit neither form: a DNS rule
    // would block every path on the host.
    let (full, (pattern, modifiers)) = if let Some(rest) = line.strip_prefix("||") {
        (false, parse_domain_and_modifiers(rest, true, false)?)
    } else if let Some(rest) = line.strip_prefix('|') {
        // Without `^` this is a prefix, not a whole hostname.
        if !rest.contains('^') {
            return None;
        }
        (true, parse_domain_and_modifiers(rest, true, false)?)
    } else {
        (false, parse_bare_domain_rule(line)?)
    };
    if let Some(modifiers) = modifiers
        && (!modifiers_are_dns_safe(modifiers, false)
            || (modifiers.contains('$') && line_contains_badfilter(line)))
    {
        return None;
    }
    Some(Candidates::Domain { full, pattern, important: is_important(modifiers) })
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        io::{self, BufReader, Cursor},
    };

    use landscape_common::domain::dns::rule::DomainMatchType;
    use landscape_common::domain::geo::{GEO_SITE_EXCEPTION_ATTRIBUTE, GeoSiteFileConfig};

    use super::{
        AdguardNegativeRules, GeoError, GeoServiceError, parse_adguard_negative_rules,
        parse_adguard_rules, stream_adguard_rules,
    };

    #[test]
    fn cancellation_ends_the_stream_even_with_pending_hosts() {
        let stop = Cell::new(false);
        let input = b":: first.example second.example\nlast.example\n";
        let mut stream =
            stream_adguard_rules(Cursor::new(input), AdguardNegativeRules::default(), || {
                stop.get()
            });
        assert_eq!(stream.next().unwrap().unwrap().value, "first.example");
        stop.set(true);
        assert!(matches!(
            stream.next(),
            Some(Err(GeoError::Service(GeoServiceError::TaskCancelled)))
        ));
        assert!(stream.next().is_none());
        stop.set(false);
        assert!(stream.next().is_none());
    }

    #[test]
    fn cancellation_ends_the_stream_during_partial_exceptions() {
        let stop = Cell::new(false);
        let input = b"||ads.example^\n@@||one.ads.example^\n@@||two.ads.example^\n";
        let negatives = parse_adguard_negative_rules(Cursor::new(input), || false).unwrap();
        let mut stream = stream_adguard_rules(Cursor::new(input), negatives, || stop.get());
        assert_eq!(stream.next().unwrap().unwrap().value, "ads.example");
        let first_exc = stream.next().unwrap().unwrap();
        assert_eq!(first_exc.value, "one.ads.example");
        assert!(first_exc.attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE));
        stop.set(true);
        assert!(matches!(
            stream.next(),
            Some(Err(GeoError::Service(GeoServiceError::TaskCancelled)))
        ));
        assert!(stream.next().is_none());
        stop.set(false);
        assert!(stream.next().is_none());
    }

    #[test]
    fn eof_and_read_errors_are_terminal() {
        struct ReadError;
        impl io::Read for ReadError {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("input failed"))
            }
        }

        let stop = Cell::new(false);
        let mut empty =
            stream_adguard_rules(io::empty(), AdguardNegativeRules::default(), || stop.get());
        assert!(empty.next().is_none());
        let mut failed = stream_adguard_rules(
            BufReader::new(ReadError),
            AdguardNegativeRules::default(),
            || stop.get(),
        );
        assert!(matches!(failed.next(), Some(Err(GeoError::Service(_)))));
        stop.set(true);
        assert!(empty.next().is_none());
        assert!(failed.next().is_none());
    }

    #[test]
    fn lossy_input_and_unicode_whitespace_across_small_reads() {
        let input = b"\xc2\xa0@@||Blocked.TEST^\r\n\
                      blocked.test\n\
                      \xe3\x80\x80||MIXED.test^$rEaSon=\xff\xe3\x80\x80\r\n\
                      0.0.0.0 one.test \xff.invalid two.TEST # \xff\n\
                      \xff.bad\nlast.test";
        let reader = || BufReader::with_capacity(1, Cursor::new(input));
        let negatives = parse_adguard_negative_rules(reader(), || false).unwrap();
        assert_eq!(negatives.exceptions.len(), 1);
        assert!(negatives.exceptions.contains(false, b"blocked.test"));
        let actual: Vec<_> = stream_adguard_rules(reader(), negatives, || false)
            .map(|rule| rule.unwrap().value)
            .collect();
        assert_eq!(actual, ["mixed.test", "one.test", "two.test", "last.test"]);
    }

    #[test]
    fn modifiers_preserve_empty_parts_and_last_dollar_semantics() {
        let input = b"||one.test^$~ImPorTant,NoOp,REASON=Mixed\n\
                      two.test$important,\n\
                      three.test$noop,=x\n\
                      four.test$reason=x$BaDfIlTeR\n\
                      four.test\n\
                      five.test$badfilter,\n\
                      five.test\n\
                      six.test$reason=x$noop\n\
                      seven.test$third-party,~bAdFiLtEr\n\
                      seven.test\n";
        let negatives = parse_adguard_negative_rules(Cursor::new(input), || false).unwrap();
        assert_eq!(negatives.disabled[0].len(), 1);
        assert!(negatives.disabled[0].contains(false, b"four.test"));
        let actual: Vec<_> =
            parse_adguard_rules(input).into_iter().map(|rule| rule.value).collect();
        assert_eq!(actual, ["one.test", "five.test", "six.test", "seven.test"]);
    }

    #[test]
    fn dns_label_length_and_address_boundaries() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "x".repeat(61));
        assert!(super::is_valid_dns_domain(&longest));
        assert!(!super::is_valid_dns_domain(&format!("{longest}x")));
        assert!(!super::is_valid_dns_domain(&format!("x{label}.com")));
        assert!(!super::is_valid_dns_domain(&format!("com.{label}x")));
        assert!(!super::is_valid_dns_domain("255.255.255.255"));
        assert!(!super::is_valid_dns_domain("::ffff:192.0.2.1"));
        assert!(super::is_valid_dns_domain("0255.255.255.255"));
    }

    #[test]
    fn hosts_and_bare_domains_keep_order_across_pages_and_table_growth() {
        use std::fmt::Write;

        let mut input = String::from("::");
        // The 14-byte names plus their headers fill the first page exactly.
        // Then vary the lengths to exercise a page with a short tail.
        let names: Vec<_> =
            (0..5_000)
                .map(|i| {
                    if i < 2_048 {
                        format!("host{i:05}.test")
                    } else {
                        format!("sub{i}.example.org")
                    }
                })
                .collect();
        for name in &names {
            write!(input, " {name}").unwrap();
        }
        input.push('\n');
        for name in &names {
            writeln!(input, "0.0.0.0 {name}\n{name}\n||{name}^").unwrap();
        }
        // Also exercise partial exceptions across pages and deduplication.
        for i in 0..200 {
            writeln!(input, "@@||ok.host{i:05}.test^").unwrap();
            writeln!(input, "@@||ok.host{i:05}.test^").unwrap();
        }

        let buffered = parse_adguard_rules(input.as_bytes());
        assert_eq!(buffered.len(), names.len() * 2 + 200);
        let negatives =
            parse_adguard_negative_rules(Cursor::new(input.as_bytes()), || false).unwrap();
        let mut stream = stream_adguard_rules(Cursor::new(input.as_bytes()), negatives, || false);
        for (i, rule) in buffered.iter().enumerate() {
            if i < names.len() {
                assert_eq!(rule.match_type, DomainMatchType::Full);
                assert_eq!(rule.value, names[i]);
                assert!(rule.attributes.is_empty());
            } else if i < names.len() * 2 {
                assert_eq!(rule.match_type, DomainMatchType::Domain);
                assert_eq!(rule.value, names[i - names.len()]);
                assert!(rule.attributes.is_empty());
            } else {
                let exc_idx = i - names.len() * 2;
                assert_eq!(rule.match_type, DomainMatchType::Domain);
                assert_eq!(rule.value, format!("ok.host{exc_idx:05}.test"));
                assert!(rule.attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE));
            }
            let streamed = stream.next().unwrap().unwrap();
            assert_eq!(streamed.match_type, rule.match_type);
            assert_eq!(streamed.value, rule.value);
            assert_eq!(streamed.attributes, rule.attributes);
        }
        assert!(stream.next().is_none());
    }

    #[test]
    fn parse_adguard_basic_domain_rules() {
        let input = b"||ads.example.com^
||tracker.com^
||doubleclick.net^
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 3);
        assert_eq!(result[0].match_type, DomainMatchType::Domain);
        assert_eq!(result[0].value, "ads.example.com");
        assert_eq!(result[1].match_type, DomainMatchType::Domain);
        assert_eq!(result[1].value, "tracker.com");
        assert_eq!(result[2].match_type, DomainMatchType::Domain);
        assert_eq!(result[2].value, "doubleclick.net");
    }

    #[test]
    fn parse_adguard_skips_comments_and_short_rules() {
        let input = b"! This is a comment
# Another comment
a
||valid.com^
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].value, "valid.com");
    }

    #[test]
    fn parse_adguard_skips_exception_rules() {
        let input = b"||ads.example.com^
@@||whitelist.com^
||tracker.com^
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].value, "ads.example.com");
        assert_eq!(result[1].value, "tracker.com");
    }

    fn parse(input: &str) -> (Vec<String>, Vec<String>) {
        let (exceptions, blocks): (Vec<_>, Vec<_>) = parse_adguard_rules(input.as_bytes())
            .into_iter()
            .partition(|rule| rule.attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE));
        let names = |rules: Vec<GeoSiteFileConfig>| {
            rules.into_iter().map(|rule| format!("{:?}:{}", rule.match_type, rule.value)).collect()
        };
        (names(blocks), names(exceptions))
    }

    #[test]
    fn exceptions_only_unblock_the_names_they_cover() {
        for (input, blocks, exceptions) in [
            // Part of a blocked domain.
            ("||ads.com^\n@@||good.ads.com^", vec!["Domain:ads.com"], vec!["Domain:good.ads.com"]),
            (
                "@@|ads.com^|\n||ads.com^\n0.0.0.0 ads.com",
                vec!["Domain:ads.com"],
                vec!["Full:ads.com"],
            ),
            // The whole rule, with or without an end anchor.
            ("||a.ads.com^\n0.0.0.0 b.ads.com\n@@||ads.com^|", vec![], vec![]),
            ("||ads.com^$important\n@@||ads.com^$important", vec![], vec![]),
            ("||ads.com^|\n@@other.com", vec!["Domain:ads.com"], vec![]),
            // Exceptions that depend on more than the name.
            (
                "||ads.com^\n@@||ads.com/player.js\n@@||ads.com^$domain=site.com\n@@||ads.com^$document",
                vec!["Domain:ads.com"],
                vec![],
            ),
        ] {
            let (actual_blocks, actual_exceptions) = parse(input);
            assert_eq!(actual_blocks, blocks, "{input}");
            assert_eq!(actual_exceptions, exceptions, "{input}");
        }
    }

    #[test]
    fn underscores_are_kept_in_every_rule_form() {
        let (blocks, exceptions) = parse(
            "||dl_dir.example.com^\n||_sips._tcp.example.com^\nbare_1.example.com\n\
             0.0.0.0 host_1.example.com\n@@||ok_1.dl_dir.example.com^",
        );
        assert_eq!(
            blocks,
            [
                "Domain:dl_dir.example.com",
                "Domain:_sips._tcp.example.com",
                "Domain:bare_1.example.com",
                "Full:host_1.example.com"
            ]
        );
        assert_eq!(exceptions, ["Domain:ok_1.dl_dir.example.com"]);
    }

    #[test]
    fn exception_only_lists_yield_nothing() {
        assert_eq!(parse("@@||a.com^\n@@|b.com^|"), (vec![], vec![]));
    }

    #[test]
    fn badfilter_only_disables_the_rule_it_repeats() {
        let (blocks, exceptions) = parse(
            "||ads.com^\n||x.ads.com^\n||x.ads.com^$badfilter\n\
             @@||good.ads.com^\n@@||y.ads.com^\n@@||good.ads.com^$badfilter\n\
             ||ads.com^$third-party,badfilter",
        );
        assert_eq!(blocks, ["Domain:ads.com"]);
        assert_eq!(exceptions, ["Domain:y.ads.com"]);
    }

    #[test]
    fn parse_adguard_skips_context_dependent_modifiers() {
        let input = b"||tracker.com^$third-party
||analytics.com^$domain=site.com
||ads.com^$3p
||evil.com^$denyallow=good.com
||beacon.com^$to=example.com
||not-third-party.com^$~third-party
||not-domain.com^$~domain=site.com
||image-only.com^$image
||method-only.com^$method=get
||header-only.com^$header=set-cookie
||app-only.com^$app=org.example.app
||rewrite.com^$dnsrewrite=NOERROR;A;192.0.2.1
||safe.com^$important
||ok.com^$document
bare-safe.com$important
bare-image.com$image
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].value, "safe.com");
        assert_eq!(result[1].value, "bare-safe.com");
    }

    #[test]
    fn parse_adguard_hosts_format_to_full_match() {
        let input = b"0.0.0.0 blocked.com
127.0.0.1 malware.com
:: ipv6-tracker.com
::1 loopback-v6.com
0.0.0.0 first.com second.com # inline comment
1.2.3.4 not-a-block-entry.com
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 6);
        for item in &result {
            assert_eq!(item.match_type, DomainMatchType::Full);
        }
        assert_eq!(result[0].value, "blocked.com");
        assert_eq!(result[1].value, "malware.com");
        assert_eq!(result[2].value, "ipv6-tracker.com");
        assert_eq!(result[3].value, "loopback-v6.com");
        assert_eq!(result[4].value, "first.com");
        assert_eq!(result[5].value, "second.com");
    }

    #[test]
    fn parse_adguard_skips_full_url_rule_to_avoid_path_broadening() {
        let input = b"|https://exact.example.com|
|http://another.example.com|
|https://example.com/path|
|https://example.com?query=1|
|https://example.com:8443|
";
        let result = parse_adguard_rules(input);
        assert!(result.is_empty());
    }

    #[test]
    fn parse_adguard_skips_rules_with_path() {
        let input = b"||example.com/ads/banner^
||example.com^
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].value, "example.com");
    }

    #[test]
    fn parse_adguard_skips_cosmetic_and_regex_rules() {
        let input = b"example.com##.ad-banner
example.com#@#.whitelisted
/example\\.com\\/ads\\/
||real-domain.com^
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].value, "real-domain.com");
    }

    #[test]
    fn parse_adguard_case_normalization() {
        let input = b"||Example.COM^
0.0.0.0 BLOCKED.COM
BARE.EXAMPLE.Com
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 3);
        for item in &result {
            assert_eq!(item.value, item.value.to_lowercase());
        }
    }

    #[test]
    fn parse_adguard_deduplicates_same_match_type_and_domain() {
        let input = b"||example.com^
||Example.COM^
0.0.0.0 exact.example.com
|https://exact.example.com|
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].match_type, DomainMatchType::Domain);
        assert_eq!(result[0].value, "example.com");
        assert_eq!(result[1].match_type, DomainMatchType::Full);
        assert_eq!(result[1].value, "exact.example.com");
    }

    #[test]
    fn parse_adguard_complex_real_world_ruleset() {
        let input = b"! Title: AdGuard DNS filter
! Homepage: https://github.com/AdguardTeam
# License: https://github.com/AdguardTeam/AdguardSDNSFilter/blob/master/LICENSE

||ad.doubleclick.net^
||pagead2.googlesyndication.com^$third-party
||adservice.google.com^
@@||googleadservices.com^$document
0.0.0.0 telemetry.example.org
||malware.example.com^$important
/example\\.com\\/popup/\\
example.com##.ad-container
||cdn.example.com/banners^
|https://tracking.pixel.io|
||safe-analytics.net^$domain=trusted.com
||simple-tracker.io^
! End of filter
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        // Should include:
        assert!(domains.contains(&"ad.doubleclick.net"));
        assert!(domains.contains(&"adservice.google.com"));
        assert!(domains.contains(&"malware.example.com"));
        assert!(domains.contains(&"simple-tracker.io"));

        // telemetry.example.org is hosts format -> Full match
        let telemetry = result.iter().find(|d| d.value == "telemetry.example.org").unwrap();
        assert_eq!(telemetry.match_type, DomainMatchType::Full);

        // Should NOT include:
        assert!(!domains.contains(&"pagead2.googlesyndication.com")); // $third-party
        assert!(!domains.contains(&"googleadservices.com")); // @@ exception
        assert!(!domains.contains(&"cdn.example.com")); // has path
        assert!(!domains.contains(&"tracking.pixel.io")); // exact URL rule
        assert!(!domains.contains(&"safe-analytics.net")); // $domain=
    }

    #[test]
    fn parse_adguard_bare_domain_lines() {
        let input = b"example.com
ads.tracker.com
cdn.example.org
xn--fiqs8s.example
invalid
example.com/path
example.com$third-party
0.0.0.0
127.0.0.1
192.168.1.1
::1
fe80::1
user@domain.com
.example.com
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        // Should include bare domains
        assert!(domains.contains(&"example.com"));
        assert!(domains.contains(&"ads.tracker.com"));
        assert!(domains.contains(&"cdn.example.org"));
        assert!(domains.contains(&"xn--fiqs8s.example"));
        assert_eq!(result.len(), 4);

        // All should be Domain match type
        for item in &result {
            assert_eq!(item.match_type, DomainMatchType::Domain);
        }

        // Should NOT include:
        assert!(!domains.contains(&"invalid")); // no dot
        assert!(!domains.contains(&"example.com/path")); // has path
        assert!(!domains.contains(&"example.com$third-party")); // has modifier
        assert!(!domains.contains(&"0.0.0.0")); // bare IPv4
        assert!(!domains.contains(&"127.0.0.1")); // bare IPv4
        assert!(!domains.contains(&"192.168.1.1")); // bare IPv4
        assert!(!domains.contains(&"::1")); // bare IPv6
        assert!(!domains.contains(&"fe80::1")); // bare IPv6
        assert!(!domains.contains(&"user@domain.com")); // email
        assert!(!domains.contains(&".example.com")); // leading dot
    }

    #[test]
    fn parse_adguard_rejects_invalid_bare_domain_syntax() {
        let input = b"example.com^
|example.com
example..com
-example.com
example-.com
example.com.
example.com|$important
valid-example.com
sub.valid-example.com
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        assert_eq!(domains, vec!["valid-example.com", "sub.valid-example.com"]);
        assert!(!domains.contains(&"example.com^"));
        assert!(!domains.contains(&"|example.com"));
        assert!(!domains.contains(&"example..com"));
        assert!(!domains.contains(&"-example.com"));
        assert!(!domains.contains(&"example-.com"));
        assert!(!domains.contains(&"example.com."));
        assert!(!domains.contains(&"example.com|$important"));
    }

    #[test]
    fn parse_adguard_rejects_invalid_domain_rule_syntax() {
        let input = b"||example..com^
||-example.com^
||example-.com^
||example.com^foo
||example.com:443^
||valid.example.com^$important
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        assert_eq!(domains, vec!["valid.example.com"]);
    }

    #[test]
    fn wildcards_become_regexes_only_when_they_describe_hostnames() {
        let (blocks, exceptions) = parse(
            "||valid.wo.com.cn^\n||*serror*.wo.com.cn^\n||Ads*.example.com^$important\n\
             ||ads*.example.com^|\n||matomo.*.vn^\n||api*.cn^\n||tracker*\n||cdn*.example.com\n\
             *.bare.example.com\nlog*-x.bare.example.com\n\
             ! File names, paths, addresses, match-all and request rules.\n\
             *.zip\nbanner*\n||cdn*.js\n||example.com*banner\n||example.com/ads*^\n||*^\n||*.*^\n\
             ||192.168.*^\n||ads.*.^\n||a..b*^\n||img*.example.com^$image\n0.0.0.0 h*.example.com",
        );
        assert_eq!(
            blocks,
            [
                r"Domain:valid.wo.com.cn",
                r"Regex:\.bare\.example\.com$",
                r"Regex:serror[a-z0-9_.-]*\.wo\.com\.cn$",
                r"Regex:(^|\.)ads[a-z0-9_.-]*\.example\.com$",
                r"Regex:(^|\.)api[a-z0-9_.-]*\.cn$",
                r"Regex:(^|\.)cdn[a-z0-9_.-]*\.example\.com$",
                r"Regex:(^|\.)log[a-z0-9_.-]*-x\.bare\.example\.com$",
                r"Regex:(^|\.)matomo\.[a-z0-9_.-]*\.vn$",
                r"Regex:(^|\.)tracker[a-z0-9_.-]*$",
            ]
        );
        assert!(exceptions.is_empty());
    }

    #[test]
    fn wildcards_and_exceptions_apply_to_each_other() {
        for (input, blocks, exceptions) in [
            // A wildcard exception for part of a plain rule.
            (
                "||ads.com^\n@@||static-v*.ads.com^|",
                vec!["Domain:ads.com"],
                vec![r"Regex:(^|\.)static-v[a-z0-9_.-]*\.ads\.com$"],
            ),
            (
                "||ads.com^\n@@|cdn*.ads.com^",
                vec!["Domain:ads.com"],
                vec![r"Regex:^cdn[a-z0-9_.-]*\.ads\.com$"],
            ),
            // Plain exceptions within reach of a wildcard, and one out of reach.
            (
                "||ads*.x.com^\n@@||ads1.x.com^\n@@||good.ads2.x.com^\n@@||ads.y.com^\n@@|x.com^",
                vec![r"Regex:(^|\.)ads[a-z0-9_.-]*\.x\.com$"],
                vec!["Domain:ads1.x.com", "Domain:good.ads2.x.com", "Full:x.com"],
            ),
            (
                "||matomo.*^\n@@||matomo.org^",
                vec![r"Regex:(^|\.)matomo\.[a-z0-9_.-]*$"],
                vec!["Domain:matomo.org"],
            ),
            // `*x.com` also matches `myx.com`, which the exception leaves blocked.
            (
                "||a*x.com^\n@@||x.com^",
                vec![r"Regex:(^|\.)a[a-z0-9_.-]*x\.com$"],
                vec!["Domain:x.com"],
            ),
            // The whole wildcard.
            ("||ads*.x.com^\n@@||x.com^", vec![], vec![]),
            ("||ads*.x.com^\n||ads*.x.com^$badfilter", vec![], vec![]),
            ("||x.com^\n@@||a*.x.com^\n@@||a*.x.com^$badfilter", vec!["Domain:x.com"], vec![]),
            // A wildcard exception for whole rules, plain or not.
            ("||ads*.x.com^\n@@||ads*.x.com^", vec![], vec![]),
            ("||ads1*.x.com^\n|ads2.x.com^\n||a.ads3.x.com^\n@@||ads*.x.com^", vec![], vec![]),
            // Anchored, it leaves the subdomains blocked unless it starts with `*`.
            (
                "|ads*.x.com^\n||ads*.x.com^\n||ads1.x.com^\n0.0.0.0 ads1.x.com\n@@|ads*.x.com^",
                vec!["Domain:ads1.x.com", r"Regex:(^|\.)ads[a-z0-9_.-]*\.x\.com$"],
                vec![r"Regex:^ads[a-z0-9_.-]*\.x\.com$"],
            ),
            ("||ads*.x.com^\n||ads1.x.com^\n@@|*.x.com^", vec![], vec![]),
            // A narrower exception does not cover the rule.
            (
                "||ads*.x.com^\n@@||ads-*.x.com^",
                vec![r"Regex:(^|\.)ads[a-z0-9_.-]*\.x\.com$"],
                vec![r"Regex:(^|\.)ads-[a-z0-9_.-]*\.x\.com$"],
            ),
            // Without `||` it also applies inside a label.
            (
                "||x.com^\n@@ads*.x.com^",
                vec!["Domain:x.com"],
                vec![r"Regex:ads[a-z0-9_.-]*\.x\.com$"],
            ),
            // An end anchor without `^`.
            (
                "||x.com^\n@@||ok*.x.com|\n@@||ok.x.com|$important\n@@||path.x.com|/a",
                vec!["Domain:x.com"],
                vec!["Domain:ok.x.com", r"Regex:(^|\.)ok[a-z0-9_.-]*\.x\.com$"],
            ),
            // Nothing to except from.
            ("@@||ads*.x.com^", vec![], vec![]),
        ] {
            let (actual_blocks, actual_exceptions) = parse(input);
            assert_eq!(actual_blocks, blocks, "{input}");
            assert_eq!(actual_exceptions, exceptions, "{input}");
        }
    }

    #[test]
    fn single_anchor_blocks_only_the_exact_hostname() {
        let (blocks, exceptions) = parse(
            "|a.example.com^|\n|b.example.com^$important\n|c.blue.*.com^|\n\
             |off.example.com^\n|off.example.com^$badfilter\n\
             |piwik.\n|d.example.com\n|e.example.com|\n|f*.example.com\n\
             |https://g.example.com^\n|h.example.com/ads^\n|i.example.com^$image",
        );
        assert_eq!(
            blocks,
            [r"Full:a.example.com", r"Full:b.example.com", r"Regex:^c\.blue\.[a-z0-9_.-]*\.com$",]
        );
        assert!(exceptions.is_empty());
    }

    #[test]
    fn badfilter_only_disables_rules_with_the_same_importance() {
        for (rule, block, exception) in [
            ("ads*.x.com^", r"Regex:(^|\.)ads[a-z0-9_.-]*\.x\.com$", "||x.com^"),
            ("ads.x.com^", "Domain:ads.x.com", "||x.com^"),
        ] {
            for (modifiers, badfilter, disabled) in [
                ("", "$badfilter", true),
                ("$important", "$badfilter", false),
                ("", "$important,badfilter", false),
                ("$important", "$badfilter,important", true),
            ] {
                let input = format!("||{rule}{modifiers}\n||{rule}{badfilter}");
                assert_eq!(parse(&input).0.is_empty(), disabled, "{input}");

                let input = format!("{exception}\n@@||{rule}{modifiers}\n@@||{rule}{badfilter}");
                let expected = if disabled { vec![] } else { vec![block] };
                assert_eq!(parse(&input).1, expected, "{input}");
            }
        }
    }

    #[test]
    fn too_many_wildcards_leave_the_plain_rules() {
        use std::fmt::Write;

        // Over the count limit, and within it but too large to compile.
        for (count, filler) in [(10_001, "*"), (5_000, "*a*b*c*d*e*f*g*h*i*j*k*l*m*n*o*p*")] {
            let mut input = String::from("||plain.example.com^\n@@||ok.plain.example.com^\n");
            for i in 0..count {
                writeln!(input, "||ads{i}{filler}.example.org^").unwrap();
            }
            let (blocks, exceptions) = parse(&input);
            assert_eq!(blocks, ["Domain:plain.example.com"]);
            assert_eq!(exceptions, ["Domain:ok.plain.example.com"]);
        }
    }

    #[test]
    fn too_many_wildcard_exceptions_fail_the_import() {
        use std::fmt::Write;

        for (count, filler) in [(10_001, "*"), (5_000, "*a*b*c*d*e*f*g*h*i*j*k*l*m*n*o*p*")] {
            let mut input = String::from("||example.org^\n");
            for i in 0..count {
                writeln!(input, "@@||ads{i}{filler}.example.org^").unwrap();
            }
            assert!(matches!(
                parse_adguard_negative_rules(Cursor::new(&input), || false),
                Err(GeoError::Service(GeoServiceError::RawDatReadFailed))
            ));
        }
    }

    #[test]
    fn parse_adguard_ignores_exceptions_for_paths_and_requests() {
        let input = b"||example.com^
@@||ads.example.com^
||safe.com^
0.0.0.0 exact.example.com
@@|https://exact.example.com/path
||parent.test^
@@||parent.test^$document
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        // The exception for `ads.example.com` comes last, marked as such.
        assert_eq!(
            domains,
            vec!["example.com", "safe.com", "exact.example.com", "parent.test", "ads.example.com"]
        );
        assert!(result[4].attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE));
    }

    #[test]
    fn parse_adguard_badfilter_needs_the_same_modifiers() {
        let input = b"||bad.example.com^
||bad.example.com^$badfilter
||also-bad.example.com^
||also-bad.example.com^$image,badfilter
||ok.example.com^
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        assert_eq!(domains, vec!["also-bad.example.com", "ok.example.com"]);
    }

    #[test]
    fn parse_adguard_skips_unparseable_exception_rules() {
        let input = b"||example.com^
@@/example\\.com/
||other.example.com^
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        // Unparseable exceptions (regex, etc.) are skipped silently;
        // they no longer drop everything.
        assert_eq!(domains, vec!["example.com", "other.example.com"]);
    }

    #[test]
    fn parse_adguard_bare_domain_dedup_with_other_formats() {
        let input = b"||example.com^
0.0.0.0 example.com
example.com
|https://full.example.com|
full.example.com
";
        let result = parse_adguard_rules(input);

        // example.com appears as both Domain(||example.com^) and Full(0.0.0.0 example.com),
        // bare "example.com" de-duplicates with the Domain one.
        // Total: Domain("example.com"), Full("example.com"), Domain("full.example.com")
        assert_eq!(result.len(), 3);

        let domain_items: Vec<_> = result.iter().filter(|d| d.value == "example.com").collect();
        assert_eq!(domain_items.len(), 2);
        assert!(domain_items.iter().any(|d| d.match_type == DomainMatchType::Domain));
        assert!(domain_items.iter().any(|d| d.match_type == DomainMatchType::Full));

        let full_items: Vec<_> = result.iter().filter(|d| d.value == "full.example.com").collect();
        assert_eq!(full_items.len(), 1);
        assert!(full_items.iter().any(|d| d.match_type == DomainMatchType::Domain));
    }

    #[test]
    fn streaming_rules_match_buffered_parser_semantics() {
        let input = b"||ads.example.com^
0.0.0.0 blocked.example tracker.example # hosts
@@||allowed.example^
@@||sub.ads.example.com^
bare.example.com
bare.example.com
||w*.example.net^
@@||www.example.net^
@@||s*.ads.example.com^
! comment
";
        let expected = parse_adguard_rules(input);
        let negatives = parse_adguard_negative_rules(Cursor::new(input), || false).unwrap();
        let actual: Vec<_> = stream_adguard_rules(Cursor::new(input), negatives, || false)
            .collect::<Result<_, _>>()
            .unwrap();
        let actual = actual
            .into_iter()
            .map(|rule| (rule.match_type, rule.value, rule.attributes))
            .collect::<Vec<_>>();
        let expected = expected
            .into_iter()
            .map(|rule| (rule.match_type, rule.value, rule.attributes))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }
}
