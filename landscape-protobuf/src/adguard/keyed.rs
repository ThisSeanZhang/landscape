//! Stream the original key while scanning the list. The other keys are
//! emitted consecutively, so the snapshot writer only needs one open key.
use std::collections::HashSet;
use std::io::{BufRead, Seek};

use landscape_common::domain::geo::{
    ADGUARD_SHARED_EXCEPTION, AdguardKey, GEO_SITE_EXCEPTION_ATTRIBUTE, GeoServiceError,
};
use regex::RegexSet;

use super::{
    DomainMatchType, GeoError, GeoSiteFileConfig, RuleSet, check_cancelled, collect_negative_rules,
    regex_rules::RegexRules, stream_adguard_rules, wildcard::matchable_wildcards,
};

#[derive(Default)]
pub(super) struct AdditionalRules {
    pub exact: RuleSet,
    pub regex: RegexRules,
    pub skip_wildcards: bool,
}

fn pattern(value: String) -> GeoSiteFileConfig {
    GeoSiteFileConfig {
        match_type: DomainMatchType::Regex,
        value,
        attributes: HashSet::new(),
    }
}

fn shared_exception(mut rule: GeoSiteFileConfig) -> GeoSiteFileConfig {
    rule.attributes.insert(GEO_SITE_EXCEPTION_ATTRIBUTE.to_owned());
    rule.attributes.insert(ADGUARD_SHARED_EXCEPTION.to_owned());
    rule
}

/// Returns only the keys that could not be safely replaced. An empty result
/// for a successfully parsed key means it should disappear on refresh.
pub fn stream_adguard_keys(
    reader: impl BufRead + Seek,
    stop: impl Fn() -> bool,
    emit: impl FnMut(AdguardKey, GeoSiteFileConfig) -> Result<(), GeoError>,
) -> Result<Vec<AdguardKey>, GeoError> {
    stream_adguard_keys_with_fallback(reader, stop, usize::MAX, emit, |_, _| Ok(()))
}

type EmitRule<'a> = dyn FnMut(AdguardKey, GeoSiteFileConfig) -> Result<(), GeoError> + 'a;

/// Restore failed groups before deciding which new exception-only companions
/// to emit. The callback streams complete previous keys, if available.
/// Only suffixes fitting the remaining space in the snapshot key are exported.
pub fn stream_adguard_keys_with_fallback(
    mut reader: impl BufRead + Seek,
    stop: impl Fn() -> bool,
    max_suffix_bytes: usize,
    mut emit: impl FnMut(AdguardKey, GeoSiteFileConfig) -> Result<(), GeoError>,
    restore: impl FnOnce(&[AdguardKey], &mut EmitRule<'_>) -> Result<(), GeoError>,
) -> Result<Vec<AdguardKey>, GeoError> {
    let (negatives, wildcard_error) = collect_negative_rules(&mut reader, &stop)?;
    reader.rewind().map_err(|error| {
        GeoError::Service(GeoServiceError::raw_dat_read_failed(format_args!(
            "rewind AdGuard source: {error}"
        )))
    })?;
    let mut stream = stream_adguard_rules(reader, negatives, &stop);
    let mut extra = AdditionalRules {
        skip_wildcards: wildcard_error.is_some(),
        ..Default::default()
    };
    let mut offset = 0;
    loop {
        check_cancelled(&stop)?;
        if !stream.read_candidates(Some(&mut extra))? {
            break;
        }
        while let Some(rule) = stream.seen.next_key(&mut offset) {
            check_cancelled(&stop)?;
            emit(AdguardKey::Base, rule.into_config())?;
        }
    }

    let negatives = stream.negative_rules;
    let has_base = !stream.seen.is_empty();
    for rule in negatives.legacy_exceptions.iter() {
        check_cancelled(&stop)?;
        if stream.seen.covers_domain(rule.domain) {
            emit(AdguardKey::Base, rule.into_exception_config())?;
        }
    }
    drop(stream.seen);
    let mut oversized = Vec::new();
    let fits = |part: AdguardKey| part.suffix().len() <= max_suffix_bytes;
    let mut export = |part, has_rules: bool| {
        if has_rules && !fits(part) {
            oversized.push(part);
            return false;
        }
        has_rules
    };
    let has_exact = export(AdguardKey::Exact, !extra.exact.is_empty());
    if has_exact {
        for rule in extra.exact.iter() {
            check_cancelled(&stop)?;
            emit(AdguardKey::Exact, rule.into_config())?;
        }
    }
    drop(extra.exact);

    // A failed set must not emit even a partial key. Only a successful
    // refresh with no rules should delete the previous snapshot entry.
    let wildcard_exceptions = match wildcard_error {
        Some(reason) => {
            tracing::warn!(%reason, "cannot refresh AdGuard wildcard exceptions");
            None
        }
        None => matchable_wildcards(&negatives.wildcard_exceptions.rules, None, &stop)?,
    };
    let compiled = stream.wildcards.into_compilable();
    let wildcards = match (&compiled, &wildcard_exceptions) {
        (Ok(rules), Some(exceptions)) => matchable_wildcards(
            rules,
            Some((&negatives.exceptions, &negatives.wildcard_exceptions)),
            &stop,
        )?
        .map(|blocks| (blocks, exceptions)),
        (Err(reason), _) => {
            tracing::warn!(%reason, "cannot refresh AdGuard wildcard key");
            None
        }
        _ => None,
    };
    let regex = extra.regex.compile(&negatives.exceptions, &stop)?;
    let regexes = regex.blocks.zip(regex.exceptions.as_ref());
    // -ALLOW has a separate budget for the two kinds of pattern exceptions.
    let allow = wildcard_exceptions.as_ref().zip(regex.exceptions.as_ref()).filter(|(w, r)| {
        w.is_empty()
            || r.is_empty()
            || RegexSet::new(w.iter().map(|rule| rule.to_config().value).chain(r.iter().cloned()))
                .is_ok()
    });

    let mut preserve = Vec::new();
    if wildcards.is_none() {
        preserve.push(AdguardKey::Wildcard);
    }
    if regexes.is_none() {
        preserve.push(AdguardKey::Regex);
    }
    if allow.is_none() {
        tracing::warn!("cannot refresh AdGuard allow key with incomplete exceptions");
        preserve.push(AdguardKey::Allow);
    }

    let mut has_blocks = has_base
        || has_exact
        || (fits(AdguardKey::Wildcard)
            && wildcards.as_ref().is_some_and(|(rules, _)| !rules.is_empty()))
        || (fits(AdguardKey::Regex)
            && regexes.as_ref().is_some_and(|(rules, _)| !rules.is_empty()));
    if !preserve.is_empty() {
        restore(&preserve, &mut |part, rule| {
            check_cancelled(&stop)?;
            has_blocks |= part != AdguardKey::Allow
                && !rule.attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE);
            emit(part, rule)
        })?;
    }

    if let Some((blocks, exceptions)) = wildcards
        && export(
            AdguardKey::Wildcard,
            !blocks.is_empty() || (has_blocks && !exceptions.is_empty()),
        )
    {
        for wildcard in &blocks {
            check_cancelled(&stop)?;
            emit(AdguardKey::Wildcard, wildcard.to_config())?;
        }
        if !blocks.is_empty() {
            for rule in negatives.exceptions.iter() {
                check_cancelled(&stop)?;
                if blocks.iter().any(|w| w.reaches(rule.domain)) {
                    emit(AdguardKey::Wildcard, rule.into_exception_config())?;
                }
            }
        }
        if has_blocks {
            for wildcard in exceptions {
                check_cancelled(&stop)?;
                emit(AdguardKey::Wildcard, shared_exception(wildcard.to_config()))?;
            }
        }
    }

    if let Some((blocks, exceptions)) = regexes
        && export(AdguardKey::Regex, !blocks.is_empty() || (has_blocks && !exceptions.is_empty()))
    {
        if !blocks.is_empty() {
            for value in blocks {
                check_cancelled(&stop)?;
                emit(AdguardKey::Regex, pattern(value))?;
            }
            // A regex can overlap any literal suffix or exact name.
            for rule in negatives.exceptions.iter() {
                check_cancelled(&stop)?;
                emit(AdguardKey::Regex, rule.into_exception_config())?;
            }
        }
        if has_blocks {
            for value in exceptions {
                check_cancelled(&stop)?;
                emit(AdguardKey::Regex, shared_exception(pattern(value.clone())))?;
            }
        }
    }

    if let Some((wildcards, regexes)) = allow
        && export(
            AdguardKey::Allow,
            !negatives.exceptions.is_empty() || !wildcards.is_empty() || !regexes.is_empty(),
        )
    {
        for rule in negatives.exceptions.iter() {
            check_cancelled(&stop)?;
            emit(AdguardKey::Allow, rule.into_config())?;
        }
        for wildcard in wildcards {
            check_cancelled(&stop)?;
            emit(AdguardKey::Allow, wildcard.to_config())?;
        }
        for value in regexes {
            check_cancelled(&stop)?;
            emit(AdguardKey::Allow, pattern(value.clone()))?;
        }
    }
    preserve.extend(oversized);
    Ok(preserve)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, io::Cursor};

    use super::*;

    fn parse(input: &str) -> BTreeMap<&'static str, Vec<GeoSiteFileConfig>> {
        let mut keys = BTreeMap::<_, Vec<_>>::new();
        let failed = stream_adguard_keys(
            Cursor::new(input),
            || false,
            |part, rule| {
                keys.entry(part.suffix()).or_default().push(rule);
                Ok(())
            },
        )
        .unwrap();
        assert!(failed.is_empty());
        keys
    }

    #[test]
    fn partition_by_input_syntax_before_deduplication() {
        let keys = parse(
            "||ads.test^\n0.0.0.0 host.test\n|host.test^|\n|host.test^\n\
                          |cdn*.ads.test^\n@@||good.ads.test^\n@@|host2.test^\n\
                          /pcdn.*Video\\.COM/\n/pcdn.*Video\\.COM$/",
        );
        assert_eq!(keys.len(), 5);
        let base = &keys[""];
        assert_eq!(base.len(), 3);
        assert_eq!(base[0].match_type, DomainMatchType::Domain);
        assert_eq!(base[1].match_type, DomainMatchType::Full);
        assert_eq!(base[1].value, "host.test");
        assert_eq!(base[2].value, "good.ads.test");
        assert!(base[2].attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE));
        let exact = &keys["-EXACT"];
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].value, "host.test");
        assert_eq!(exact[0].match_type, DomainMatchType::Full);
        assert!(keys["-WILDCARD"][0].value.starts_with("^cdn"));
        assert_eq!(keys["-REGEX"][0].value, r"(?i:pcdn.*Video\.COM)$");
        assert_eq!(keys["-ALLOW"].len(), 2);
        assert!(keys["-ALLOW"].iter().all(|rule| rule.attributes.is_empty()));
    }

    #[test]
    fn only_active_exceptions_are_exported_regardless_of_positives() {
        let input = "@@||a.com^\n@@||a.com^$important\n@@|b.com^|\n@@||img*.c.com^\n\
                     @@||d.com/path\n@@||e.com^$domain=x.com\n@@||f.com^\n@@||f.com^$badfilter\n\
                     @@/^OK[0-9]\\.test$/\n@@/^skip\\.test$/\n@@/^skip\\.test$/$badfilter";
        let allow = parse(input);
        assert_eq!(allow.len(), 1);
        let mixed = parse(&format!("{input}\n||blocked.example^"));
        let values = |keys: &BTreeMap<_, Vec<GeoSiteFileConfig>>| {
            keys["-ALLOW"].iter().map(|r| r.value.clone()).collect::<Vec<_>>()
        };
        assert_eq!(values(&allow), values(&mixed));
        assert_eq!(
            values(&allow),
            ["a.com", "b.com", r"(^|\.)img[a-z0-9_.-]*\.c\.com$", r"(?i:^OK[0-9]\.test)$"]
        );
        assert!(parse("! comment\n||ad.test^$image\n").is_empty());
    }

    #[test]
    fn legacy_key_is_stable_even_when_new_exceptions_or_badfilter_are_present() {
        let keys = parse(
            "||ad.test^\n||old.test^$important\n||old.test^$badfilter\n\
                          @@||ad.test|\n@@||a*.test^\n@@/^ad\\.test$/\n|new.test^\n\
                          |new.test^$important,badfilter\n||other*.test^\n",
        );
        assert_eq!(keys[""].len(), 1);
        assert_eq!(keys[""][0].value, "ad.test");
        assert_eq!(keys["-EXACT"][0].value, "new.test");
        assert!(keys["-WILDCARD"].iter().any(|r| r.attributes.contains(ADGUARD_SHARED_EXCEPTION)));
    }

    #[test]
    fn regexes_must_be_hostname_rules_and_keep_escape_case() {
        let keys = parse(
            r"/^(.+)-p2p\.(video|live)-CDN\.com$/
/.*pcdn.*youku\.com/
/^ok\D\.net/$IMPORTANT
/^ok\D\.net/$badfilter
/off\.com/
/off\.com/$badfilter
/ads/
/a\/x\.com$/
/^https?:/
/banner_[0-9]+/
/\.com$/
/.*\.com/
/ads|really\.com$/
/(abc\.com$/
/bad\.test/$script
/127\.0\.0\.1$/
/^\w{1,300}\.com$/
",
        );
        let rules = &keys["-REGEX"];
        assert_eq!(rules.len(), 3);
        let set = RegexSet::new(rules.iter().map(|rule| &rule.value)).unwrap();
        for value in ["some-p2p.video-cdn.com", "pcdn22.youku.com", "oka.net"] {
            assert!(set.is_match(value), "{value}");
        }
        for value in
            ["downloads.example.com", "x.youku.com", "pcdn.youku.com.evil", "ok1.net", "off.com"]
        {
            assert!(!set.is_match(value), "{value}");
        }
    }

    #[test]
    fn unmatchable_wildcards_are_skipped_for_blocks_and_exceptions() {
        let long = "a".repeat(64);
        for rule in [format!("{long}*.test"), format!("ok.*.{long}.test"), "bad-.*.test".into()] {
            assert!(parse(&format!("||{rule}^")).is_empty(), "{rule}");
            assert!(parse(&format!("@@||{rule}^")).is_empty(), "{rule}");
        }
        // The star can be empty, or it can separate two labels.
        let label = "a".repeat(63);
        for rule in [format!("{label}*.test"), format!("{label}*{label}.test")] {
            let keys = parse(&format!("||{rule}^\n@@||{long}*.test^"));
            assert_eq!(keys.len(), 1);
            assert_eq!(keys["-WILDCARD"].len(), 1);
            let allow = parse(&format!("@@||{rule}^"));
            assert_eq!(allow["-ALLOW"].len(), 1);
        }
    }

    #[test]
    fn wildcard_exceptions_can_jointly_cancel_the_last_block() {
        let rules = "||ad*.test^\n@@|ad*.test^\n@@|*.ad*.test^";
        let keys = parse(rules);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys["-ALLOW"].len(), 2);
        let keys = parse(&format!("||example.test^\n{rules}"));
        assert_eq!(keys["-WILDCARD"].len(), 2);
        assert!(keys["-WILDCARD"].iter().all(|r| r.attributes.contains(ADGUARD_SHARED_EXCEPTION)));
    }

    #[test]
    fn regexes_that_cannot_match_a_hostname_are_skipped_in_both_directions() {
        for rule in [
            r"/^foo:80\.test$/",
            r"/^foo\x3a80\.test$/",
            r"/^foo[:;]\d+\.test$/",
            r"/^foo\.\.test$/",
            r"/^a{64}\.test$/",
        ] {
            assert!(parse(rule).is_empty(), "{rule}");
            assert!(parse(&format!("@@{rule}")).is_empty(), "@@{rule}");
        }

        let keys = parse(
            r"/^foo:80\.test$/
/.+\.com$/
/^ads[0-9]+\.com$/
/^(?:foo:80|bar)\.test$/
@@/^invalid:443\.test$/
@@/^safe(?::443)?\.test$/",
        );
        let rules = &keys["-REGEX"];
        assert_eq!(rules.len(), 4);
        let blocks = RegexSet::new(
            rules.iter().filter(|rule| rule.attributes.is_empty()).map(|rule| &rule.value),
        )
        .unwrap();
        assert!(blocks.is_match("www.example.com"));
        assert_eq!(blocks.matches("ads1.com").iter().count(), 2);
        assert!(blocks.is_match("bar.test"));
        assert_eq!(keys["-ALLOW"].len(), 1);
        assert_eq!(keys["-ALLOW"][0].value, r"(?i:^safe(?::443)?\.test)$");
    }

    #[test]
    fn regex_validation_applies_exceptions_across_batches() {
        use std::fmt::Write;

        let mut input = String::from("@@/^ads[0-9]+0\\.test$/\n");
        for i in 0..35 {
            writeln!(input, "/^ads{i:02}\\.test$/").unwrap();
            writeln!(input, "/^ads{i:02}:80\\.test$/").unwrap();
        }
        let keys = parse(&input);
        let rules = &keys["-REGEX"];
        let blocks: Vec<_> = rules
            .iter()
            .filter(|rule| rule.attributes.is_empty())
            .map(|rule| rule.value.as_str())
            .collect();
        let expected: Vec<_> =
            (0..35).filter(|i| i % 10 != 0).map(|i| format!(r"(?i:^ads{i:02}\.test)$")).collect();
        assert_eq!(blocks, expected);
        assert_eq!(keys["-ALLOW"].len(), 1);
    }

    #[test]
    fn fully_excluded_regexes_leave_no_invertible_key() {
        let keys = parse(
            r"/^ads[0-9]+\.Example\.com$/
@@||example.com^
/^foo\.test$/
@@|foo.test^
/^bar\.test$/
@@/^bar\.test$/",
        );
        assert_eq!(keys.len(), 1);
        assert_eq!(keys["-ALLOW"].len(), 3);
    }

    #[test]
    fn regex_exceptions_can_cover_a_block_without_having_the_same_text() {
        for input in [
            "/^Foo\\.test$/\n@@/^foo\\.test$/",
            "/^foo\\.test$/\n@@/^f.*\\.test$/",
            "/^ads[0-9]+\\.example\\.com$/\n@@/^ads.*\\.example\\.com$/",
            "/^ad[12]\\.test$/\n@@/^ad1\\.test$/\n@@/^ad2\\.test$/",
            "/^ad[12]\\.test$/\n@@|ad1.test^\n@@|ad2.test^",
            "/^foo.?\\.test$/\n@@/^foo[a-z0-9_-]?\\.test$/",
            "/^ad\\.(one|two)\\.test$/\n@@||one.test^\n@@||two.test^",
            "/foo\\.test$/\n@@/FOO\\.test$/",
        ] {
            let keys = parse(input);
            assert!(!keys.contains_key("-REGEX"), "{input}");
            assert_eq!(keys["-ALLOW"].len(), input.lines().count() - 1);
        }
    }

    #[test]
    fn partial_regex_exceptions_preserve_the_remaining_matches_and_escape_case() {
        let keys = parse("/^ad\\D\\.test$/\n@@/^ad\\d\\.test$/\n@@/^ada\\.test$/");
        let rules = &keys["-REGEX"];
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].value, r"(?i:^ad\D\.test)$");
        assert!(rules[0].attributes.is_empty());
        assert!(rules[1..].iter().all(|r| r.attributes.contains(ADGUARD_SHARED_EXCEPTION)));
        for input in [
            "/foo\\.test$/\n@@/^foo\\.test$/",
            "/^foo\\.test$/\n@@/^(?-i:FOO)\\.test$/",
            "/^ad\\.(one|two)\\.test$/\n@@||one.test^\n@@|two.test^",
            "/^ad[12]\\.test$/\n@@|ad1.test^\n@@||d2.test^",
        ] {
            assert!(parse(input)["-REGEX"].iter().any(|r| r.attributes.is_empty()), "{input}");
        }
    }

    #[test]
    fn cancelling_an_export_stops_before_the_next_key() {
        let input = "||base.test^\n|exact.test^\n||cdn*.test^\n";
        let stop = std::cell::Cell::new(false);
        let result = stream_adguard_keys(
            Cursor::new(input),
            || stop.get(),
            |part, _| {
                assert_eq!(part, AdguardKey::Base);
                stop.set(true);
                Ok(())
            },
        );
        assert!(result.is_err());
    }
}
