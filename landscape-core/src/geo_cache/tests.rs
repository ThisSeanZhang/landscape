//! Combined ground-truth tests for the geo site cache: the SQL lookup
//! semantics ([`SiteCacheRepository`]) and the compiled matcher semantics
//! ([`DomainMatcher`]) are mirror images of the same rule semantics; the
//! golden table below pins both engines to one truth. The SQL golden twin of
//! that table (written through the production normalization path) lives in
//! `landscape/src/geo/site_service/tests.rs`.

use std::{collections::HashSet, sync::Arc, time::Duration};

use tokio::sync::mpsc;

use landscape_common::{
    domain::dns::domain::normalize_domain_text,
    domain::dns::rule::{DomainConfig, DomainMatchType},
    domain::geo::{GeoConfigKey, GeoFileCacheKey, GeoSiteFileConfig},
};

use super::{
    CacheWriteOutcome, DomainMatcher, GeoCacheDatabase, SiteCacheRepository, SiteCacheStreamEvent,
    SiteMatcherRegistry, SiteRuleRow,
    site::{MatcherBatch, suffix_candidates},
};

// ---------------------------------------------------------------------------
// SiteCacheRepository (SQL)
// ---------------------------------------------------------------------------

fn rule(domain: &str, match_type: DomainMatchType, attributes: &[&str]) -> SiteRuleRow {
    SiteRuleRow::new(
        match_type,
        domain.to_string(),
        attributes.iter().map(|a| a.to_string()).collect(),
    )
}

async fn repo() -> SiteCacheRepository {
    SiteCacheRepository::new(GeoCacheDatabase::site_mem().await)
}

#[test]
fn suffix_candidates_walks_dot_boundaries() {
    assert_eq!(
        suffix_candidates("www.a.b.c"),
        vec!["www.a.b.c".to_string(), "a.b.c".to_string(), "b.c".to_string(), "c".to_string(),]
    );
}

#[tokio::test]
async fn replace_reports_inserted_unchanged_updated() {
    let repo = repo().await;
    let rules = vec![rule("example.com", DomainMatchType::Domain, &[])];

    assert_eq!(
        repo.replace_by_name("geosite", "CN", "hash-1", rules.clone()).await.unwrap(),
        CacheWriteOutcome::Inserted
    );
    assert_eq!(
        repo.replace_by_name("geosite", "CN", "hash-1", rules).await.unwrap(),
        CacheWriteOutcome::Unchanged
    );
    assert_eq!(
        repo.replace_by_name(
            "geosite",
            "CN",
            "hash-2",
            vec![rule("new.example", DomainMatchType::Domain, &[])]
        )
        .await
        .unwrap(),
        CacheWriteOutcome::Updated
    );

    let entry = repo.load_entry("geosite", "CN").await.unwrap().unwrap();
    assert_eq!(entry.values.len(), 1);
    assert_eq!(entry.values[0].value, "new.example");
    assert_eq!(entry.name, "geosite");
    assert_eq!(entry.key, "CN");
}

#[tokio::test]
async fn replace_stream_commits_batched_rules_and_skips_unchanged() {
    let repo = repo().await;
    let (tx, rx) = mpsc::channel(8);
    tx.send(SiteCacheStreamEvent::Begin {
        key: "cn".to_string(),
        content_hash: "hash-stream-1".to_string(),
    })
    .await
    .unwrap();
    tx.send(SiteCacheStreamEvent::Rules(vec![
        rule("a.example", DomainMatchType::Domain, &[]),
        rule("b.example", DomainMatchType::Domain, &["ads"]),
    ]))
    .await
    .unwrap();
    tx.send(SiteCacheStreamEvent::Rules(vec![rule("www.example", DomainMatchType::Full, &[])]))
        .await
        .unwrap();
    tx.send(SiteCacheStreamEvent::End).await.unwrap();
    drop(tx);

    let outcomes = repo.replace_stream("geosite", rx).await.unwrap();
    assert_eq!(outcomes.get("CN"), Some(&CacheWriteOutcome::Inserted));
    let entry = repo.load_entry("geosite", "CN").await.unwrap().unwrap();
    assert_eq!(
        entry.values.iter().map(|value| value.value.as_str()).collect::<Vec<_>>(),
        vec!["a.example", "b.example", "www.example"]
    );
    assert_eq!(
        repo.entry_hashes_for_name("geosite").await.unwrap().get("CN").map(String::as_str),
        Some("hash-stream-1")
    );

    let (tx, rx) = mpsc::channel(8);
    tx.send(SiteCacheStreamEvent::Begin {
        key: "CN".to_string(),
        content_hash: "hash-stream-1".to_string(),
    })
    .await
    .unwrap();
    tx.send(SiteCacheStreamEvent::Rules(vec![rule(
        "should-not-replace.example",
        DomainMatchType::Domain,
        &[],
    )]))
    .await
    .unwrap();
    tx.send(SiteCacheStreamEvent::End).await.unwrap();
    drop(tx);

    let outcomes = repo.replace_stream("geosite", rx).await.unwrap();
    assert_eq!(outcomes.get("CN"), Some(&CacheWriteOutcome::Unchanged));
    let entry = repo.load_entry("geosite", "CN").await.unwrap().unwrap();
    assert_eq!(entry.values.len(), 3);
    assert_eq!(entry.values[0].value, "a.example");
}

#[tokio::test]
async fn replace_stream_rolls_back_when_sender_drops_before_end() {
    let repo = repo().await;
    let (tx, rx) = mpsc::channel(8);
    tx.send(SiteCacheStreamEvent::Begin {
        key: "CN".to_string(),
        content_hash: "hash-stream-1".to_string(),
    })
    .await
    .unwrap();
    tx.send(SiteCacheStreamEvent::Rules(vec![rule(
        "partial.example",
        DomainMatchType::Domain,
        &[],
    )]))
    .await
    .unwrap();
    drop(tx);

    assert!(repo.replace_stream("geosite", rx).await.is_err());
    assert!(repo.load_entry("geosite", "CN").await.unwrap().is_none());
}

#[tokio::test]
async fn empty_rules_entry_is_some_with_no_values() {
    let repo = repo().await;
    repo.replace_by_name("geosite", "EMPTY", "hash-1", vec![]).await.unwrap();

    let entry = repo.load_entry("geosite", "EMPTY").await.unwrap().unwrap();
    assert!(entry.values.is_empty());
    assert!(repo.has_name("geosite").await.unwrap());
}

#[tokio::test]
async fn attributes_roundtrip_through_null_and_json() {
    let repo = repo().await;
    repo.replace_by_name(
        "geosite",
        "CN",
        "hash-1",
        vec![
            rule("a.com", DomainMatchType::Domain, &[]),
            rule("b.com", DomainMatchType::Domain, &["ads", "cn"]),
        ],
    )
    .await
    .unwrap();

    let entry = repo.load_entry("geosite", "CN").await.unwrap().unwrap();
    assert!(entry.values[0].attributes.is_empty());
    assert_eq!(
        entry.values[1].attributes,
        ["ads".to_string(), "cn".to_string()].into_iter().collect()
    );
}

#[tokio::test]
async fn lookup_returns_semantic_matches() {
    let repo = repo().await;
    repo.replace_by_name(
        "geosite",
        "CN",
        "hash-1",
        vec![
            rule("google.com", DomainMatchType::Domain, &[]),
            rule("www.google.com", DomainMatchType::Full, &[]),
            // Full is exact: a bare TLD does not match subdomains
            rule("com", DomainMatchType::Full, &[]),
            // Plain is substring: "cloud" is not inside "www.google.com"
            rule("cloud", DomainMatchType::Plain, &[]),
            rule("^www\\.", DomainMatchType::Regex, &[]),
            rule("unrelated.org", DomainMatchType::Domain, &[]),
        ],
    )
    .await
    .unwrap();

    let hits = repo.lookup_rules_by_domain("www.google.com").await.unwrap();
    let domains: Vec<&str> = hits.iter().map(|hit| hit.domain.as_str()).collect();
    assert_eq!(domains, vec!["google.com", "www.google.com", "^www\\."]);
    for hit in &hits {
        assert_eq!(hit.key.name, "geosite");
        assert_eq!(hit.key.key, "CN");
    }
}

#[tokio::test]
async fn plain_like_escaping_and_invalid_regex_rows() {
    let repo = repo().await;
    repo.replace_by_name(
        "geosite",
        "CN",
        "hash-1",
        vec![
            rule("gle.co", DomainMatchType::Plain, &[]),
            // literal "_" / "%" must not act as LIKE wildcards
            rule("goog_e", DomainMatchType::Plain, &[]),
            rule("goog%", DomainMatchType::Plain, &[]),
            // invalid patterns are flagged at write time: skipped, and
            // the REGEXP arm must not error the whole query
            rule("(invalid", DomainMatchType::Regex, &[]),
            rule("^ftp", DomainMatchType::Regex, &[]),
        ],
    )
    .await
    .unwrap();

    let hits = repo.lookup_rules_by_domain("www.google.com").await.unwrap();
    let domains: Vec<&str> = hits.iter().map(|hit| hit.domain.as_str()).collect();
    assert_eq!(domains, vec!["gle.co"]);
}

#[tokio::test]
async fn delete_cascades_rules_and_keys() {
    let repo = repo().await;
    repo.replace_by_name(
        "geosite",
        "CN",
        "hash-1",
        vec![rule("a.com", DomainMatchType::Domain, &[])],
    )
    .await
    .unwrap();
    repo.replace_by_name(
        "geosite",
        "US",
        "hash-1",
        vec![rule("b.com", DomainMatchType::Domain, &[])],
    )
    .await
    .unwrap();

    assert!(repo.delete_by_name("geosite", "CN").await.unwrap());
    assert!(!repo.delete_by_name("geosite", "CN").await.unwrap());

    assert!(repo.load_entry("geosite", "CN").await.unwrap().is_none());
    assert!(repo.load_entry("geosite", "US").await.unwrap().is_some());
    let keys = repo.keys_for_name("geosite").await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key, "US");

    let all = repo.list_keys().await.unwrap();
    assert_eq!(all.len(), 1);
}

// ---------------------------------------------------------------------------
// DomainMatcher (compiled)
// ---------------------------------------------------------------------------

/// Normalized form of a query name (lowercase, no trailing dot): the input
/// contract of `DomainMatcher::is_match_normalized`.
fn norm(name: &str) -> String {
    normalize_domain_text(name).into_owned()
}

fn domain_rule(match_type: DomainMatchType, value: &str) -> DomainConfig {
    DomainConfig { match_type, value: value.to_string() }
}

#[test]
fn manual_matcher_reports_ineffective_rules_as_empty() {
    use DomainMatchType::{Domain, Full, Plain, Regex};

    assert!(DomainMatcher::new(vec![]).is_empty());
    for (kind, value) in [(Domain, "例子.com"), (Full, "."), (Plain, ""), (Regex, ""), (Regex, "[")]
    {
        assert!(DomainMatcher::new(vec![domain_rule(kind, value)]).is_empty());
    }
}

#[test]
fn domain_matcher() {
    let configs = vec![DomainConfig {
        match_type: DomainMatchType::Domain,
        value: "baidu.com".into(),
    }];

    let matcher = DomainMatcher::new(configs);
    assert!(matcher.is_match_normalized(&norm("baidu.com")));
    assert!(!matcher.is_match_normalized(&norm("abaidu.com")));
}

#[test]
fn trie_misses_fall_through_to_keyword_and_regex() {
    let matcher = DomainMatcher::new(vec![
        domain_rule(DomainMatchType::Domain, "example.com"),
        domain_rule(DomainMatchType::Plain, "keyword"),
        domain_rule(DomainMatchType::Plain, "notexample"),
        domain_rule(DomainMatchType::Regex, r"^api\d+\.other\.net$"),
    ]);

    // The reversed trie cannot consume the first byte, but keyword and
    // regex rules must still be evaluated.
    assert!(matcher.is_match_normalized(&norm("keyword.other.net")));
    assert!(matcher.is_match_normalized(&norm("api42.other.net")));

    // The trie reaches example.com but the preceding byte is not a label
    // boundary, so a later keyword rule must still be allowed to match.
    assert!(matcher.is_match_normalized(&norm("notexample.com")));
    assert!(!matcher.is_match_normalized(&norm("unrelated.other.net")));
}

#[test]
fn plain_keyword_rules_match_substrings_case_insensitively() {
    let matcher = DomainMatcher::new(vec![
        domain_rule(DomainMatchType::Plain, "Example"),
        domain_rule(DomainMatchType::Plain, "cdn"),
    ]);

    assert!(matcher.is_match_normalized(&norm("example.com")));
    assert!(matcher.is_match_normalized(&norm("EXAMPLE.COM")));
    assert!(matcher.is_match_normalized(&norm("cdn.example.net")));
    assert!(matcher.is_match_normalized(&norm("unrelated.example.org")));
    assert!(!matcher.is_match_normalized(&norm("other.org")));
}

#[test]
fn regex_rules_match_on_normalized_input() {
    let matcher =
        DomainMatcher::new(vec![domain_rule(DomainMatchType::Regex, r"^node\d+\.example\.org$")]);

    assert!(matcher.is_match_normalized(&norm("node42.example.org")));
    assert!(!matcher.is_match_normalized(&norm("node42.example.com")));
    assert!(matcher.is_match_normalized(&norm("NODE42.Example.Org")));
}

/// Golden semantics table shared with the SQL ground-truth test
/// (landscape/src/geo/site_service/tests.rs) — keep both copies in sync.
fn golden_semantics_cases() -> Vec<(DomainMatchType, &'static str, &'static str, bool)> {
    vec![
        // Domain: self, dot-suffix, and the dot-boundary negative;
        // rule side is normalized (case, trailing dot)
        (DomainMatchType::Domain, "example.com", "example.com", true),
        (DomainMatchType::Domain, "example.com", "www.example.com", true),
        (DomainMatchType::Domain, "ogle.com", "www.google.com", false),
        (DomainMatchType::Domain, "Example.COM.", "www.example.com", true),
        // Full: exact only, rule side normalized
        (DomainMatchType::Full, "sub.example.com", "sub.example.com", true),
        (DomainMatchType::Full, "example.com", "www.example.com", false),
        (DomainMatchType::Full, "Sub.Example.COM.", "sub.example.com", true),
        // Plain: substring; literal "_" / "%" are not wildcards
        (DomainMatchType::Plain, "cloud", "www.cloudflare.com", true),
        (DomainMatchType::Plain, "Foo.", "www.foo.com", true),
        (DomainMatchType::Plain, "cloud", "example.com", false),
        (DomainMatchType::Plain, "goog_e", "www.google.com", false),
        (DomainMatchType::Plain, "100%", "www.google.com", false),
        // Regex: case-sensitive engine, invalid patterns never match
        (DomainMatchType::Regex, "^[a-z]+\\.", "www.example.com", true),
        (DomainMatchType::Regex, "[A-Z]+", "www.example.com", false),
        (DomainMatchType::Regex, "(invalid", "anything.com", false),
        // non-ASCII Domain rules never match: this side skips them at
        // build time (ASCII-only trie); the SQL side has no guard, but
        // punycoded queries can never equal non-ASCII rule text
        (DomainMatchType::Domain, "例子.com", "www.xn--fsqu00a.com", false),
    ]
}

#[test]
fn matcher_semantics_ground_truth() {
    for (match_type, value, query, expected) in golden_semantics_cases() {
        let runtime = DomainMatcher::new(vec![domain_rule(match_type.clone(), value)]);
        let domain = norm(query);
        assert_eq!(
            runtime.is_match_normalized(&domain),
            expected,
            "rule {value:?} ({match_type:?}) vs query {query:?}"
        );
    }
}

#[tokio::test]
async fn empty_plain_and_regex_patterns_agree_in_sql_and_domain_matcher() {
    use DomainMatchType::{Plain, Regex};

    let repo = repo().await;
    let query = "www.example.org";
    for (index, (kind, pattern, expected)) in
        [(Plain, "", false), (Regex, "", false), (Plain, "example", true), (Regex, r"^www\.", true)]
            .into_iter()
            .enumerate()
    {
        let matcher = DomainMatcher::new(vec![domain_rule(kind.clone(), pattern)]);
        let row = rule(pattern, kind.clone(), &[]);
        repo.replace_by_name("geosite", "TEST", &index.to_string(), vec![row]).await.unwrap();
        let hits = repo.lookup_rules_by_domain(query).await.unwrap();
        assert_eq!(matcher.is_match_normalized(query), expected, "matcher {kind:?} {pattern:?}");
        assert_eq!(!hits.is_empty(), expected, "SQL {kind:?} {pattern:?}");
    }
}

#[test]
fn non_ascii_domain_rules_are_skipped_without_breaking_ascii_ones() {
    let matcher = DomainMatcher::new(vec![
        domain_rule(DomainMatchType::Domain, "例子.com"),
        domain_rule(DomainMatchType::Domain, "example.org"),
    ]);

    assert!(!matcher.is_match_normalized(&norm("xn--fsqu00a.com")));
    assert!(matcher.is_match_normalized(&norm("example.org")));
    assert!(matcher.is_match_normalized(&norm("www.example.org")));
    assert!(!matcher.is_match_normalized(&norm("example.com")));
}

#[test]
fn empty_and_single_label_domains_do_not_panic() {
    let matcher = DomainMatcher::new(vec![domain_rule(DomainMatchType::Domain, "example.org")]);

    assert!(!matcher.is_match_normalized(""));
    assert!(!matcher.is_match_normalized(&norm("localhost")));
    assert!(matcher.is_match_normalized(&norm("www.example.org")));
}

#[test]
pub fn sub_domain_must_match_label_boundary() {
    let configs = vec![DomainConfig {
        match_type: DomainMatchType::Domain,
        value: "ab.com".to_string(),
    }];

    let matcher = DomainMatcher::new(configs);

    assert!(
        !matcher.is_match_normalized(&norm("zab.com")),
        "Should not match zab.com as a subdomain of ab.com"
    );

    assert!(
        matcher.is_match_normalized(&norm("x.ab.com")),
        "Should match x.ab.com as subdomain of ab.com"
    );
}

#[test]
fn sub_domain_match_exact_same_domain() {
    let configs = vec![DomainConfig {
        match_type: DomainMatchType::Domain,
        value: "example.com".to_string(),
    }];

    let matcher = DomainMatcher::new(configs);

    assert!(
        matcher.is_match_normalized(&norm("example.com")),
        "Should match exact domain same as rule"
    );

    assert!(
        matcher.is_match_normalized(&norm("www.example.com")),
        "Should match subdomain of example.com"
    );

    assert!(
        !matcher.is_match_normalized(&norm("badexample.com")),
        "Should not match partial string like badexample.com"
    );
}

#[test]
pub fn sub_domain_match_strict_boundary_test() {
    let configs = vec![
        DomainConfig {
            match_type: DomainMatchType::Domain,
            value: "bbb.com".to_string(),
        },
        DomainConfig {
            match_type: DomainMatchType::Domain,
            value: "aaa.bbb.com".to_string(),
        },
    ];

    let matcher = DomainMatcher::new(configs);

    assert!(
        matcher.is_match_normalized(&norm("test.aaa.bbb.com")),
        "Should match subdomain of aaa.bbb.com"
    );

    assert!(matcher.is_match_normalized(&norm("example.bbb.com")), "Should match bbb.com");
    assert!(!matcher.is_match_normalized(&norm("example.ccc.com")), "Should not match ccc.com");
}

#[test]
pub fn sub_domain_match_test() {
    let configs = vec![DomainConfig {
        match_type: DomainMatchType::Domain,
        value: "google.com".to_string(),
    }];

    let matcher = DomainMatcher::new(configs);

    assert!(
        matcher.is_match_normalized(&norm("news.google.com")),
        "Should match subdomain of google.com"
    );

    assert!(
        !matcher.is_match_normalized(&norm("example.com")),
        "Should not match unrelated domain"
    );
}

#[test]
fn full_match_is_case_insensitive() {
    let configs = vec![DomainConfig {
        match_type: DomainMatchType::Full,
        value: "Example.COM".to_string(),
    }];

    let matcher = DomainMatcher::new(configs);

    assert!(matcher.is_match_normalized(&norm("example.com")));
    assert!(matcher.is_match_normalized(&norm("EXAMPLE.COM")));
    assert!(matcher.is_match_normalized(&norm("example.com.")));
}

#[test]
fn domain_match_is_case_insensitive_for_root_and_subdomain() {
    let configs = vec![DomainConfig {
        match_type: DomainMatchType::Domain,
        value: "Example.COM".to_string(),
    }];

    let matcher = DomainMatcher::new(configs);

    assert!(matcher.is_match_normalized(&norm("example.com")));
    assert!(matcher.is_match_normalized(&norm("WWW.EXAMPLE.COM")));
}

// ---------------------------------------------------------------------------
// SiteMatcherRegistry
// ---------------------------------------------------------------------------

fn geo_value(value: &str, attributes: &[&str]) -> GeoSiteFileConfig {
    GeoSiteFileConfig {
        match_type: DomainMatchType::Full,
        value: value.to_string(),
        attributes: attributes.iter().map(|attribute| (*attribute).to_string()).collect(),
    }
}

fn keyed(name: &str, attribute_key: Option<&str>) -> GeoConfigKey {
    GeoConfigKey {
        name: "geosite".to_string(),
        key: name.to_string(),
        inverse: false,
        attribute_key: attribute_key.map(str::to_string),
    }
}

fn geo_key(attribute_key: Option<&str>) -> GeoConfigKey {
    keyed("TEST", attribute_key)
}

async fn write_entry(
    repo: &SiteCacheRepository,
    geo_key: &str,
    content_hash: &str,
    values: Vec<GeoSiteFileConfig>,
) {
    let rules = values
        .into_iter()
        .map(|value| SiteRuleRow::new(value.match_type, value.value, value.attributes))
        .collect();
    repo.replace_by_name("geosite", geo_key, content_hash, rules).await.unwrap();
}

fn source_key(key: &str) -> GeoFileCacheKey {
    GeoFileCacheKey { name: "geosite".to_string(), key: key.to_string() }
}

fn changed_test_key() -> HashSet<GeoFileCacheKey> {
    HashSet::from([source_key("TEST")])
}

#[tokio::test]
async fn get_or_build_shares_matchers_by_name_key_and_attribute() {
    let repo = repo().await;
    write_entry(
        &repo,
        "TEST",
        "hash-1",
        vec![geo_value("all.example", &[]), geo_value("tagged.example", &["tagged"])],
    )
    .await;
    let registry = SiteMatcherRegistry::new(repo);

    let first = registry.get_or_build(&geo_key(None)).await.unwrap();
    let same = registry.get_or_build(&geo_key(None)).await.unwrap();
    let tagged = registry.get_or_build(&geo_key(Some("tagged"))).await.unwrap();

    assert!(Arc::ptr_eq(&first, &same));
    assert!(!Arc::ptr_eq(&first, &tagged));
    assert_eq!(registry.materialized_len().await, 2);
    assert!(first.is_match_normalized(&norm("all.example")));
    assert!(!tagged.is_match_normalized(&norm("all.example")));
    assert!(tagged.is_match_normalized(&norm("tagged.example")));
}

#[tokio::test]
async fn reconcile_rebuilds_all_attribute_variants() {
    let repo = repo().await;
    write_entry(
        &repo,
        "TEST",
        "hash-1",
        vec![geo_value("all.example", &[]), geo_value("tagged.example", &["tagged"])],
    )
    .await;
    let registry = SiteMatcherRegistry::new(repo.clone());
    // hold both Arcs: referenced entries survive the GC segment
    let first = registry.get_or_build(&geo_key(None)).await.unwrap();
    let tagged = registry.get_or_build(&geo_key(Some("tagged"))).await.unwrap();

    write_entry(&repo, "TEST", "hash-2", vec![geo_value("renamed.example", &[])]).await;
    let drift = registry.reconcile().await;
    // Both definite outcomes (fresh swap and empty filter) report the key.
    assert_eq!(drift, changed_test_key());

    let rebuilt = registry.get_or_build(&geo_key(None)).await.unwrap();
    assert!(!Arc::ptr_eq(&first, &rebuilt));
    assert!(rebuilt.is_match_normalized(&norm("renamed.example")));
    assert!(!rebuilt.is_match_normalized(&norm("all.example")));

    // The old Arc remains usable, but new lookups see the empty filter.
    assert!(registry.get_or_build(&geo_key(Some("tagged"))).await.is_none());
    assert!(tagged.is_match_normalized(&norm("tagged.example")));
    assert_eq!(registry.materialized_len().await, 2);
    assert!(registry.reconcile().await.is_empty());
}

#[tokio::test]
async fn empty_keys_track_the_hash_and_missing_sources_stay_retryable() {
    let repo = repo().await;
    write_entry(&repo, "EMPTY", "hash-1", vec![]).await;
    let registry = SiteMatcherRegistry::new(repo.clone());

    assert!(registry.get_or_build(&keyed("MISSING", None)).await.is_none());
    assert!(registry.get_or_build(&keyed("EMPTY", None)).await.is_none());
    assert_eq!(registry.materialized_len().await, 1);
    assert!(registry.reconcile().await.is_empty());

    write_entry(&repo, "EMPTY", "hash-2", vec![geo_value("filled.example", &[])]).await;
    assert_eq!(registry.reconcile().await, HashSet::from([source_key("EMPTY")]));
    let filled = registry.get_or_build(&keyed("EMPTY", None)).await.unwrap();
    assert!(filled.is_match_normalized("filled.example"));

    write_entry(&repo, "MISSING", "hash-1", vec![geo_value("late.example", &[])]).await;
    let late = registry.get_or_build(&keyed("MISSING", None)).await.unwrap();
    assert!(late.is_match_normalized(&norm("late.example")));
}

#[tokio::test]
async fn empty_entry_recovers_before_zero_grace_gc_after_failed_notification() {
    let pool = GeoCacheDatabase::site_mem().await;
    let repo = SiteCacheRepository::new(pool.clone());
    write_entry(&repo, "TEST", "v1", vec![]).await;
    let registry = SiteMatcherRegistry::with_gc_grace(repo.clone(), Duration::ZERO);
    let key = geo_key(None);
    assert!(registry.get_or_build(&key).await.is_none());

    write_entry(&repo, "TEST", "v2", vec![geo_value("filled.example", &[])]).await;
    // The new hash is readable but its rows temporarily cannot be decoded.
    sqlx::query("UPDATE geo_site_rules SET match_type = 99").execute(&pool).await.unwrap();
    assert!(registry.reconcile_sources(&changed_test_key()).await.is_empty());
    assert!(registry.reconcile().await.is_empty());
    assert_eq!(registry.materialized_len().await, 1);

    // Repair the rows without another hash change or notification.
    sqlx::query("UPDATE geo_site_rules SET match_type = 3").execute(&pool).await.unwrap();
    assert_eq!(registry.reconcile().await, changed_test_key());
    assert_eq!(registry.materialized_len().await, 1);
    let recovered = registry.get_or_build(&key).await.unwrap();
    assert!(recovered.is_match_normalized("filled.example"));
    assert!(registry.reconcile().await.is_empty());
}

#[tokio::test]
async fn empty_lookup_recovers_after_failed_hash_probe() {
    let pool = GeoCacheDatabase::site_mem().await;
    let repo = SiteCacheRepository::new(pool.clone());
    write_entry(&repo, "TEST", "v1", vec![geo_value("untagged.example", &[])]).await;
    let registry = SiteMatcherRegistry::with_gc_grace(repo.clone(), Duration::ZERO);
    let key = geo_key(Some("tag"));
    assert!(registry.get_or_build(&key).await.is_none());

    write_entry(&repo, "TEST", "v2", vec![geo_value("tagged.example", &["tag"])]).await;
    sqlx::query("ALTER TABLE geo_cache_entries RENAME TO offline").execute(&pool).await.unwrap();
    assert!(registry.reconcile_sources(&changed_test_key()).await.is_empty());
    assert!(registry.reconcile().await.is_empty());
    assert_eq!(registry.materialized_len().await, 1);
    sqlx::query("ALTER TABLE offline RENAME TO geo_cache_entries").execute(&pool).await.unwrap();

    let recovered = registry.get_or_build(&key).await.unwrap();
    assert!(recovered.is_match_normalized("tagged.example"));
    // A lookup must not consume the notification for other dependent engines.
    assert_eq!(registry.reconcile().await, changed_test_key());
    assert!(registry.reconcile().await.is_empty());
    assert!(Arc::ptr_eq(&recovered, &registry.get_or_build(&key).await.unwrap()));
}

#[tokio::test]
async fn ineffective_geo_filters_are_empty_and_mixed_rules_keep_valid_matches() {
    use DomainMatchType::{Domain, Full, Plain, Regex};

    let repo = repo().await;
    let rows = vec![
        rule("(invalid", Regex, &["invalid"]),
        rule("例子.example", Domain, &["unicode"]),
        rule("", Regex, &["empty"]),
        rule(".", Plain, &["empty"]),
        rule("", Full, &["empty"]),
        rule(".", Domain, &["empty"]),
        rule("valid.example", Domain, &[]),
        rule(r"^node[0-9]+\.example$", Regex, &[]),
    ];
    repo.replace_by_name("geosite", "TEST", "v1", rows).await.unwrap();
    let registry = SiteMatcherRegistry::new(repo);
    for attr in ["invalid", "unicode", "empty"] {
        assert!(registry.get_or_build(&geo_key(Some(attr))).await.is_none(), "{attr}");
    }
    let mixed = registry.get_or_build(&geo_key(None)).await.unwrap();
    assert!(mixed.is_match_normalized("sub.valid.example"));
    assert!(mixed.is_match_normalized("node42.example"));
    assert!(!mixed.is_match_normalized("unrelated.example"));
}

fn rows_with_oversized_regex_set(regex_attributes: &[&str]) -> Vec<SiteRuleRow> {
    use DomainMatchType::{Full, Regex};

    // Each Unicode class fits separately, but their combined automaton
    // exceeds the regex crate's default 10 MiB limit.
    let rows = vec![
        rule(r"^a\w{150}$", Regex, regex_attributes),
        rule(r"^b\w{150}$", Regex, regex_attributes),
        rule("new.example", Full, &["tag"]),
    ];
    assert!(rows.iter().all(|row| row.pattern_valid));
    rows
}

#[tokio::test]
async fn exceptions_apply_to_every_attribute_filter_of_their_key() {
    use DomainMatchType::{Domain, Full};

    let repo = repo().await;
    let rows = vec![
        rule("ads.example", Domain, &["ads"]),
        rule("other.example", Domain, &["other"]),
        rule("good.ads.example", Domain, &["@@"]),
        rule("one.ads.example", Full, &["@@"]),
    ];
    repo.replace_by_name("geosite", "TEST", "v1", rows).await.unwrap();
    let registry = SiteMatcherRegistry::new(repo.clone());

    for attribute in [None, Some("ads")] {
        let matcher = registry.get_or_build(&geo_key(attribute)).await.unwrap();
        for (domain, matched) in [
            ("ads.example", true),
            ("bad.ads.example", true),
            ("good.ads.example", false),
            ("a.good.ads.example", false),
            ("one.ads.example", false),
            ("a.one.ads.example", true),
        ] {
            assert_eq!(matcher.is_match_normalized(domain), matched, "{attribute:?} {domain}");
        }
    }

    // Exceptions alone select nothing, so an inverse reference stays inactive.
    let only = vec![rule("good.ads.example", Domain, &["@@"])];
    repo.replace_by_name("geosite", "TEST", "v2", only).await.unwrap();
    assert_eq!(registry.reconcile().await, changed_test_key());
    for attribute in [None, Some("ads"), Some("@@")] {
        assert!(registry.get_or_build(&geo_key(attribute)).await.is_none(), "{attribute:?}");
    }
}

#[tokio::test]
async fn exceptions_that_fail_to_compile_keep_the_previous_matcher() {
    let repo = repo().await;
    write_entry(&repo, "TEST", "v1", vec![geo_value("old.example", &[])]).await;
    let registry = SiteMatcherRegistry::new(repo.clone());
    let old = registry.get_or_build(&geo_key(None)).await.unwrap();

    let rows = rows_with_oversized_regex_set(&["@@"]);
    repo.replace_by_name("geosite", "TEST", "v2", rows).await.unwrap();
    assert!(registry.reconcile().await.is_empty());
    let kept = registry.get_or_build(&geo_key(None)).await.unwrap();
    assert!(Arc::ptr_eq(&old, &kept));
}

#[tokio::test]
async fn combined_regex_failure_preserves_matcher_and_retries_same_hash() {
    let pool = GeoCacheDatabase::site_mem().await;
    let repo = SiteCacheRepository::new(pool.clone());
    write_entry(&repo, "TEST", "v1", vec![geo_value("old.example", &["tag"])]).await;
    let registry = SiteMatcherRegistry::new(repo.clone());
    let key = geo_key(Some("tag"));
    let old = registry.get_or_build(&key).await.unwrap();

    let rows = rows_with_oversized_regex_set(&["tag"]);
    repo.replace_by_name("geosite", "TEST", "v2", rows).await.unwrap();
    let (_, batches) = repo
        .load_matcher_batches(&source_key("TEST"), std::slice::from_ref(&key.attribute_key))
        .await
        .unwrap()
        .unwrap();
    assert!(MatcherBatch::compile(&batches, Some("tag")).is_err());
    // A cold miss must not cache the partial matcher or a negative result.
    assert!(registry.get_or_build(&geo_key(None)).await.is_none());
    assert_eq!(registry.materialized_len().await, 1);
    assert!(registry.reconcile_sources(&changed_test_key()).await.is_empty());
    let kept = registry.get_or_build(&key).await.unwrap();
    assert!(Arc::ptr_eq(&old, &kept));
    assert!(kept.is_match_normalized("old.example"));
    assert!(!kept.is_match_normalized("new.example"));

    // Repair the payload in place, deliberately keeping v2. Recording v2
    // on failure would suppress this retry.
    sqlx::query("UPDATE geo_site_rules SET domain = '^fixed[.]example$' WHERE match_type = 1")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(registry.reconcile().await, changed_test_key());
    let updated = registry.get_or_build(&key).await.unwrap();
    assert!(updated.is_match_normalized("new.example"));
    assert!(updated.is_match_normalized("fixed.example"));
    assert!(!updated.is_match_normalized("old.example"));
    assert!(
        registry.get_or_build(&geo_key(None)).await.unwrap().is_match_normalized("fixed.example")
    );
    assert!(registry.reconcile().await.is_empty());
}

#[tokio::test]
async fn reconcile_evicts_expired_orphan_before_refreshing_active_variant() {
    let repo = repo().await;
    write_entry(&repo, "TEST", "v1", vec![geo_value("old.example", &["tag"])]).await;
    let registry = SiteMatcherRegistry::with_gc_grace(repo.clone(), Duration::ZERO);
    let key = geo_key(Some("tag"));
    let held = registry.get_or_build(&key).await.unwrap();
    drop(registry.get_or_build(&geo_key(None)).await.unwrap());

    // Only the unfiltered variant includes the oversized regex set. A scoped
    // refresh still attempts both variants and cannot publish a partial batch.
    let rows = rows_with_oversized_regex_set(&[]);
    repo.replace_by_name("geosite", "TEST", "v2", rows).await.unwrap();
    assert!(registry.reconcile_sources(&changed_test_key()).await.is_empty());
    assert_eq!(registry.materialized_len().await, 2);
    assert!(Arc::ptr_eq(&held, &registry.get_or_build(&key).await.unwrap()));

    assert_eq!(registry.reconcile().await, changed_test_key());
    assert_eq!(registry.materialized_len().await, 1);
    let refreshed = registry.get_or_build(&key).await.unwrap();
    assert!(!Arc::ptr_eq(&held, &refreshed));
    assert!(refreshed.is_match_normalized("new.example"));
    assert!(!refreshed.is_match_normalized("old.example"));
    assert!(registry.reconcile().await.is_empty());
}

#[tokio::test]
async fn reconcile_reports_pending_change_when_all_drifted_variants_are_evicted() {
    let repo = repo().await;
    write_entry(&repo, "TEST", "v1", vec![]).await;
    let registry = SiteMatcherRegistry::with_gc_grace(repo.clone(), Duration::ZERO);
    let key = geo_key(None);
    assert!(registry.get_or_build(&key).await.is_none());

    write_entry(&repo, "TEST", "v2", vec![geo_value("filled.example", &[])]).await;
    drop(registry.get_or_build(&key).await.unwrap());
    write_entry(&repo, "TEST", "v3", vec![geo_value("new.example", &[])]).await;
    assert_eq!(registry.reconcile().await, changed_test_key());
    registry.assert_empty().await;

    // Without a pending lookup recovery, the same eviction is silent.
    drop(registry.get_or_build(&key).await.unwrap());
    write_entry(&repo, "TEST", "v4", vec![geo_value("latest.example", &[])]).await;
    assert!(registry.reconcile().await.is_empty());
    registry.assert_empty().await;
}

#[tokio::test]
async fn unreadable_repo_yields_none() {
    let pool = GeoCacheDatabase::site_mem().await;
    let repo = SiteCacheRepository::new(pool.clone());
    write_entry(&repo, "TEST", "hash-1", vec![geo_value("all.example", &[])]).await;
    let registry = SiteMatcherRegistry::new(repo);

    pool.close().await;

    assert!(registry.get_or_build(&geo_key(None)).await.is_none());
}

#[tokio::test]
async fn failed_reconcile_keeps_previous_matcher() {
    let pool = GeoCacheDatabase::site_mem().await;
    let repo = SiteCacheRepository::new(pool.clone());
    write_entry(&repo, "TEST", "hash-1", vec![geo_value("all.example", &[])]).await;
    let registry = SiteMatcherRegistry::new(repo);
    let first = registry.get_or_build(&geo_key(None)).await.unwrap();

    // environmental read failure after a (hypothetical) data change
    pool.close().await;
    let drift = registry.reconcile().await;

    // the previous matcher keeps serving; the next reconcile re-examines
    assert!(drift.is_empty());
    let kept = registry.get_or_build(&geo_key(None)).await.unwrap();
    assert!(Arc::ptr_eq(&first, &kept));
    assert!(kept.is_match_normalized(&norm("all.example")));
    assert_eq!(registry.materialized_len().await, 1);
}

#[tokio::test]
async fn reconcile_silently_gcs_unreferenced_matchers() {
    let repo = repo().await;
    write_entry(&repo, "TEST", "hash-1", vec![geo_value("all.example", &[])]).await;
    // zero grace: no young-orphan protection here (that branch is covered
    // by fresh_swap_survives_the_immediately_following_heartbeat)
    let registry = SiteMatcherRegistry::with_gc_grace(repo, Duration::ZERO);

    // drop the only consumer reference: the registry's Arc is the last one
    drop(registry.get_or_build(&geo_key(None)).await.unwrap());
    assert!(registry.get_or_build(&geo_key(Some("absent"))).await.is_none());
    assert_eq!(registry.materialized_len().await, 2);

    // unreferenced entries are collected without a change event — no
    // engine depends on them
    assert!(registry.reconcile().await.is_empty());
    assert_eq!(registry.materialized_len().await, 0);

    // a later build re-materializes the entry on demand
    let rebuilt = registry.get_or_build(&geo_key(None)).await.unwrap();
    assert!(rebuilt.is_match_normalized(&norm("all.example")));
    assert_eq!(registry.materialized_len().await, 1);
}

#[tokio::test]
async fn fresh_swap_survives_the_immediately_following_heartbeat() {
    let repo = repo().await;
    write_entry(&repo, "TEST", "hash-1", vec![geo_value("all.example", &[])]).await;
    let registry = SiteMatcherRegistry::new(repo.clone());
    let first = registry.get_or_build(&geo_key(None)).await.unwrap();

    // a notify swaps in a new matcher; its consumer hasn't taken the Arc
    // yet (the event is still in flight)
    write_entry(&repo, "TEST", "hash-2", vec![geo_value("renamed.example", &[])]).await;
    let resolved = registry.reconcile_sources(&changed_test_key()).await;
    assert_eq!(resolved, changed_test_key());

    // the heartbeat right after must not collect the fresh swap
    assert!(registry.reconcile().await.is_empty());
    assert_eq!(registry.materialized_len().await, 1);

    // the consumer's pickup finds the ready matcher — no recompile
    let picked = registry.get_or_build(&geo_key(None)).await.unwrap();
    assert!(!Arc::ptr_eq(&first, &picked));
    assert!(picked.is_match_normalized(&norm("renamed.example")));
    assert!(!picked.is_match_normalized(&norm("all.example")));
}

#[tokio::test]
async fn reconcile_keeps_referenced_matchers_and_reports_drift() {
    let repo = repo().await;
    write_entry(&repo, "TEST", "hash-1", vec![geo_value("all.example", &[])]).await;
    let registry = SiteMatcherRegistry::new(repo.clone());
    let held = registry.get_or_build(&geo_key(None)).await.unwrap();

    // external rewrite, e.g. a change whose event was missed
    write_entry(&repo, "TEST", "hash-2", vec![geo_value("renamed.example", &[])]).await;
    let drift = registry.reconcile().await;

    // the held Arc survives the GC segment; the hash probe reports the drift
    assert_eq!(drift, changed_test_key());
    let rebuilt = registry.get_or_build(&geo_key(None)).await.unwrap();
    assert!(!Arc::ptr_eq(&held, &rebuilt));
    assert!(rebuilt.is_match_normalized(&norm("renamed.example")));
    // the old generation keeps serving its holder (snapshot semantics)
    assert!(held.is_match_normalized(&norm("all.example")));
    assert_eq!(registry.materialized_len().await, 1);
}

#[tokio::test]
async fn reconcile_without_changes_is_idempotent() {
    let repo = repo().await;
    write_entry(
        &repo,
        "TEST",
        "hash-1",
        vec![geo_value("all.example", &[]), geo_value("tagged.example", &["tagged"])],
    )
    .await;
    let registry = SiteMatcherRegistry::new(repo);
    let first = registry.get_or_build(&geo_key(None)).await.unwrap();
    let tagged = registry.get_or_build(&geo_key(Some("tagged"))).await.unwrap();

    // a pass over unchanged data: no GC, no rebuild, no event
    assert!(registry.reconcile().await.is_empty());

    let again = registry.get_or_build(&geo_key(None)).await.unwrap();
    assert!(Arc::ptr_eq(&first, &again));
    let tagged_again = registry.get_or_build(&geo_key(Some("tagged"))).await.unwrap();
    assert!(Arc::ptr_eq(&tagged, &tagged_again));
    assert_eq!(registry.materialized_len().await, 2);
}

#[tokio::test]
async fn scoped_reconcile_only_touches_target_sources() {
    let repo = repo().await;
    write_entry(&repo, "A", "hash-a1", vec![geo_value("a.example", &[])]).await;
    write_entry(&repo, "B", "hash-b1", vec![geo_value("b.example", &[])]).await;
    let registry = SiteMatcherRegistry::new(repo.clone());
    let a = registry.get_or_build(&keyed("A", None)).await.unwrap();
    let b = registry.get_or_build(&keyed("B", None)).await.unwrap();

    // both sources drift, but only A's change is announced
    write_entry(&repo, "A", "hash-a2", vec![geo_value("renamed-a.example", &[])]).await;
    write_entry(&repo, "B", "hash-b2", vec![geo_value("renamed-b.example", &[])]).await;
    let reported = registry.reconcile_sources(&HashSet::from([source_key("A")])).await;
    assert_eq!(reported, HashSet::from([source_key("A")]));

    // A rebuilt, B untouched by the scoped pass
    let rebuilt_a = registry.get_or_build(&keyed("A", None)).await.unwrap();
    assert!(!Arc::ptr_eq(&a, &rebuilt_a));
    assert!(rebuilt_a.is_match_normalized(&norm("renamed-a.example")));
    let kept_b = registry.get_or_build(&keyed("B", None)).await.unwrap();
    assert!(Arc::ptr_eq(&b, &kept_b));
    assert!(!kept_b.is_match_normalized(&norm("renamed-b.example")));

    // the full heartbeat still catches B's drift
    let drift = registry.reconcile().await;
    assert_eq!(drift, HashSet::from([source_key("B")]));
    let rebuilt_b = registry.get_or_build(&keyed("B", None)).await.unwrap();
    assert!(rebuilt_b.is_match_normalized(&norm("renamed-b.example")));
}

#[tokio::test]
async fn geo_picker_search_filters_and_ranks_before_limiting() {
    use landscape_common::domain::geo::QueryGeoKey;

    let pool = GeoCacheDatabase::ip_mem().await;
    for (name, key) in [
        ("xxx", "XAAA"),
        ("yyy", "AAA-BBB"),
        ("yyy", "AAA"),
        ("xxx", "AAA"),
        ("zzz", "CCC%_"),
        ("aaa-xxx", "BBB"),
    ] {
        sqlx::query("INSERT INTO geo_cache_entries(name, geo_key, content_hash, updated_at) VALUES (?, ?, '', 0)")
            .bind(name).bind(key).execute(&pool).await.unwrap();
    }
    let all = QueryGeoKey { name: None, key: None, q: None, limit: None };
    let repo = super::IpCacheRepository::new(pool);
    let run = async |query: QueryGeoKey| {
        repo.search_keys(&query)
            .await
            .unwrap()
            .into_iter()
            .map(|row| format!("{}/{}", row.name, row.key))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        run(QueryGeoKey {
            q: Some(" aaa ".into()),
            limit: Some(3),
            ..all.clone()
        })
        .await,
        ["xxx/AAA", "yyy/AAA", "yyy/AAA-BBB"]
    );
    assert_eq!(
        run(QueryGeoKey { q: Some("YYY/aaa".into()), ..all.clone() }).await,
        ["yyy/AAA", "yyy/AAA-BBB"]
    );
    assert_eq!(run(QueryGeoKey { q: Some("%_".into()), ..all.clone() }).await, ["zzz/CCC%_"]);
    assert_eq!(
        run(QueryGeoKey {
            name: Some("xxx".into()),
            key: Some("aaa".into()),
            ..all.clone()
        })
        .await,
        ["xxx/AAA", "xxx/XAAA"]
    );
    assert_eq!(run(QueryGeoKey { limit: Some(2), ..all.clone() }).await.len(), 2);
    assert_eq!(run(all).await.len(), 6);
}

#[tokio::test]
async fn geo_picker_attributes_are_distinct_and_scoped_to_the_entry() {
    let repo = repo().await;
    let row = |attrs: &[&str]| rule("aaa.example", DomainMatchType::Domain, attrs);
    let rows = vec![row(&["aaa", "bbb"]), row(&["bbb"]), row(&[]), row(&["@@"])];
    repo.replace_by_name("xxx", "AAA", "h1", rows).await.unwrap();
    repo.replace_by_name("yyy", "AAA", "h2", vec![row(&["zzz"])]).await.unwrap();
    let attrs = repo
        .list_attributes(&GeoFileCacheKey { name: "xxx".into(), key: "aaa".into() })
        .await
        .unwrap();
    assert_eq!(attrs, ["aaa", "bbb"]);
}

#[test]
fn compact_names_preserve_full_and_domain_semantics_across_lengths_and_duplicates() {
    use DomainMatchType::{Domain, Full};
    let mut rules = Vec::new();
    for len in [1, 63, 64, 65, 126, 127, 128, 253, 300] {
        let value = "x".repeat(len);
        rules.push(domain_rule(Full, &value));
        rules.push(domain_rule(Domain, &format!("{}..", value.to_uppercase())));
        rules.push(domain_rule(Full, &value));
        rules.push(domain_rule(Full, &"f".repeat(len)));
    }
    rules.extend(vec![domain_rule(Full, "duplicate"); 100]);
    rules.push(domain_rule(Full, "例子.org"));
    rules.push(domain_rule(Domain, "例子.net"));
    rules.push(domain_rule(Domain, "."));
    let matcher = DomainMatcher::new(rules);
    assert!(matcher.is_match_normalized(""));
    assert!(matcher.is_match_normalized("例子.org"));
    assert!(!matcher.is_match_normalized("例子.net"));
    assert!(matcher.is_match_normalized("duplicate"));
    assert!(!matcher.is_match_normalized("sub.duplicate"));
    for len in [1, 63, 64, 65, 126, 127, 128, 253, 300] {
        let value = "x".repeat(len);
        let full = "f".repeat(len);
        assert!(matcher.is_match_normalized(&value));
        assert!(matcher.is_match_normalized(&format!("例子.{value}")));
        assert!(!matcher.is_match_normalized(&format!("z{value}")));
        assert!(matcher.is_match_normalized(&full));
        assert!(!matcher.is_match_normalized(&format!("sub.{full}")));
    }
}

#[test]
fn compact_names_agree_with_exact_and_label_suffix_reference() {
    use DomainMatchType::{Domain, Full};
    let mut rules = Vec::new();
    let mut exact = HashSet::new();
    let mut suffix = HashSet::new();
    for i in 0..4096 {
        let name = format!("n{i}.{}.test", i % 37);
        let kind = if i % 3 == 0 { Full } else { Domain };
        if kind == Domain {
            suffix.insert(name.clone());
        }
        exact.insert(name.clone());
        rules.push(domain_rule(kind, &name));
    }
    let matcher = DomainMatcher::new(rules);
    for i in 0..5000 {
        for prefix in ["", "sub.", "a..b.", "bad"] {
            let query = format!("{prefix}n{i}.{}.test", i % 37);
            let expected = exact.contains(&query)
                || query.match_indices('.').any(|(pos, _)| suffix.contains(&query[pos + 1..]));
            assert_eq!(matcher.is_match_normalized(&query), expected, "{query}");
        }
    }
}

#[tokio::test]
async fn plain_sql_is_literal_even_for_nuls_and_long_patterns() {
    use DomainMatchType::Plain;
    let repo = repo().await;
    let literal = "a%_\\b";
    let rules = vec![
        rule("abc\0def", Plain, &[]),
        rule(literal, Plain, &[]),
        rule(&"x".repeat(60_000), Plain, &[]),
    ];
    repo.replace_by_name("geosite", "TEST", "hash", rules).await.unwrap();
    assert!(repo.lookup_rules_by_domain("abc").await.unwrap().is_empty());
    let hits = repo.lookup_rules_by_domain("a%_\\b.example").await.unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].domain, literal);
    assert_eq!(repo.lookup_rules_by_domain("abc\0def").await.unwrap().len(), 1);
}

#[tokio::test]
async fn malformed_attribute_sets_are_empty_in_picker_loader_and_matcher() {
    let repo = repo().await;
    let mut rows = Vec::new();
    for raw in [r#"["ghost", 1]"#, r#""ghost""#, r#"{"key":"ghost"}"#, "not json"] {
        rows.push(SiteRuleRow::from_prepared(
            DomainMatchType::Full,
            "bad.example".into(),
            Some(raw.into()),
            true,
        ));
    }
    rows.push(rule("good.example", DomainMatchType::Domain, &["Tag", "a\"b"]));
    repo.replace_by_name("geosite", "TEST", "h", rows).await.unwrap();
    let entry = repo.load_entry("geosite", "TEST").await.unwrap().unwrap();
    assert!(entry.values[..4].iter().all(|rule| rule.attributes.is_empty()));
    assert_eq!(repo.list_attributes(&source_key("TEST")).await.unwrap(), ["Tag", "a\"b"]);
    let registry = SiteMatcherRegistry::new(repo);
    for attr in ["ghost", "tag"] {
        assert!(registry.get_or_build(&geo_key(Some(attr))).await.is_none());
    }
    let valid = registry.get_or_build(&geo_key(Some("a\"b"))).await.unwrap();
    assert!(valid.is_match_normalized("good.example"));
    assert!(!valid.is_match_normalized("bad.example"));
}

#[tokio::test]
async fn paged_site_load_keeps_order_escapes_and_filtered_variants() {
    use DomainMatchType::{Domain, Full, Plain, Regex};
    let repo = repo().await;
    let mut rows = vec![rule("same.example", Full, &["tag"]); 2048];
    rows.push(rule("same.example", Domain, &[]));
    rows.push(rule("a\"b\0c", Plain, &["tag"]));
    rows.push(rule("(", Regex, &["tag"]));
    rows.push(rule(r"^ok\d+\.org$", Regex, &["tag"]));
    repo.replace_by_name("geosite", "TEST", "v1", rows).await.unwrap();
    let (loaded, hash) = repo.load_entry_with_hash("geosite", "TEST").await.unwrap().unwrap();
    assert_eq!(hash, "v1");
    assert_eq!(loaded.values.len(), 2052);
    assert_eq!(loaded.values[2047].match_type, Full);
    assert_eq!(loaded.values[2048].match_type, Domain);
    assert_eq!(loaded.values[2049].value, "a\"b\0c");
    let registry = SiteMatcherRegistry::new(repo);
    let all = registry.get_or_build(&geo_key(None)).await.unwrap();
    let tagged = registry.get_or_build(&geo_key(Some("tag"))).await.unwrap();
    assert!(all.is_match_normalized("sub.same.example"));
    assert!(!tagged.is_match_normalized("sub.same.example"));
    assert!(tagged.is_match_normalized("same.example"));
    assert!(tagged.is_match_normalized("prefix-a\"b\0c"));
    assert!(tagged.is_match_normalized("ok12.org"));
    assert!(!tagged.is_match_normalized("miss.org"));
}

#[tokio::test]
async fn concurrent_cold_builds_and_reconciles_publish_once_and_do_not_resurrect_deletions() {
    let repo = repo().await;
    write_entry(&repo, "TEST", "v1", vec![geo_value("a.org", &[])]).await;
    let registry = SiteMatcherRegistry::new(repo.clone());
    let key = geo_key(None);
    let inverse = GeoConfigKey { inverse: true, ..key.clone() };
    let (a, b) = tokio::join!(registry.get_or_build(&key), registry.get_or_build(&inverse));
    let held = a.unwrap();
    assert!(Arc::ptr_eq(&held, &b.unwrap()));
    let targets = changed_test_key();
    repo.delete_by_name("geosite", "TEST").await.unwrap();
    let (full, scoped) = tokio::join!(registry.reconcile(), registry.reconcile_sources(&targets));
    assert_eq!(full.len() + scoped.len(), 1);
    assert_eq!(registry.materialized_len().await, 0);
    assert!(registry.get_or_build(&key).await.is_none());
    assert!(held.is_match_normalized("a.org"));
}

#[tokio::test]
async fn corrupt_match_type_keeps_previous_variants_until_repaired() {
    let pool = GeoCacheDatabase::site_mem().await;
    let repo = SiteCacheRepository::new(pool.clone());
    write_entry(&repo, "TEST", "v1", vec![geo_value("old.org", &["tag"])]).await;
    let registry = SiteMatcherRegistry::new(repo.clone());
    let key = geo_key(Some("tag"));
    let held = registry.get_or_build(&key).await.unwrap();
    write_entry(&repo, "TEST", "v2", vec![geo_value("invalid.org", &[])]).await;
    sqlx::query("UPDATE geo_site_rules SET match_type = 99").execute(&pool).await.unwrap();
    assert!(repo.load_entry("geosite", "TEST").await.is_err());
    assert!(registry.reconcile().await.is_empty());
    assert!(Arc::ptr_eq(&held, &registry.get_or_build(&key).await.unwrap()));
    write_entry(&repo, "TEST", "v3", vec![geo_value("new.org", &["tag"])]).await;
    assert_eq!(registry.reconcile().await, changed_test_key());
    assert!(registry.get_or_build(&key).await.unwrap().is_match_normalized("new.org"));
}

#[tokio::test]
async fn notification_waits_for_an_in_flight_cold_read_before_removing_it() {
    let pool = GeoCacheDatabase::site_mem().await;
    let repo = SiteCacheRepository::new(pool.clone());
    write_entry(&repo, "TEST", "v1", vec![geo_value("a.org", &[])]).await;
    let registry = SiteMatcherRegistry::new(repo.clone());
    let key = geo_key(None);
    let targets = changed_test_key();

    // The one-connection pool queues the read, then the delete. An event
    // arriving before the cold build publishes must still examine its key.
    let hold = pool.acquire().await.unwrap();
    let mut cold = std::pin::pin!(registry.get_or_build(&key));
    let mut delete = std::pin::pin!(repo.delete_by_name("geosite", "TEST"));
    let mut notify = std::pin::pin!(registry.reconcile_sources(&targets));
    assert!(futures_util::poll!(&mut cold).is_pending());
    assert!(futures_util::poll!(&mut delete).is_pending());
    assert!(futures_util::poll!(&mut notify).is_pending());
    drop(hold);
    let (held, deleted, changed) = tokio::join!(cold, delete, notify);
    assert!(held.unwrap().is_match_normalized("a.org"));
    assert!(deleted.unwrap());
    assert_eq!(changed, targets);
    assert_eq!(registry.materialized_len().await, 0);
}

#[tokio::test]
async fn concurrent_wal_replacements_keep_hash_and_pages_in_one_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let pool = GeoCacheDatabase::open_site(dir.path()).await.unwrap();
    let repo = SiteCacheRepository::new(pool);
    let replace = async |hash: &str| {
        let rows = vec![rule(hash, DomainMatchType::Domain, &[]); 2050];
        repo.replace_by_name("geosite", "TEST", hash, rows).await.unwrap();
    };
    replace("old").await;
    let read = async {
        for _ in 0..4 {
            let (entry, hash) =
                repo.load_entry_with_hash("geosite", "TEST").await.unwrap().unwrap();
            assert_eq!(entry.values.len(), 2050);
            assert!(entry.values.iter().all(|row| row.value == hash));
        }
    };
    tokio::join!(read, replace("first"), replace("second"));
}
