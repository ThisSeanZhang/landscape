use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};

use futures_util::TryStreamExt;
use landscape_common::{
    database::error::DbError,
    domain::dns::rule::DomainMatchType,
    domain::geo::{
        ADGUARD_SHARED_EXCEPTION, GEO_SITE_EXCEPTION_ATTRIBUTE, GeoDomainConfig, GeoFileCacheKey,
        GeoSiteFileConfig, QueryGeoKey, site_attributes_from_json, site_attributes_to_json,
        site_pattern_is_valid,
    },
};
use serde::Deserialize;
use sqlx::{QueryBuilder, Row, Sqlite, SqliteConnection, SqlitePool};
use tokio::sync::mpsc;

use super::db::{CacheTable, EntryWrite, entry_header};
use super::{CacheWriteOutcome, DomainMatcher, db_err, matcher::MatcherBuilder};

/// 500 rows x 6 bound columns = 3000 parameters, below SQLite's 32766 limit.
const INSERT_BATCH: usize = 500;

/// Row of a full-content replace; non-Regex `domain` must be pre-normalized
/// (lowercase, no trailing dot), Regex stored verbatim.
#[derive(Debug, Clone)]
pub struct SiteRuleRow {
    pub match_type: DomainMatchType,
    pub domain: String,
    pub attributes_json: Option<String>,
    pub pattern_valid: bool,
}

impl SiteRuleRow {
    /// Direct/upload path: derive the cache-ready fields from raw rule data.
    ///
    /// `pattern_valid` guards the REGEXP arm of the lookup query, which
    /// errors the whole statement on an uncompilable pattern: invalid Regex
    /// rules must simply never match, not break lookups.
    pub fn new(match_type: DomainMatchType, domain: String, attributes: HashSet<String>) -> Self {
        let pattern_valid = site_pattern_is_valid(&match_type, &domain);
        let attributes_json =
            site_attributes_to_json(attributes.iter().map(String::as_str)).ok().flatten();
        Self { match_type, domain, attributes_json, pattern_valid }
    }

    /// Snapshot path: the build stage already validated and encoded the row.
    pub fn from_prepared(
        match_type: DomainMatchType,
        domain: String,
        attributes_json: Option<String>,
        pattern_valid: bool,
    ) -> Self {
        Self { match_type, domain, attributes_json, pattern_valid }
    }
}

/// Events used to stream one `(name, geo_key)` replacement without holding a
/// full rule list in memory. `Begin` opens the per-key transaction, `Rules`
/// append bounded batches, and `End` commits it. Dropping the sender before
/// `End` rolls the transaction back.
#[derive(Debug)]
pub enum SiteCacheStreamEvent {
    Begin { key: String, content_hash: String },
    Rules(Vec<SiteRuleRow>),
    End,
}

#[derive(Debug, Clone)]
pub struct SiteRuleHit {
    pub key: GeoFileCacheKey,
    pub match_type: DomainMatchType,
    pub domain: String,
    pub attributes: HashSet<String>,
}

// `DomainMatchType` discriminants align with the dat file encoding.
fn match_type_to_i32(match_type: DomainMatchType) -> i32 {
    match_type as i32
}

fn decode_match_type(value: i32) -> Result<DomainMatchType, DbError> {
    match value {
        0 => Ok(DomainMatchType::Plain),
        1 => Ok(DomainMatchType::Regex),
        2 => Ok(DomainMatchType::Domain),
        3 => Ok(DomainMatchType::Full),
        _ => Err(DbError::Internal("invalid match_type in geo site cache".to_string())),
    }
}

/// `"www.a.b.c"` → `["www.a.b.c", "a.b.c", "b.c", "c"]`.
pub(super) fn suffix_candidates(domain: &str) -> Vec<&str> {
    std::iter::once(domain)
        .chain(domain.match_indices('.').map(|(i, _)| &domain[i + 1..]))
        .collect()
}

/// SQLx otherwise copies each value and sends each row across the worker
/// channel separately. A page groups rules by type and attribute set, with
/// a JSON string array for lossless framing (including quotes and NULs).
const RULE_PAGE: i64 = 2048;

pub(super) struct MatcherBatch {
    kind: DomainMatchType,
    attributes: HashSet<String>,
    count: usize,
    domains: String,
}

impl MatcherBatch {
    fn is_exception(&self) -> bool {
        self.attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE)
    }

    fn matches(&self, attribute: Option<&str>) -> bool {
        !self.is_exception() && attribute.is_none_or(|attr| self.attributes.contains(attr))
    }

    pub(super) fn compile(
        batches: &[Self],
        attribute: Option<&str>,
    ) -> Result<Option<DomainMatcher>, DbError> {
        let rules = batches.iter().filter(|batch| batch.matches(attribute));
        let matcher = Self::compile_selected(rules)?;
        let is_shared = |batch: &&Self| {
            batch.is_exception() && batch.attributes.contains(ADGUARD_SHARED_EXCEPTION)
        };
        let shared = Self::compile_selected(batches.iter().filter(is_shared))?;
        // Exception-only companions can narrow a sibling, but cannot be
        // matched (or inverted) on their own.
        if matcher.is_none() && (shared.is_none() || attribute.is_some()) {
            return Ok(None);
        }
        // Exceptions apply to the whole key, whatever the attribute filter.
        let exceptions =
            Self::compile_selected(batches.iter().filter(|b| b.is_exception() && !is_shared(b)))?;
        Ok(Some(matcher.unwrap_or_default().with_exceptions(exceptions, shared)))
    }

    fn compile_selected<'b>(
        selected: impl Iterator<Item = &'b Self> + Clone,
    ) -> Result<Option<DomainMatcher>, DbError> {
        #[derive(Deserialize)]
        struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

        let mut selected = selected.peekable();
        if selected.peek().is_none() {
            return Ok(None);
        }
        let mut count = 0;
        let mut bytes = 0;
        for batch in selected.clone() {
            if matches!(batch.kind, DomainMatchType::Domain | DomainMatchType::Full) {
                count += batch.count;
                bytes += batch.domains.len();
            }
        }
        let mut builder = MatcherBuilder::new(count, bytes);
        for batch in selected {
            let values: Vec<Text<'_>> = serde_json::from_str(&batch.domains)
                .map_err(|err| DbError::Internal(format!("invalid geo site batch: {err}")))?;
            for Text(value) in values {
                builder.push(&batch.kind, value);
            }
        }
        builder.finish().map_err(DbError::Internal)
    }
}

/// Parsed geosite rules cache, one `(name, geo_key)` per entry.
#[derive(Clone)]
pub struct SiteCacheRepository {
    pool: SqlitePool,
}

impl SiteCacheRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// Atomically replace every rule of one `(name, geo_key)`. A matching
    /// content hash skips the write entirely.
    pub async fn replace_by_name(
        &self,
        name: &str,
        geo_key: &str,
        content_hash: &str,
        rules: Vec<SiteRuleRow>,
    ) -> Result<CacheWriteOutcome, DbError> {
        let mut write =
            EntryWrite::begin(&self.pool, CacheTable::Site, name, geo_key, content_hash).await?;
        if let Some((tx, id, base)) = write.chunk(rules.len())? {
            insert_rule_chunk(tx, id, base, rules).await?;
        }
        write.finish().await
    }

    /// Stream a sequence of per-key replacements. Each `Begin`/`Rules`/`End`
    /// group is committed independently, matching `replace_by_name` semantics.
    pub async fn replace_stream(
        &self,
        name: &str,
        mut rx: mpsc::Receiver<SiteCacheStreamEvent>,
    ) -> Result<HashMap<String, CacheWriteOutcome>, DbError> {
        let mut outcomes = HashMap::new();
        let mut current: Option<(String, EntryWrite)> = None;

        while let Some(event) = rx.recv().await {
            match event {
                SiteCacheStreamEvent::Begin { key, content_hash } => {
                    if current.is_some() {
                        return Err(DbError::Internal(
                            "geo site cache stream received Begin before End".to_string(),
                        ));
                    }
                    let key = key.to_ascii_uppercase();
                    let write =
                        EntryWrite::begin(&self.pool, CacheTable::Site, name, &key, &content_hash)
                            .await?;
                    current = Some((key, write));
                }
                SiteCacheStreamEvent::Rules(rules) => {
                    let Some((_, write)) = current.as_mut() else {
                        return Err(DbError::Internal(
                            "geo site cache stream received Rules before Begin".to_string(),
                        ));
                    };
                    if let Some((tx, id, base)) = write.chunk(rules.len())? {
                        insert_rule_chunk(tx, id, base, rules).await?;
                    }
                }
                SiteCacheStreamEvent::End => {
                    let Some((key, write)) = current.take() else {
                        return Err(DbError::Internal(
                            "geo site cache stream received End before Begin".to_string(),
                        ));
                    };
                    outcomes.insert(key, write.finish().await?);
                }
            }
        }

        if current.is_some() {
            return Err(DbError::Internal("geo site cache stream closed before End".to_string()));
        }
        Ok(outcomes)
    }

    /// Content hashes for every cached key under one source name.
    pub async fn entry_hashes_for_name(
        &self,
        name: &str,
    ) -> Result<HashMap<String, String>, DbError> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT geo_key, content_hash FROM geo_cache_entries WHERE name = ?")
                .bind(name)
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(rows.into_iter().collect())
    }

    /// Semantic match for one normalized lowercase domain across all
    /// entries: Domain (self or dot-suffix), Full (exact), Plain (literal
    /// substring), Regex (SQL REGEXP from the sqlx `regexp` feature,
    /// sharing the Rust `regex` engine used by the DNS matcher). Empty Plain
    /// and Regex patterns and invalid Regex rows never match.
    pub async fn lookup_rules_by_domain(
        &self,
        normalized: &str,
    ) -> Result<Vec<SiteRuleHit>, DbError> {
        let mut builder: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT e.name, e.geo_key, r.match_type, r.domain, r.attributes \
             FROM geo_site_rules AS r JOIN geo_cache_entries AS e ON e.id = r.entry_id \
             WHERE (r.match_type = 2 AND r.domain IN (",
        );
        {
            let mut separated = builder.separated(", ");
            for candidate in suffix_candidates(normalized) {
                separated.push_bind(candidate);
            }
        }
        builder.push(")) OR (r.match_type = 3 AND r.domain = ");
        builder.push_bind(normalized);
        // Keep SQLite LIKE's ASCII case folding, but match literal bytes,
        // including NULs, without constructing or escaping a pattern per row.
        builder.push(") OR (r.match_type = 0 AND r.domain <> '' AND instr(lower(");
        builder.push_bind(normalized);
        builder.push(
            "), lower(r.domain)) > 0) OR (r.match_type = 1 AND \
             CASE WHEN r.pattern_valid AND r.domain <> '' THEN ",
        );
        // CASE WHEN guarantees pattern_valid is checked before REGEXP:
        // SQLite does not promise AND-term evaluation order, and one
        // uncompilable pattern must not error the whole query.
        builder.push_bind(normalized);
        builder.push(" REGEXP r.domain ELSE 0 END) ORDER BY e.name, e.geo_key, r.seq");

        let mut rows = builder.build().fetch(&self.pool);
        let mut hits = Vec::new();
        while let Some(row) = rows.try_next().await.map_err(db_err)? {
            hits.push(SiteRuleHit {
                key: GeoFileCacheKey {
                    name: row.try_get(0).map_err(db_err)?,
                    key: row.try_get(1).map_err(db_err)?,
                },
                match_type: decode_match_type(row.try_get(2).map_err(db_err)?)?,
                domain: row.try_get(3).map_err(db_err)?,
                attributes: site_attributes_from_json(row.try_get(4).map_err(db_err)?),
            });
        }
        Ok(hits)
    }

    /// `content_hash` of one entry, `None` if missing; single-row probe for
    /// drift detection without re-reading rule rows.
    pub async fn load_entry_hash(
        &self,
        name: &str,
        geo_key: &str,
    ) -> Result<Option<String>, DbError> {
        sqlx::query_scalar(
            "SELECT content_hash FROM geo_cache_entries WHERE name = ? AND geo_key = ?",
        )
        .bind(name)
        .bind(geo_key)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)
    }

    /// Keep the header and all pages on one SQLite snapshot. In particular,
    /// a concurrent replace must never label new rows with an old hash.
    pub(super) async fn load_matcher_batches(
        &self,
        source: &GeoFileCacheKey,
        filters: &[Option<String>],
    ) -> Result<Option<(String, Vec<MatcherBatch>)>, DbError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some((entry_id, hash)) = entry_header(&mut tx, &source.name, &source.key).await? else {
            return Ok(None);
        };

        let need_attributes = filters.iter().any(Option::is_some);
        let include_all = filters.iter().any(Option::is_none);
        let exception = format!("\"{GEO_SITE_EXCEPTION_ATTRIBUTE}\"");
        let mut batches = Vec::new();
        let mut start = i64::MIN;
        loop {
            // Limit before GROUP BY so SQLite only needs a page of scratch
            // space. The PK supports seeking straight to the next page.
            // Exceptions keep their attributes even when no filter needs them.
            let mut rows = sqlx::query(
                "SELECT max(seq), count(*), match_type, attrs, json_group_array(domain)
                 FROM (SELECT seq, match_type, domain,
                              CASE WHEN ? OR instr(attributes, ?) THEN attributes END AS attrs
                       FROM geo_site_rules WHERE entry_id = ? AND seq >= ?
                       AND (? OR attributes IS NOT NULL OR match_type NOT BETWEEN 0 AND 3)
                       ORDER BY seq LIMIT ?)
                 GROUP BY match_type, attrs",
            )
            .bind(need_attributes)
            .bind(&exception)
            .bind(entry_id)
            .bind(start)
            .bind(include_all)
            .bind(RULE_PAGE)
            .fetch(&mut *tx);
            let mut read = 0;
            let mut last = start;
            while let Some(row) = rows.try_next().await.map_err(db_err)? {
                last = last.max(row.try_get::<i64, _>(0).map_err(db_err)?);
                let count: i64 = row.try_get(1).map_err(db_err)?;
                read += count;
                let kind = decode_match_type(row.try_get(2).map_err(db_err)?)?;
                let attributes = site_attributes_from_json(row.try_get(3).map_err(db_err)?);
                if include_all
                    || attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE)
                    || filters.iter().flatten().any(|attr| attributes.contains(attr))
                {
                    batches.push(MatcherBatch {
                        kind,
                        attributes,
                        count: count as usize,
                        domains: row.try_get(4).map_err(db_err)?,
                    });
                }
            }
            if read < RULE_PAGE || last == i64::MAX {
                break;
            }
            start = last + 1;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(Some((hash, batches)))
    }

    /// [`Self::load_entry`] plus the entry's current `content_hash`.
    pub async fn load_entry_with_hash(
        &self,
        name: &str,
        geo_key: &str,
    ) -> Result<Option<(GeoDomainConfig, String)>, DbError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some((entry_id, content_hash)) = entry_header(&mut tx, name, geo_key).await? else {
            return Ok(None);
        };
        // Public callers need every rule in sequence order, including
        // duplicates. Decode one page at a time into the final output.
        let mut values = Vec::new();
        let mut start = i64::MIN;
        loop {
            let row = sqlx::query(
                "SELECT max(seq), json_group_array(json_array(match_type, domain, attributes))
                 FROM (SELECT seq, match_type, domain, attributes FROM geo_site_rules
                       WHERE entry_id = ? AND seq >= ? ORDER BY seq LIMIT ?)",
            )
            .bind(entry_id)
            .bind(start)
            .bind(RULE_PAGE)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            let Some(last) = row.try_get::<Option<i64>, _>(0).map_err(db_err)? else {
                break;
            };
            let rules: Vec<(i32, String, Option<String>)> =
                serde_json::from_str(row.try_get(1).map_err(db_err)?)
                    .map_err(|err| DbError::Internal(format!("invalid geo site batch: {err}")))?;
            let count = rules.len();
            values.reserve(count);
            for (kind, value, attributes) in rules {
                values.push(GeoSiteFileConfig {
                    match_type: decode_match_type(kind)?,
                    value,
                    attributes: site_attributes_from_json(attributes.as_deref()),
                });
            }
            if count < RULE_PAGE as usize || last == i64::MAX {
                break;
            }
            start = last + 1;
        }
        tx.commit().await.map_err(db_err)?;

        Ok(Some((
            GeoDomainConfig {
                name: name.to_string(),
                key: geo_key.to_string(),
                values,
            },
            content_hash,
        )))
    }

    /// Full rule list of one entry; entries with zero rules still yield
    /// `Some` with an empty `values`.
    pub async fn load_entry(
        &self,
        name: &str,
        geo_key: &str,
    ) -> Result<Option<GeoDomainConfig>, DbError> {
        Ok(self.load_entry_with_hash(name, geo_key).await?.map(|(config, _)| config))
    }

    pub async fn list_attributes(&self, key: &GeoFileCacheKey) -> Result<Vec<String>, DbError> {
        // Decode each distinct set with the same all-or-nothing rules as
        // the loader. json_each alone also accepts scalars and mixed arrays.
        let mut rows = sqlx::query(
            "SELECT DISTINCT r.attributes FROM geo_cache_entries AS e
             JOIN geo_site_rules AS r ON r.entry_id = e.id
             WHERE e.name = ? AND e.geo_key = ? AND r.attributes IS NOT NULL",
        )
        .bind(&key.name)
        .bind(key.key.to_ascii_uppercase())
        .fetch(&self.pool);
        let mut attrs = BTreeSet::new();
        while let Some(row) = rows.try_next().await.map_err(db_err)? {
            attrs.extend(site_attributes_from_json(row.try_get(0).map_err(db_err)?));
        }
        // A marker, not something to filter by.
        attrs.remove(GEO_SITE_EXCEPTION_ATTRIBUTE);
        attrs.remove(ADGUARD_SHARED_EXCEPTION);
        Ok(attrs.into_iter().collect())
    }

    pub async fn keys_for_name(&self, name: &str) -> Result<Vec<GeoFileCacheKey>, DbError> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT name, geo_key FROM geo_cache_entries WHERE name = ?")
                .bind(name)
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(rows.into_iter().map(|(name, key)| GeoFileCacheKey { name, key }).collect())
    }

    pub async fn search_keys(&self, query: &QueryGeoKey) -> Result<Vec<GeoFileCacheKey>, DbError> {
        super::search_keys(&self.pool, query).await
    }

    pub async fn list_keys(&self) -> Result<Vec<GeoFileCacheKey>, DbError> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT name, geo_key FROM geo_cache_entries")
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(rows.into_iter().map(|(name, key)| GeoFileCacheKey { name, key }).collect())
    }

    pub async fn has_name(&self, name: &str) -> Result<bool, DbError> {
        let found: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM geo_cache_entries WHERE name = ? LIMIT 1")
                .bind(name)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(found.is_some())
    }

    /// Delete one entry; child rules go through the FK cascade.
    pub async fn delete_by_name(&self, name: &str, geo_key: &str) -> Result<bool, DbError> {
        let result = sqlx::query("DELETE FROM geo_cache_entries WHERE name = ? AND geo_key = ?")
            .bind(name)
            .bind(geo_key)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }
}

async fn insert_rule_chunk(
    tx: &mut SqliteConnection,
    entry_id: i64,
    seq_base: i64,
    rules: Vec<SiteRuleRow>,
) -> Result<(), DbError> {
    // Move the strings into SQLx; borrowed arguments would be copied when
    // the command is handed to the SQLite worker.
    let mut rules = rules.into_iter().enumerate();
    let mut builder: QueryBuilder<Sqlite> = QueryBuilder::new(
        "INSERT INTO geo_site_rules (entry_id, seq, match_type, domain, attributes, pattern_valid) ",
    );
    while rules.len() != 0 {
        let full_batch = rules.len() >= INSERT_BATCH;
        builder.push_values(rules.by_ref().take(INSERT_BATCH), |mut row, (offset, rule)| {
            row.push_bind(entry_id)
                .push_bind(seq_base + offset as i64)
                .push_bind(match_type_to_i32(rule.match_type))
                .push_bind(rule.domain)
                .push_bind(rule.attributes_json)
                .push_bind(rule.pattern_valid);
        });
        // Don't fill the statement cache with different tail batch sizes.
        builder.build().persistent(full_batch).execute(&mut *tx).await.map_err(db_err)?;
        builder.reset();
    }
    Ok(())
}
