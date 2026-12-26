use std::{
    fs::File,
    io::{BufReader, Read},
    path::Path,
};

use landscape_common::domain::geo::{
    AdguardKey, GeoConfigError, GeoError, GeoServiceError, GeoSiteFileConfig, normalize_adguard_key,
};
use landscape_protobuf::{
    GeoSiteStream, GeoSiteStreamEvent, GeoSnapshotError, SiteSnapshotReader, SiteSnapshotWriter,
    adguard::stream_adguard_keys_with_fallback, geo_snapshot::MAX_KEY_BYTES,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone, Default)]
pub struct SiteSnapshotBuildSummary {
    pub entries: usize,
    pub skipped_keys: Vec<AdguardKey>,
}

pub fn build_dat_snapshot_reader<R: Read>(
    reader: R,
    final_path: &Path,
    source_id: Uuid,
    cancel: &CancellationToken,
) -> Result<SiteSnapshotBuildSummary, GeoError> {
    let mut writer = SiteSnapshotWriter::create(final_path, source_id)
        .map_err(|error| snapshot_error("create site snapshot", error))?;
    let mut current_key = false;
    let mut entries = 0usize;

    for event in GeoSiteStream::new(reader) {
        if cancel.is_cancelled() {
            return Err(GeoError::Service(GeoServiceError::TaskCancelled));
        }
        match event? {
            GeoSiteStreamEvent::EntryStart { country_code } => {
                if current_key {
                    return Err(GeoError::Config(GeoConfigError::SiteDatDecodeError));
                }
                writer
                    .start_key(&country_code)
                    .map_err(|error| snapshot_error("start snapshot key", error))?;
                current_key = true;
            }
            GeoSiteStreamEvent::Domain { match_type, value, attributes } => {
                if !current_key {
                    return Err(GeoError::Config(GeoConfigError::SiteDatDecodeError));
                }
                writer
                    .write_rule_iter(match_type, &value, attributes.iter().map(String::as_str))
                    .map_err(|error| snapshot_error("write site snapshot rule", error))?;
            }
            GeoSiteStreamEvent::EntryEnd => {
                if !current_key {
                    return Err(GeoError::Config(GeoConfigError::SiteDatDecodeError));
                }
                writer.end_key().map_err(|error| snapshot_error("finish snapshot key", error))?;
                current_key = false;
                entries += 1;
            }
        }
    }

    if current_key {
        return Err(GeoError::Config(GeoConfigError::SiteDatDecodeError));
    }
    writer.finish().map_err(|error| snapshot_error("finish site snapshot", error))?;
    Ok(SiteSnapshotBuildSummary { entries, skipped_keys: Vec::new() })
}

/// Distinguishes multi-key imports from old single-key snapshots, even when
/// the list happens to contain ordinary domains only.
pub(super) const ADGUARD_REVISION: u32 = u32::from_le_bytes(*b"ADG1");

pub fn build_adguard_snapshot_file(
    source_path: &Path,
    final_path: &Path,
    source_id: Uuid,
    key: &str,
    cancel: &CancellationToken,
) -> Result<SiteSnapshotBuildSummary, GeoError> {
    let key = normalize_adguard_key(key);
    let max_suffix_bytes = (MAX_KEY_BYTES as usize)
        .checked_sub(key.len())
        .ok_or_else(|| snapshot_error("AdGuard base key", GeoSnapshotError::KeyTooLong))?;
    let reader = File::open(source_path).map(BufReader::new).map_err(|error| {
        GeoError::Service(GeoServiceError::raw_dat_read_failed(format_args!(
            "open AdGuard source: {error}"
        )))
    })?;
    let stop = || cancel.is_cancelled();
    let mut writer =
        SiteSnapshotWriter::create_with_revision(final_path, source_id, ADGUARD_REVISION)
            .map_err(|error| snapshot_error("create AdGuard snapshot", error))?;
    let mut current = None;
    let mut entries = 0;
    let mut emit = |part: AdguardKey, rule: GeoSiteFileConfig| -> Result<(), GeoError> {
        if current != Some(part) {
            if current.is_some() {
                writer.end_key().map_err(|e| snapshot_error("finish AdGuard key", e))?;
            }
            writer
                .start_key(&format!("{key}{}", part.suffix()))
                .map_err(|e| snapshot_error("start AdGuard key", e))?;
            current = Some(part);
            entries += 1;
        }
        writer
            .write_rule_iter(
                rule.match_type,
                &rule.value,
                rule.attributes.iter().map(String::as_str),
            )
            .map_err(|e| snapshot_error("write AdGuard rule", e))
    };

    // The writer atomically replaces final_path at finish. A failed pattern
    // set can still read its previous good version while other keys update.
    let skipped_keys = stream_adguard_keys_with_fallback(
        reader,
        stop,
        max_suffix_bytes,
        &mut emit,
        |preserve, emit| {
            if !final_path.exists() {
                return Ok(());
            }
            let previous = SiteSnapshotReader::open(final_path)
                .map_err(|e| snapshot_error("read previous AdGuard snapshot", e))?;
            if previous.metadata().source_id == source_id
                && previous.metadata().importer_revision == ADGUARD_REVISION
            {
                for &part in preserve {
                    let name = format!("{key}{}", part.suffix());
                    if previous.index().get(&name).is_none() {
                        continue;
                    }
                    let mut old = previous
                        .open_key(&name)
                        .map_err(|e| snapshot_error("open previous AdGuard key", e))?;
                    while let Some(rule) = old
                        .next_rule()
                        .map_err(|e| snapshot_error("copy previous AdGuard key", e))?
                    {
                        emit(
                            part,
                            GeoSiteFileConfig {
                                match_type: rule.match_type,
                                value: rule.value,
                                attributes: rule.attributes.into_iter().collect(),
                            },
                        )?;
                    }
                }
            }
            Ok(())
        },
    )?;
    if current.is_some() {
        writer.end_key().map_err(|e| snapshot_error("finish AdGuard key", e))?;
    }
    if stop() {
        return Err(GeoError::Service(GeoServiceError::TaskCancelled));
    }
    writer.finish().map_err(|error| snapshot_error("finish AdGuard snapshot", error))?;
    Ok(SiteSnapshotBuildSummary { entries, skipped_keys })
}

#[track_caller]
fn snapshot_error(context: &str, error: GeoSnapshotError) -> GeoError {
    GeoError::Service(GeoServiceError::raw_dat_read_failed(format_args!("{context}: {error}")))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use landscape_common::domain::dns::rule::DomainMatchType;
    use landscape_protobuf::{GeoSnapshotRule, SiteSnapshotReader};
    use tempfile::tempdir;
    use uuid::Uuid;

    use super::{build_adguard_snapshot_file, build_dat_snapshot_reader};

    fn push_varint(output: &mut Vec<u8>, mut value: u64) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            output.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn push_len_field(output: &mut Vec<u8>, field: u8, bytes: &[u8]) {
        push_varint(output, u64::from(field << 3 | 2));
        push_varint(output, bytes.len() as u64);
        output.extend_from_slice(bytes);
    }

    fn encode_domain(match_type: DomainMatchType, value: &str, attributes: &[&str]) -> Vec<u8> {
        let mut domain = Vec::new();
        push_varint(&mut domain, 1 << 3);
        push_varint(
            &mut domain,
            match match_type {
                DomainMatchType::Plain => 0,
                DomainMatchType::Regex => 1,
                DomainMatchType::Domain => 2,
                DomainMatchType::Full => 3,
            },
        );
        push_len_field(&mut domain, 2, value.as_bytes());
        for attribute in attributes {
            let mut encoded_attribute = Vec::new();
            push_len_field(&mut encoded_attribute, 1, attribute.as_bytes());
            push_len_field(&mut domain, 3, &encoded_attribute);
        }
        domain
    }

    fn encode_geosite(country_code: &str, domains: &[(DomainMatchType, &str, &[&str])]) -> Vec<u8> {
        let mut entry = Vec::new();
        push_len_field(&mut entry, 1, country_code.as_bytes());
        for (match_type, value, attributes) in domains {
            let domain = encode_domain(match_type.clone(), value, attributes);
            push_len_field(&mut entry, 2, &domain);
        }
        entry
    }

    fn read_all(path: &std::path::Path) -> Vec<(String, Vec<GeoSnapshotRule>)> {
        let reader = SiteSnapshotReader::open(path).unwrap();
        reader
            .index()
            .iter()
            .map(|entry| {
                let mut key_reader = reader.open_key(&entry.key).unwrap();
                let mut rules = Vec::new();
                while let Some(rule) = key_reader.next_rule().unwrap() {
                    rules.push(rule);
                }
                (entry.key.clone(), rules)
            })
            .collect()
    }

    #[test]
    fn dat_file_becomes_a_site_snapshot() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("site.snap");
        let dat_path = dir.path().join("site.dat");
        let source_id = Uuid::new_v4();
        let mut dat = Vec::new();
        let entry = encode_geosite(
            "CN",
            &[
                (DomainMatchType::Domain, "Example.COM.", &["z", "a"]),
                (DomainMatchType::Full, "WWW.Example.com", &[]),
            ],
        );
        push_len_field(&mut dat, 1, &entry);

        fs::write(&dat_path, &dat).unwrap();
        let file = fs::File::open(&dat_path).unwrap();

        let cancel = tokio_util::sync::CancellationToken::new();
        let summary = build_dat_snapshot_reader(file, &path, source_id, &cancel).unwrap();
        assert_eq!(summary.entries, 1);

        let reader = SiteSnapshotReader::open(&path).unwrap();
        assert_eq!(reader.metadata().source_id, source_id);
        let values = read_all(&path);
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].0, "CN");
        assert_eq!(
            values[0].1,
            vec![
                GeoSnapshotRule {
                    match_type: DomainMatchType::Domain,
                    value: "example.com".to_string(),
                    attributes: vec!["a".to_string(), "z".to_string()],
                },
                GeoSnapshotRule {
                    match_type: DomainMatchType::Full,
                    value: "www.example.com".to_string(),
                    attributes: Vec::new(),
                },
            ]
        );
    }

    #[test]
    fn adguard_file_applies_negatives_and_deduplicates() {
        let dir = tempdir().unwrap();
        let source_path = dir.path().join("adguard.txt");
        let snapshot_path = dir.path().join("adguard.snap");
        fs::write(
            &source_path,
            b"||ads.example.com^\n@@||allowed.example.com^\n||safe.example^\nsafe.example\n",
        )
        .unwrap();
        let cancel = tokio_util::sync::CancellationToken::new();
        build_adguard_snapshot_file(
            &source_path,
            &snapshot_path,
            Uuid::new_v4(),
            "my-list",
            &cancel,
        )
        .unwrap();

        let values = read_all(&snapshot_path);
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].0, "MY-LIST");
        assert_eq!(
            values[0].1.iter().map(|rule| rule.value.as_str()).collect::<Vec<_>>(),
            vec!["ads.example.com", "safe.example"]
        );
        assert_eq!(values[1].0, "MY-LIST-ALLOW");
        assert_eq!(values[1].1.len(), 1);
        assert_eq!(values[1].1[0].value, "allowed.example.com");
        assert!(values[1].1[0].attributes.is_empty());
    }

    #[test]
    fn adguard_keys_are_stable_and_empty_groups_disappear() {
        let dir = tempdir().unwrap();
        let raw = dir.path().join("rules");
        let snap = dir.path().join("rules.snap");
        let id = Uuid::new_v4();
        let build = |input: &str| {
            fs::write(&raw, input).unwrap();
            let summary =
                build_adguard_snapshot_file(&raw, &snap, id, "   my-list  ", &Default::default())
                    .unwrap();
            let reader = SiteSnapshotReader::open(&snap).unwrap();
            assert_eq!(reader.metadata().importer_revision, super::ADGUARD_REVISION);
            assert_eq!(summary.entries, reader.index().len());
            assert!(reader.index().iter().all(|entry| entry.item_count != 0));
            reader.index().content_hashes()
        };
        let old = build("||example.com^\n0.0.0.0 old.test\n@@||ok.example.com^\n");
        let full = build(
            "||example.com^\n0.0.0.0 old.test\n@@||ok.example.com^\n\
            |one.test^\n||ad*.test^\n@@||static*.example.com^\n/^video[0-9]\\.test$/\n",
        );
        assert_eq!(full.len(), 5);
        assert_eq!(old["MY-LIST"], full["MY-LIST"]);
        let allow = build("@@||ok.example.com^\n");
        assert_eq!(allow.len(), 1);
        assert_eq!(allow["MY-LIST-ALLOW"], old["MY-LIST-ALLOW"]);
        assert!(build("! No active rules\n").is_empty());
    }

    #[test]
    fn adguard_overlong_suffixes_do_not_prevent_refreshing_other_keys() {
        use landscape_common::domain::geo::AdguardKey;

        let dir = tempdir().unwrap();
        let raw = dir.path().join("rules");
        let snap = dir.path().join("rules.snap");
        let id = Uuid::new_v4();
        let build = |base: &str, input: &str| {
            fs::write(&raw, input).unwrap();
            build_adguard_snapshot_file(&raw, &snap, id, base, &Default::default())
        };
        let all = "||new.test^\n|exact.test^\n||ad*.test^\n||log*.test^\n/^video\\.test$/\n@@||safe.test^";
        let base = "a".repeat(4087);
        assert_eq!(build(&base, all).unwrap().entries, 5);

        // Count bytes after trimming and ASCII uppercasing, including the suffix.
        let base = "ß".repeat(2044);
        build(&base, "||old.test^").unwrap();
        let summary = build(&format!(" {base} "), all).unwrap();
        assert_eq!(summary.skipped_keys, [AdguardKey::Wildcard]);
        assert_eq!(summary.entries, 4);
        let reader = SiteSnapshotReader::open(&snap).unwrap();
        for suffix in ["", "-EXACT", "-REGEX", "-ALLOW"] {
            assert!(reader.index().get(&format!("{base}{suffix}")).is_some());
        }
        assert_eq!(reader.open_key(&base).unwrap().next_rule().unwrap().unwrap().value, "new.test");

        // An unexportable block must not leave an exception-only companion.
        let summary = build(&base, "||ad*.test^\n@@/^ad1\\.test$/").unwrap();
        assert_eq!(summary.entries, 1);
        assert_eq!(read_all(&snap)[0].0, format!("{base}-ALLOW"));

        let base = "a".repeat(4096);
        let summary = build(&base, all).unwrap();
        assert_eq!(summary.entries, 1);
        assert_eq!(summary.skipped_keys.len(), 4);
        let old = fs::read(&snap).unwrap();
        assert!(build(&"a".repeat(4097), "||other.test^").is_err());
        assert_eq!(fs::read(&snap).unwrap(), old);
    }

    #[test]
    fn adguard_wildcard_failures_are_isolated_to_dependent_keys() {
        use std::fmt::Write;

        use landscape_common::domain::geo::AdguardKey;

        for (prefix, skipped) in [
            ("@@", vec![AdguardKey::Wildcard, AdguardKey::Allow]),
            ("", vec![AdguardKey::Wildcard]),
        ] {
            // Exceed the count limit, then the compiled size limit below that count.
            for (count, filler) in [(10_001, "*"), (5_000, "*a*b*c*d*e*f*g*h*i*j*k*l*m*n*o*p*")] {
                let dir = tempdir().unwrap();
                let raw = dir.path().join("rules");
                let snap = dir.path().join("rules.snap");
                let id = Uuid::new_v4();
                let build = |input: &str, expected: &[AdguardKey]| {
                    fs::write(&raw, input).unwrap();
                    let summary =
                        build_adguard_snapshot_file(&raw, &snap, id, "list", &Default::default())
                            .unwrap();
                    assert_eq!(summary.skipped_keys, expected);
                    SiteSnapshotReader::open(&snap).unwrap().index().content_hashes()
                };
                let mut large = String::from(
                    "||new.test^\n|new.exact^\n/^new\\.test$/\n||new*.test^\n\
                     @@||new-safe*.test^\n@@||allowed.test^\n",
                );
                for i in 0..count {
                    writeln!(large, "{prefix}||ads{i}{filler}.example.org^").unwrap();
                }
                let fresh = build(&large, &skipped);
                assert_eq!(fresh.len(), 5 - skipped.len());
                assert!(!fresh.contains_key("LIST-WILDCARD"));
                assert_eq!(fresh.contains_key("LIST-ALLOW"), prefix.is_empty());

                let old = build("||old.test^\n||old*.test^\n@@||old-safe*.test^\n", &[]);
                let new = build(&large, &skipped);
                assert_eq!(new.len(), 5);
                for (key, hash) in fresh {
                    assert_eq!(new[&key], hash);
                }
                for part in &skipped {
                    let key = format!("LIST{}", part.suffix());
                    assert_eq!(new[&key], old[&key]);
                }
                assert_eq!(build("||new.test^\n", &[]).len(), 1);
            }
        }
    }

    #[test]
    fn adguard_restored_blocks_keep_the_latest_companion_exceptions() {
        use landscape_common::domain::geo::AdguardKey;
        use std::fmt::Write;

        for (failed, companion, block, exception) in [
            (AdguardKey::Wildcard, "LIST-REGEX", "||ad*.test^", r"@@/^ad1\.test$/"),
            (AdguardKey::Regex, "LIST-WILDCARD", r"/^ad[0-9]+\.test$/", "@@||ad1*.test^"),
        ] {
            let dir = tempdir().unwrap();
            let raw = dir.path().join("rules");
            let snap = dir.path().join("rules.snap");
            let id = Uuid::new_v4();
            let build = |rules: &str, skipped: &[AdguardKey]| {
                fs::write(&raw, rules).unwrap();
                let summary =
                    build_adguard_snapshot_file(&raw, &snap, id, "list", &Default::default())
                        .unwrap();
                assert_eq!(summary.skipped_keys, skipped);
                SiteSnapshotReader::open(&snap).unwrap().index().content_hashes()
            };
            let mut overflow = format!("{block}\n{exception}\n");
            if failed == AdguardKey::Wildcard {
                for i in 0..10_000 {
                    writeln!(overflow, "||x{i}*.test^").unwrap();
                }
            } else {
                for i in 0..64 {
                    writeln!(overflow, "/^host{i}\\w{{12}}\\.test$/").unwrap();
                }
            }
            // On first import there is no block to restore.
            let fresh = build(&overflow, &[failed]);
            assert_eq!(fresh.len(), 1);
            assert!(fresh.contains_key("LIST-ALLOW"));

            let expected = build(&format!("{block}\n{exception}"), &[]);
            assert!(expected.contains_key(companion));
            let old = build(&format!("{block}\n{}", exception.replace("ad1", "ad2")), &[]);
            assert_ne!(old[companion], expected[companion]);
            assert_eq!(build(&overflow, &[failed]), expected);
            assert_eq!(build(exception, &[]), fresh);
        }
    }

    #[test]
    fn adguard_regex_budget_failure_keeps_only_the_previous_regex_key() {
        use std::fmt::Write;

        let dir = tempdir().unwrap();
        let raw = dir.path().join("rules");
        let snap = dir.path().join("rules.snap");
        let id = Uuid::new_v4();
        let build = |input: &str| {
            fs::write(&raw, input).unwrap();
            build_adguard_snapshot_file(&raw, &snap, id, "", &Default::default()).unwrap();
            SiteSnapshotReader::open(&snap).unwrap().index().content_hashes()
        };
        let old = build("||old.test^\n/^old\\.test$/\n@@||ok.test^\n");
        let mut large = String::from("||new.test^\n@@||safe.test^\n");
        for i in 0..64 {
            writeln!(large, "/^host{i}\\w{{12}}\\.test$/").unwrap();
        }
        let new = build(&large);
        assert_ne!(new["ADGUARD"], old["ADGUARD"]);
        assert_ne!(new["ADGUARD-ALLOW"], old["ADGUARD-ALLOW"]);
        assert_eq!(new["ADGUARD-REGEX"], old["ADGUARD-REGEX"]);
        assert!(!build("||new.test^\n").contains_key("ADGUARD-REGEX"));
    }
}
