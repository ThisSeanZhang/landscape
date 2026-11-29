//! Read the GeoIP cache format used before the SQLite/snapshot rewrite.
//!
//! Up to v0.24.x GeoIP data lived in append-only bincode files under
//! `{land_home}/geo_tmp/ip/*.ip`. The upgrade path to the current snapshot
//! format previously ignored those files, so an upgrade with a failed
//! download left configured GeoIP rules with no kernel CIDRs. This module
//! replays the old files once and writes a normal v2 IP snapshot, after which
//! the regular restore path owns the data.

use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufReader, Seek},
    path::{Path, PathBuf},
};

use landscape_common::{
    args::LAND_HOME_PATH, config_service::geo::GeoError, flow::ip_mark::IpConfig,
};
use landscape_protobuf::IpSnapshotWriter;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Old `StoreFileManager` record. Only the two wire variants matter here.
#[derive(Serialize, Deserialize)]
enum LegacySaveUnit<K, V> {
    Data(V),
    Del(K),
}

/// Old `GeoIpConfig` payload, kept byte-for-byte compatible with bincode.
#[derive(Serialize, Deserialize)]
struct LegacyGeoIpConfig {
    name: String,
    key: String,
    values: Vec<IpConfig>,
}

#[derive(Debug, Default)]
pub(super) struct LegacyIpCache {
    by_name: HashMap<String, HashMap<String, Vec<IpConfig>>>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct LegacySnapshotSummary {
    pub keys: usize,
    pub cidrs: usize,
    pub skipped_cidrs: usize,
}

impl LegacyIpCache {
    pub(super) fn load() -> Self {
        Self::load_from_dir(&LAND_HOME_PATH.join("geo_tmp").join("ip"))
    }

    fn load_from_dir(dir: &Path) -> Self {
        let Ok(entries) = fs::read_dir(dir) else {
            return Self::default();
        };

        let mut files: Vec<(u64, PathBuf)> = entries
            .flatten()
            .filter_map(|entry| {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) != Some("ip") {
                    return None;
                }
                let era = path.file_stem()?.to_str()?.parse::<u64>().ok()?;
                Some((era, path))
            })
            .collect();
        // The old manager replays eras in ascending order; deletions in a
        // later era must win over earlier data.
        files.sort_unstable_by_key(|(era, _)| *era);

        let mut cache = Self::default();
        for (_, path) in files {
            cache.replay_file(&path);
        }
        cache.by_name.retain(|_, keys| !keys.is_empty());
        cache
    }

    fn replay_file(&mut self, path: &Path) {
        let Ok(file) = File::open(path) else {
            tracing::warn!("legacy geo ip cache file {:?} cannot be opened", path);
            return;
        };
        let total = file.metadata().map(|meta| meta.len()).unwrap_or(0);
        let mut reader = BufReader::new(file);
        let mut replayed = 0usize;

        loop {
            let before = reader.stream_position().unwrap_or(0);
            let unit = bincode::serde::decode_from_reader::<
                LegacySaveUnit<GeoFileCacheKey, LegacyGeoIpConfig>,
                _,
                _,
            >(&mut reader, bincode::config::standard());

            match unit {
                Ok(LegacySaveUnit::Data(config)) => {
                    let keys = self.by_name.entry(config.name).or_default();
                    keys.insert(config.key.to_ascii_uppercase(), config.values);
                }
                Ok(LegacySaveUnit::Del(key)) => {
                    if let Some(keys) = self.by_name.get_mut(&key.name) {
                        keys.remove(&key.key.to_ascii_uppercase());
                    }
                }
                // A clean end of file stops with no bytes consumed past the
                // last record; anything else means the tail is corrupt or
                // truncated and the earlier eras are all we can trust.
                Err(error) => {
                    let position = reader.stream_position().unwrap_or(total);
                    if position <= before && position >= total {
                        break;
                    }
                    tracing::warn!(
                        "legacy geo ip cache file {:?} stopped at byte {} of {} after {} records ({error:?}); later eras may be missing",
                        path,
                        position,
                        total,
                        replayed
                    );
                    break;
                }
            }
            replayed += 1;
        }
    }

    pub(super) fn has_name(&self, name: &str) -> bool {
        self.by_name.get(name).is_some_and(|keys| !keys.is_empty())
    }

    pub(super) fn data_ref(&self, name: &str) -> Option<&HashMap<String, Vec<IpConfig>>> {
        self.by_name.get(name).filter(|keys| !keys.is_empty())
    }
}

/// Reuse the current `GeoFileCacheKey` wire layout. `GeoIpConfig` is also
/// replaced by a private struct because the public one may evolve later.
#[derive(Serialize, Deserialize)]
struct GeoFileCacheKey {
    name: String,
    key: String,
}

pub(super) fn write_legacy_snapshot(
    snapshot_path: &Path,
    source_id: Uuid,
    keys: &HashMap<String, Vec<IpConfig>>,
) -> Result<LegacySnapshotSummary, GeoError> {
    let mut writer = IpSnapshotWriter::create(snapshot_path, source_id).map_err(|error| {
        GeoError::RawDatReadFailed(format!(
            "create legacy geo ip snapshot {:?} failed: {error}",
            snapshot_path
        ))
    })?;

    let mut summary = LegacySnapshotSummary::default();
    let mut entries: Vec<_> = keys.iter().collect();
    entries.sort_unstable_by(|left, right| left.0.cmp(right.0));

    for (key, values) in entries {
        // Only valid CIDRs are written; a key that ends up with none is
        // dropped instead of being counted as a migrated (but empty) key.
        let valid: Vec<_> = values
            .iter()
            .filter(|cidr| {
                let max_prefix = match cidr.ip {
                    std::net::IpAddr::V4(_) => 32,
                    std::net::IpAddr::V6(_) => 128,
                };
                if cidr.prefix > max_prefix {
                    summary.skipped_cidrs += 1;
                    false
                } else {
                    true
                }
            })
            .collect();
        if valid.is_empty() {
            continue;
        }

        writer.start_key(key).map_err(|error| {
            GeoError::RawDatReadFailed(format!(
                "start legacy geo ip snapshot key {key} failed: {error}"
            ))
        })?;

        for cidr in valid {
            writer.write_cidr(cidr.ip, cidr.prefix).map_err(|error| {
                GeoError::RawDatReadFailed(format!(
                    "write legacy geo ip snapshot cidr {}/{} failed: {error}",
                    cidr.ip, cidr.prefix
                ))
            })?;
            summary.cidrs += 1;
        }

        writer.end_key().map_err(|error| {
            GeoError::RawDatReadFailed(format!(
                "end legacy geo ip snapshot key {key} failed: {error}"
            ))
        })?;
        summary.keys += 1;
    }

    writer.finish().map_err(|error| {
        GeoError::RawDatReadFailed(format!(
            "finish legacy geo ip snapshot {:?} failed: {error}",
            snapshot_path
        ))
    })?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        net::IpAddr,
    };

    use landscape_protobuf::IpSnapshotReader;
    use tempfile::tempdir;

    use super::*;

    fn write_units(path: &Path, units: &[LegacySaveUnit<GeoFileCacheKey, LegacyGeoIpConfig>]) {
        let mut file = OpenOptions::new().create(true).append(true).open(path).unwrap();
        for unit in units {
            bincode::serde::encode_into_std_write(unit, &mut file, bincode::config::standard())
                .unwrap();
        }
        file.flush().unwrap();
    }

    fn config(key: &str, values: &[(&str, u32)]) -> LegacyGeoIpConfig {
        LegacyGeoIpConfig {
            name: "L".to_string(),
            key: key.to_string(),
            values: values
                .iter()
                .map(|(ip, prefix)| IpConfig { ip: ip.parse::<IpAddr>().unwrap(), prefix: *prefix })
                .collect(),
        }
    }

    fn key(key: &str) -> GeoFileCacheKey {
        GeoFileCacheKey { name: "L".to_string(), key: key.to_string() }
    }

    #[test]
    fn replays_eras_and_applies_deletes() {
        let dir = tempdir().unwrap();
        write_units(
            &dir.path().join("1.ip"),
            &[
                LegacySaveUnit::Data(config("cn", &[("10.0.0.0", 8)])),
                LegacySaveUnit::Data(config("us", &[("192.0.2.0", 24)])),
            ],
        );
        write_units(
            &dir.path().join("2.ip"),
            &[
                LegacySaveUnit::Data(config("CN", &[("10.0.0.0", 8), ("2001:db8::", 32)])),
                LegacySaveUnit::Del(key("US")),
            ],
        );

        let cache = LegacyIpCache::load_from_dir(dir.path());
        assert!(cache.has_name("L"));
        let data = cache.data_ref("L").unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(data.get("CN").unwrap().len(), 2);
        assert!(!data.contains_key("US"));
        assert!(!cache.has_name("missing"));
    }

    #[test]
    fn legacy_cache_builds_a_readable_snapshot() {
        let dir = tempdir().unwrap();
        write_units(
            &dir.path().join("1.ip"),
            &[LegacySaveUnit::Data(config("cn", &[("10.0.0.0", 8), ("2001:db8::", 32)]))],
        );
        let cache = LegacyIpCache::load_from_dir(dir.path());
        let data = cache.data_ref("L").unwrap();
        let snapshot = dir.path().join("ip.snap");

        let summary = write_legacy_snapshot(&snapshot, Uuid::new_v4(), data).unwrap();
        assert_eq!(summary.keys, 1);
        assert_eq!(summary.cidrs, 2);
        assert_eq!(summary.skipped_cidrs, 0);

        let reader = IpSnapshotReader::open(&snapshot).unwrap();
        let mut key_reader = reader.open_key("CN").unwrap();
        let mut count = 0;
        while key_reader.next_cidr().unwrap().is_some() {
            count += 1;
        }
        assert_eq!(count, 2);
        fs::metadata(snapshot).unwrap();
    }

    #[test]
    fn invalid_prefix_is_skipped_without_failing_migration() {
        let dir = tempdir().unwrap();
        let snapshot = dir.path().join("ip.snap");
        let mut data = HashMap::new();
        data.insert(
            "CN".to_string(),
            vec![
                IpConfig { ip: "10.0.0.0".parse().unwrap(), prefix: 8 },
                IpConfig { ip: "10.0.0.0".parse().unwrap(), prefix: 40 },
            ],
        );

        let summary = write_legacy_snapshot(&snapshot, Uuid::new_v4(), &data).unwrap();
        assert_eq!(summary.keys, 1);
        assert_eq!(summary.cidrs, 1);
        assert_eq!(summary.skipped_cidrs, 1);
    }

    #[test]
    fn empty_keys_are_dropped_from_the_snapshot() {
        let dir = tempdir().unwrap();
        let snapshot = dir.path().join("ip.snap");
        let mut data = HashMap::new();
        data.insert("EMPTY".to_string(), Vec::new());
        data.insert(
            "CN".to_string(),
            vec![IpConfig { ip: "10.0.0.0".parse().unwrap(), prefix: 8 }],
        );

        let summary = write_legacy_snapshot(&snapshot, Uuid::new_v4(), &data).unwrap();
        assert_eq!(summary.keys, 1);
        assert_eq!(summary.cidrs, 1);

        let reader = IpSnapshotReader::open(&snapshot).unwrap();
        assert!(reader.index().content_hashes_hex().get("EMPTY").is_none());
        assert!(reader.open_key("EMPTY").is_err());
    }

    #[test]
    fn truncated_tail_keeps_replayed_records() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("1.ip");
        write_units(&path, &[LegacySaveUnit::Data(config("cn", &[("10.0.0.0", 8)]))]);

        let mut tail = Vec::new();
        let unit: LegacySaveUnit<GeoFileCacheKey, LegacyGeoIpConfig> =
            LegacySaveUnit::Data(config("us", &[("192.0.2.0", 24)]));
        bincode::serde::encode_into_std_write(unit, &mut tail, bincode::config::standard()).unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&tail[..tail.len() / 2]).unwrap();
        file.flush().unwrap();

        let cache = LegacyIpCache::load_from_dir(dir.path());
        let data = cache.data_ref("L").unwrap();
        assert_eq!(data.len(), 1, "the half-written record must not be replayed");
        assert!(data.contains_key("CN"));
    }
}
