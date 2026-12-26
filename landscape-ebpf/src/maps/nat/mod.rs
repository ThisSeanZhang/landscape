use std::net::Ipv6Addr;

use libbpf_rs::{MapCore, MapFlags};

use crate::bpf_error::{LandscapeEbpfError, LdEbpfResult};

use super::{
    RawEbpfMapDiff, RawEbpfMapEntries, apply_raw_map_diff, diff_raw_map, snapshot_raw_map,
};

#[derive(Debug)]
pub struct StaticNatMappingV6Item {
    pub port: u16,
    pub lan_ip: Ipv6Addr,
    pub l4_protocol: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// BPF map already matched the desired entries; no mutation occurred.
    Unchanged,
    /// A non-empty diff was applied to the BPF map.
    Updated,
}

#[derive(Debug, thiserror::Error)]
pub enum ReconcileError {
    /// Failed before mutating the BPF map (opening the pinned path or
    /// snapshotting current entries).
    #[error("read static NAT map failed: {0}")]
    Read(#[source] LandscapeEbpfError),
    /// Failed while applying a non-empty diff (`delete_batch` / `update_batch`);
    /// the BPF map may have been partially mutated.
    #[error("write static NAT map failed: {0}")]
    Write(#[source] LandscapeEbpfError),
}

fn reconcile_raw_map_with<S, A>(
    desired: RawEbpfMapEntries,
    snapshot: S,
    apply_diff: A,
) -> Result<ReconcileOutcome, ReconcileError>
where
    S: FnOnce() -> LdEbpfResult<RawEbpfMapEntries>,
    A: FnOnce(RawEbpfMapDiff) -> LdEbpfResult<()>,
{
    let current = snapshot().map_err(ReconcileError::Read)?;
    let diff = diff_raw_map(&current, &desired);
    if diff.is_empty() {
        return Ok(ReconcileOutcome::Unchanged);
    }
    apply_diff(diff).map_err(ReconcileError::Write)?;
    Ok(ReconcileOutcome::Updated)
}

pub(crate) fn reconcile_raw_map<M: MapCore>(
    map: &M,
    desired: RawEbpfMapEntries,
) -> Result<ReconcileOutcome, ReconcileError> {
    reconcile_raw_map_with(desired, || snapshot_raw_map(map), |diff| apply_raw_map_diff(map, diff))
}

fn update_raw_entries<M: MapCore>(map: &M, entries: RawEbpfMapEntries) -> LdEbpfResult<()> {
    let entry_count = entries.len() as u32;
    let key_len: usize = entries.keys().map(Vec::len).sum();
    let value_len: usize = entries.values().map(Vec::len).sum();
    let mut keys = Vec::with_capacity(key_len);
    let mut values = Vec::with_capacity(value_len);
    for (key, value) in entries {
        keys.extend_from_slice(&key);
        values.extend_from_slice(&value);
    }
    map.update_batch(&keys, &values, entry_count, MapFlags::ANY, MapFlags::ANY)?;
    Ok(())
}

mod init;
pub(crate) mod types;
pub mod v6;

pub use v6::{
    add_static_nat6_mapping, build_static_nat6_entries, reconcile_static_nat6_entries,
    reconcile_static_nat6_map,
};

pub use init::*;

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_err(errno: i32) -> LandscapeEbpfError {
        LandscapeEbpfError::from(libbpf_rs::Error::from_raw_os_error(errno))
    }

    #[test]
    fn reconcile_raw_map_distinguishes_read_unchanged_write_and_updated() {
        let mut a = RawEbpfMapEntries::new();
        a.insert(vec![1], vec![10]);
        let mut b = RawEbpfMapEntries::new();
        b.insert(vec![2], vec![20]);

        let mut apply_called = false;
        let read_err = reconcile_raw_map_with(
            b.clone(),
            || Err(raw_err(libc::ENOENT)),
            |_| {
                apply_called = true;
                Ok(())
            },
        );
        assert!(matches!(read_err, Err(ReconcileError::Read(_))));
        assert!(!apply_called, "read failure must never invoke apply_diff");

        let unchanged = reconcile_raw_map_with(
            a.clone(),
            || Ok(a.clone()),
            |_| {
                apply_called = true;
                Ok(())
            },
        );
        assert_eq!(unchanged.unwrap(), ReconcileOutcome::Unchanged);
        assert!(!apply_called, "empty diff must not invoke apply_diff");

        let write_err = reconcile_raw_map_with(
            b.clone(),
            || Ok(a.clone()),
            |diff| {
                assert_eq!(diff.delete_keys, vec![vec![1]]);
                assert_eq!(diff.upsert_entries, vec![(vec![2], vec![20])]);
                Err(raw_err(libc::E2BIG))
            },
        );
        assert!(matches!(write_err, Err(ReconcileError::Write(_))));

        let updated = reconcile_raw_map_with(b, || Ok(a), |_| Ok(()));
        assert_eq!(updated.unwrap(), ReconcileOutcome::Updated);
    }
}
