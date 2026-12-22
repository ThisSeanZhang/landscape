use std::collections::HashMap;
use std::fs;
use std::path::Path;

use landscape_common::system::info::CpuUsage;
use sysinfo::{CpuRefreshKind, System};

const CPU_ROOT: &str = "/sys/devices/system/cpu";

#[derive(Default)]
pub(super) struct CpuSampler {
    online: Option<String>,
    pub(super) topology: CpuTopology,
}

impl CpuSampler {
    pub(super) fn sample(&mut self, sys: &mut System, previous: &[CpuUsage]) -> Vec<CpuUsage> {
        let root = Path::new(CPU_ROOT);
        let online = fs::read_to_string(root.join("online")).ok();
        // refresh_cpu_all updates by position and does not enumerate newly online CPUs.
        if sys.cpus().is_empty()
            || sys.cpus().len() != previous.len()
            || (online.is_some() && online != self.online)
        {
            sys.refresh_cpu_list(CpuRefreshKind::everything());
            self.online = online;
            self.topology = CpuTopology::read(root, sys.cpus().iter().map(|cpu| cpu.name()));
            return sys.cpus().iter().map(CpuUsage::from).collect();
        }

        sys.refresh_cpu_all();
        // The previous snapshot owns the immutable strings for this CPU list.
        sys.cpus()
            .iter()
            .zip(previous)
            .map(|(cpu, cached)| CpuUsage {
                usage: cpu.usage(),
                frequency: cpu.frequency(),
                temperature: None,
                ..cached.clone()
            })
            .collect()
    }
}

#[derive(Default)]
pub(super) struct CpuTopology {
    // A repeated core ID across packages cannot be identified by a "Core N" label.
    cores: HashMap<usize, Option<PhysicalCore>>,
}

struct PhysicalCore {
    package: usize,
    threads: Vec<usize>,
}

impl CpuTopology {
    pub(super) fn read<'a>(root: &Path, names: impl Iterator<Item = &'a str>) -> Self {
        let mut topology = Self::default();
        let mut logical_ids = Vec::new();
        for (index, name) in names.enumerate() {
            let Some(id) = name.strip_prefix("cpu").and_then(|id| id.parse::<usize>().ok()) else {
                continue;
            };
            logical_ids.push((index, id));
            let path = root.join(name).join("topology");
            let read_id =
                |file: &str| fs::read_to_string(path.join(file)).ok()?.trim().parse::<usize>().ok();
            if let (Some(package), Some(core)) =
                (read_id("physical_package_id"), read_id("core_id"))
            {
                topology.add_thread(index, package, core);
            }
        }
        // Preserve the old direct mapping on hosts without readable CPU topology.
        if topology.cores.is_empty() {
            for (index, id) in logical_ids {
                topology.add_thread(index, 0, id);
            }
        }
        topology
    }

    fn add_thread(&mut self, index: usize, package: usize, core: usize) {
        let entry = self
            .cores
            .entry(core)
            .or_insert_with(|| Some(PhysicalCore { package, threads: Vec::new() }));
        if let Some(physical) = entry {
            if physical.package == package {
                physical.threads.push(index);
            } else {
                // sysinfo merges same-label channels, so even the hwmon ID may be stale.
                *entry = None;
            }
        }
    }

    pub(super) fn threads(&self, core: usize) -> &[usize] {
        self.cores.get(&core).and_then(Option::as_ref).map_or(&[], |c| &c.threads)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn refresh_reuses_cpu_strings_and_clears_old_readings() {
        let mut sys = System::new().unwrap();
        let mut sampler = CpuSampler::default();
        let mut first = sampler.sample(&mut sys, &[]);
        assert!(!first.is_empty());
        first[0].temperature = Some(77.0);
        first[0].usage = -1.0;
        first[0].frequency = u64::MAX;
        let next = sampler.sample(&mut sys, &first);
        assert_eq!(first.len(), next.len());
        for (old, new) in first.iter().zip(&next) {
            assert!(Arc::ptr_eq(&old.name, &new.name));
            assert!(Arc::ptr_eq(&old.vendor_id, &new.vendor_id));
            assert!(Arc::ptr_eq(&old.brand, &new.brand));
        }
        assert_eq!(next[0].usage, sys.cpus()[0].usage());
        assert_eq!(next[0].frequency, sys.cpus()[0].frequency());
        assert_eq!(next[0].temperature, None);
        assert_eq!(first[0].temperature, Some(77.0));
    }

    #[test]
    fn fallback_uses_logical_ids_instead_of_vector_positions() {
        let root = tempfile::tempdir().unwrap();
        let topology = CpuTopology::read(root.path(), ["cpu2", "cpu5"].into_iter());
        assert_eq!(topology.threads(2), &[0]);
        assert_eq!(topology.threads(5), &[1]);
        assert!(topology.threads(0).is_empty());
    }
}
