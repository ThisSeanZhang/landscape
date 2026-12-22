use std::cell::LazyCell;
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
        // On Linux sysinfo can read all of /proc/cpuinfo once per logical CPU.
        // Let it handle usage and metadata, then batch the frequency fallback below.
        let refresh = if cfg!(target_os = "linux") {
            CpuRefreshKind::nothing().with_usage()
        } else {
            CpuRefreshKind::everything()
        };
        // Regular refreshes update by position and do not enumerate newly online CPUs.
        let mut cpus: Vec<_> = if sys.cpus().is_empty()
            || sys.cpus().len() != previous.len()
            || (online.is_some() && online != self.online)
        {
            sys.refresh_cpu_list(refresh);
            self.online = online;
            self.topology = CpuTopology::read(root, sys.cpus().iter().map(|cpu| cpu.name()));
            sys.cpus().iter().map(CpuUsage::from).collect()
        } else {
            sys.refresh_cpu_specifics(refresh);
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
        };

        if cfg!(target_os = "linux") {
            refresh_frequencies(&mut cpus, root, || fs::read_to_string("/proc/cpuinfo"));
        }
        cpus
    }
}

fn refresh_frequencies(
    cpus: &mut [CpuUsage],
    root: &Path,
    read_cpuinfo: impl FnOnce() -> std::io::Result<String>,
) {
    // Share even a failed read within this sample, but retry on the next tick.
    let fallback =
        LazyCell::new(|| read_cpuinfo().map(|text| parse_cpu_mhz(&text)).unwrap_or_default());
    for cpu in cpus {
        let Some(id) = cpu.name.strip_prefix("cpu").and_then(|s| s.parse::<usize>().ok()) else {
            continue;
        };
        let path = root.join(cpu.name.as_ref()).join("cpufreq/scaling_cur_freq");
        cpu.frequency = fs::read_to_string(path)
            .ok()
            .and_then(|khz| khz.trim().parse::<u64>().ok())
            .map(|khz| khz / 1000)
            .filter(|mhz| *mhz > 0)
            .or_else(|| fallback.get(&id).copied())
            .unwrap_or_default();
    }
}

// Only use clock readings. Some platforms report BogoMIPS without a frequency.
fn parse_cpu_mhz(text: &str) -> HashMap<usize, u64> {
    let mut frequencies = HashMap::new();
    let mut processor = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        let (key, value) = (key.trim(), value.trim());
        if key == "processor" {
            processor = value.parse().ok();
        } else if (key.eq_ignore_ascii_case("cpu MHz") || key.eq_ignore_ascii_case("clock"))
            && let Some(id) = processor
            && let Ok(mhz) = value.trim_end_matches("MHz").trim().parse::<f64>()
            && mhz.is_finite()
            && mhz > 0.0
        {
            frequencies.insert(id, mhz as u64);
        }
    }
    frequencies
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
        assert_ne!(next[0].frequency, u64::MAX);
        if cfg!(target_os = "linux") {
            // Enabling sysinfo frequency refresh would reintroduce per-CPU fallback reads.
            assert_eq!(sys.cpus()[0].frequency(), 0);
        } else {
            assert_eq!(next[0].frequency, sys.cpus()[0].frequency());
        }
        assert_eq!(next[0].temperature, None);
        assert_eq!(first[0].temperature, Some(77.0));
    }

    fn cpu(name: &str) -> CpuUsage {
        CpuUsage { name: name.into(), ..CpuUsage::default() }
    }

    #[test]
    fn sysfs_frequencies_skip_cpuinfo_and_convert_khz_to_mhz() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cpu7/cpufreq");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("scaling_cur_freq"), "2600850\n").unwrap();
        let mut cpus = [cpu("cpu7")];
        refresh_frequencies(&mut cpus, root.path(), || panic!("unexpected fallback"));
        assert_eq!(cpus[0].frequency, 2600);
    }

    #[test]
    fn mixed_frequency_sources_match_sparse_processor_ids() {
        let root = tempfile::tempdir().unwrap();
        for (name, value) in [("cpu2", "1800000"), ("cpu9", "unavailable")] {
            let dir = root.path().join(name).join("cpufreq");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("scaling_cur_freq"), value).unwrap();
        }
        let mut cpus = [cpu("cpu2"), cpu("cpu5"), cpu("cpu7"), cpu("cpu9")];
        refresh_frequencies(&mut cpus, root.path(), || {
            Ok(concat!(
                "processor : 9\nclock : 1500MHz\n\n",
                "processor : 2\ncpu MHz : 900\n\n",
                "processor : 7\nBogoMIPS : 48.00\n\n",
                "processor\t: 5\nCPU MHz\t: 2300.875\n",
            )
            .into())
        });
        assert_eq!(cpus.map(|cpu| cpu.frequency), [1800, 2300, 0, 1500]);
    }

    #[test]
    fn failed_frequency_read_clears_values_and_retries_next_sample() {
        let root = tempfile::tempdir().unwrap();
        let mut cpus = [cpu("cpu0"), cpu("cpu3")];
        cpus[0].frequency = 1200;
        refresh_frequencies(&mut cpus, root.path(), || Err(std::io::ErrorKind::NotFound.into()));
        assert_eq!(cpus[0].frequency, 0);
        refresh_frequencies(&mut cpus, root.path(), || {
            Ok("processor : 0\ncpu MHz : 2000.5\nprocessor : 3\ncpu MHz : NaN\n".into())
        });
        assert_eq!(cpus.map(|cpu| cpu.frequency), [2000, 0]);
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
