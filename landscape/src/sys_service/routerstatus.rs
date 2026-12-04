use std::sync::Arc;

use arc_swap::ArcSwap;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::sys_service::info::{CpuUsage, LandscapeStatus, LoadAvg, MemUsage};

use std::time::Duration;
use sysinfo::{Components, CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};

/// Maps sensor labels to a global CPU temperature and one value per logical CPU.
///
/// `sysinfo` prefixes Linux hwmon labels with the chip name, so core channels look like
/// `coretemp Core 0` rather than `Core 0`. Matching a substring keeps those CPUs working.
/// The fallback uses the average of core channels when present, then every temperature.
/// Core sensors are mapped by their reported index; logical threads that share a core are
/// left unset rather than given a temperature their index cannot prove.
fn temperatures<'a>(
    components: impl IntoIterator<Item = (&'a str, f32)>,
    cpu_count: usize,
) -> (Option<f32>, Vec<Option<f32>>) {
    let mut global = None;
    let mut found_priority = i32::MAX;
    let mut core_temps: Vec<(usize, f32)> = Vec::new();
    let mut temp_sum = 0.0;
    let mut temp_count = 0usize;

    for (label, temp) in components {
        let priority = if label.contains("Package id 0") {
            1
        } else if label.contains("Tdie") {
            2
        } else if label.contains("cpu_thermal") || label.contains("soc_thermal") {
            3
        } else if label.contains("Tctl") {
            4
        } else {
            i32::MAX
        };
        if priority < found_priority {
            global = Some(temp);
            found_priority = priority;
        }

        temp_sum += temp;
        temp_count += 1;
        if label.contains("Core ") {
            if let Some(num) = label.split_whitespace().last()
                && let Ok(idx) = num.parse::<usize>()
            {
                core_temps.push((idx, temp));
            }
        }
    }

    if global.is_none() {
        if !core_temps.is_empty() {
            let sum: f32 = core_temps.iter().map(|(_, t)| *t).sum();
            global = Some(sum / core_temps.len() as f32);
        } else if temp_count > 0 {
            global = Some(temp_sum / temp_count as f32);
        }
    }

    let mut cpus = vec![None; cpu_count];
    for (idx, temp) in core_temps {
        if let Some(slot) = cpus.get_mut(idx) {
            *slot = Some(temp);
        }
    }
    (global, cpus)
}

/// Shared snapshot of the latest [`LandscapeStatus`] sample, refreshed at 1Hz
/// by the sampler task. Readers load the current value without subscribing.
pub fn get_sys_running_status() -> Arc<ArcSwap<LandscapeStatus>> {
    let status = Arc::new(ArcSwap::from_pointee(LandscapeStatus::default()));

    let clone_status = status.clone();
    spawn_task(task_label::task::SYS_STATUS_SAMPLER, async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        let mut sys = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::everything())
                .with_memory(MemoryRefreshKind::everything()),
        );
        let mut components = Components::new_with_refreshed_list();

        loop {
            let mut ld_status = LandscapeStatus {
                uptime: System::uptime(),
                load_avg: LoadAvg::from(System::load_average()),
                ..LandscapeStatus::default()
            };

            sys.refresh_cpu_all();

            // Refresh temperature sensors
            // Pass `false` to only update values of existing components, avoiding expensive re-scanning of /sys/class/hwmon.
            // This ensures negligible performance impact even if called frequently (e.g. 1s).
            components.refresh(false);

            ld_status.global_cpu_info = sys.global_cpu_usage();

            let (global_temp, cpu_temps) = temperatures(
                components.iter().filter_map(|c| c.temperature().map(|t| (c.label(), t))),
                sys.cpus().len(),
            );

            ld_status.global_cpu_temp = global_temp;

            for (i, cpu) in sys.cpus().iter().enumerate() {
                let mut cpu_usage = CpuUsage::from(cpu);
                cpu_usage.temperature = cpu_temps[i];
                ld_status.cpus.push(cpu_usage);
            }

            sys.refresh_memory();
            ld_status.mem = MemUsage {
                total_mem: sys.total_memory(),
                used_mem: sys.used_memory(),
                total_swap: sys.total_swap(),
                used_swap: sys.used_swap(),
            };

            status.store(Arc::new(ld_status));
            interval.tick().await;
        }
    });
    clone_status
}

#[cfg(test)]
mod tests {
    use super::temperatures;

    #[test]
    fn hwmon_prefixed_core_labels_are_mapped() {
        let sensors = [
            ("coretemp Core 0", 37.0),
            ("coretemp Core 1", 39.0),
            ("coretemp Core 2", 41.0),
            ("coretemp Core 3", 43.0),
        ];
        let (global, cpus) = temperatures(sensors, 4);
        assert_eq!(global, Some(40.0));
        assert_eq!(cpus, [Some(37.0), Some(39.0), Some(41.0), Some(43.0)]);
    }

    #[test]
    fn a_package_sensor_wins_over_the_core_average() {
        let sensors = [("coretemp Package id 0", 55.0), ("coretemp Core 0", 37.0)];
        let (global, cpus) = temperatures(sensors, 2);
        assert_eq!(global, Some(55.0));
        assert_eq!(cpus, [Some(37.0), None]);
    }

    #[test]
    fn unrecognized_sensors_only_feed_the_all_channel_fallback() {
        let (global, cpus) = temperatures([("acpitz temp1", 30.0), ("nvme temp1", 50.0)], 1);
        assert_eq!(global, Some(40.0));
        assert_eq!(cpus, [None]);

        let (global, _) = temperatures([("acpitz temp1", 30.0), ("coretemp Core 0", 40.0)], 2);
        assert_eq!(global, Some(40.0));
    }

    #[test]
    fn core_indexes_outside_the_cpu_list_are_ignored() {
        let (global, cpus) = temperatures([("coretemp Core 7", 49.0)], 2);
        assert_eq!(global, Some(49.0));
        assert_eq!(cpus, [None, None]);
    }
}
