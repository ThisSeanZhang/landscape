use std::sync::Arc;

use arc_swap::ArcSwap;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::system::info::{CpuUsage, LandscapeStatus, LoadAvg, MemUsage};

use std::time::Duration;
use sysinfo::{Components, CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};

// sysinfo may prefix "Core 0" with the hwmon chip name, e.g. "coretemp Core 0".
fn parse_core_index(label: &str) -> Option<usize> {
    let mut parts = label.split_whitespace().rev();
    match (parts.next(), parts.next()) {
        (Some(index), Some("Core")) => index.parse().ok(),
        _ => None,
    }
}

/// Shared snapshot of the latest [`LandscapeStatus`] sample, refreshed at 1Hz
/// by the sampler task. Readers load the current value without subscribing.
pub fn get_sys_running_status() -> Arc<ArcSwap<LandscapeStatus>> {
    let status = Arc::new(ArcSwap::from_pointee(LandscapeStatus::default()));

    let clone_status = status.clone();
    spawn_task(task_label::task::SYS_STATUS_SAMPLER, async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        let refresh = RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::everything())
            .with_memory(MemoryRefreshKind::everything());
        let mut sys = match System::new_with_specifics(refresh) {
            Ok(sys) => sys,
            Err(error) => {
                tracing::error!(%error, "Failed to initialize system status sampling");
                return;
            }
        };
        let mut components = Components::new()
            .inspect_err(|error| tracing::warn!(%error, "Temperature sensors unavailable"))
            .ok();

        loop {
            let mut ld_status = LandscapeStatus {
                uptime: System::uptime().unwrap_or_else(|_| status.load().uptime),
                load_avg: System::load_average()
                    .map(LoadAvg::from)
                    .unwrap_or_else(|_| status.load().load_avg.clone()),
                ..LandscapeStatus::default()
            };

            sys.refresh_cpu_all();

            // Remove missing sensors so their last readings cannot outlive the device.
            if let Some(sensors) = &mut components {
                sensors.refresh(true);
            }

            ld_status.global_cpu_info = sys.global_cpu_usage();

            // Logic to map temperatures
            // 1. Find global temperature (Package/Tdie/Tctl)
            // 2. Map per-core temperatures if possible
            let mut global_temp = None;
            let mut core_temps: Vec<(usize, f32)> = Vec::new();
            let mut temp_sum = 0.0;
            let mut temp_count = 0;

            // Prioritize specific labels for global temp
            let mut found_priority = 100;

            for component in components.as_deref().unwrap_or_default() {
                let label = component.label();
                if let Some(temp) = component.temperature().filter(|temp| temp.is_finite()) {
                    // Heuristic for global temp
                    let priority = if label.contains("Package id 0") {
                        1 // Intel Package
                    } else if label.contains("Tdie") {
                        2 // AMD Die
                    } else if label.contains("cpu_thermal") || label.contains("soc_thermal") {
                        3 // Generic / ARM
                    } else if label.contains("Tctl") {
                        4 // AMD Control (often offset, less preferred than Die)
                    } else {
                        100
                    };

                    if priority < found_priority {
                        global_temp = Some(temp);
                        found_priority = priority;
                    }

                    if let Some(core_idx) = parse_core_index(label) {
                        core_temps.push((core_idx, temp));
                        temp_sum += temp;
                        temp_count += 1;
                    }
                }
            }

            // Fallback: if no global package temp found, use average of cores
            if global_temp.is_none() && temp_count > 0 {
                global_temp = Some(temp_sum / temp_count as f32);
            }

            ld_status.global_cpu_temp = global_temp;

            for (i, cpu) in sys.cpus().iter().enumerate() {
                let mut cpu_usage = CpuUsage::from(cpu);

                // Try to find matching core temp
                // Note: sysinfo cpus are usually ordered.
                // Core X sensor usually maps to Physical Core X.
                // For Hyper-Threading (HT), logical CPUs often exceed the number of physical core sensors.
                // Strict mapping (Index i == Core i) is used here to ensure correctness for the first N cores.
                // Logical threads sharing a core (e.g., CPU 4 on Core 0) will NOT inherit the temperature
                // to avoid misleading data if the topology is unknown.
                if let Some((_, temp)) = core_temps.iter().find(|(idx, _)| *idx == i) {
                    cpu_usage.temperature = Some(*temp);
                }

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
    use super::parse_core_index;

    #[test]
    fn parses_bare_and_prefixed_core_labels() {
        assert_eq!(parse_core_index("Core 0"), Some(0));
        assert_eq!(parse_core_index("coretemp Core 12"), Some(12));
        assert_eq!(parse_core_index("coretemp Package id 0"), None);
        assert_eq!(parse_core_index("Core Voltage 0"), None);
        assert_eq!(parse_core_index("coretemp Core X"), None);
    }
}
