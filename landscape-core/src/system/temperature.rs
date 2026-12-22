use std::time::Duration;

use landscape_common::system::info::{CpuUsage, TemperatureSensor, TemperatureSensorKind as Kind};
use sysinfo::Components;
use tokio::time::Instant;

const RESCAN_INTERVAL: Duration = Duration::from_secs(60);

pub(super) struct TemperatureSampler {
    components: Option<Components>,
    next_scan: Instant,
}

impl TemperatureSampler {
    pub(super) fn new() -> Self {
        Self { components: None, next_scan: Instant::now() }
    }

    pub(super) fn sample(&mut self) -> Vec<TemperatureSensor> {
        let now = Instant::now();
        // Components::refresh scans the device tree. Component::refresh reads one known channel.
        if now >= self.next_scan {
            self.next_scan = now + RESCAN_INTERVAL;
            if let Some(components) = &mut self.components {
                components.refresh(true);
            } else {
                self.components = Components::new_with_refreshed_list()
                    .inspect_err(|error| tracing::warn!(%error, "Temperature sensors unavailable"))
                    .ok();
            }
        } else if let Some(components) = &mut self.components {
            for component in components.iter_mut() {
                component.refresh();
            }
        }

        self.components
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|component| {
                let label = component.label();
                let (kind, core_index) = classify(label);
                TemperatureSensor {
                    id: component.id().map(str::to_owned),
                    label: label.to_owned(),
                    kind,
                    core_index,
                    temperature: component.temperature().filter(|t| t.is_finite()),
                    max: component.max().filter(|t| t.is_finite()),
                    critical: component.critical().filter(|t| t.is_finite()),
                }
            })
            .collect()
    }
}

// Linux sysinfo labels can include both a leading hwmon chip name and a trailing device model.
fn classify(label: &str) -> (Kind, Option<usize>) {
    let mut words = label.split_whitespace();
    let first = words.next();
    let channel = match first {
        Some("nvme") => return (Kind::Nvme, None),
        Some("coretemp" | "k10temp" | "zenpower") => words.next(),
        other => other,
    };
    let kind = match channel {
        Some("Package")
            if words.next() == Some("id")
                && words.next().is_some_and(|id| id.parse::<usize>().is_ok()) =>
        {
            Kind::CpuPackage
        }
        Some("Tdie") => Kind::CpuDie,
        Some("cpu_thermal" | "soc_thermal" | "cpu-thermal" | "soc-thermal") => Kind::CpuThermal,
        Some("Tctl") => Kind::CpuControl,
        Some("Core") => {
            if let Some(index) = words.next().and_then(|s| s.parse().ok()) {
                return (Kind::CpuCore, Some(index));
            }
            Kind::Other
        }
        _ => Kind::Other,
    };
    (kind, None)
}

/// Populate a fresh CPU sample and select the package temperature or mean of valid cores.
pub(super) fn apply_cpu_temperatures(
    sensors: &[TemperatureSensor],
    cpus: &mut [CpuUsage],
) -> Option<f32> {
    let mut best = None;
    let mut sum = 0.0;
    let mut count = 0;
    for sensor in sensors {
        let Some(temp) = sensor.temperature else { continue };
        let priority = match sensor.kind {
            Kind::CpuPackage => 1,
            Kind::CpuDie => 2,
            Kind::CpuThermal => 3,
            Kind::CpuControl => 4,
            Kind::CpuCore => {
                sum += temp;
                count += 1;
                // Core indices are a heuristic. Do not infer temperatures for sibling threads.
                if let Some(cpu) = sensor.core_index.and_then(|idx| cpus.get_mut(idx)) {
                    cpu.temperature.get_or_insert(temp);
                }
                continue;
            }
            Kind::Nvme | Kind::Other => continue,
        };
        // Multiple CPU packages can report the same type of channel. Show the hottest one.
        if best.is_none_or(|(current, value)| {
            priority < current || (priority == current && temp > value)
        }) {
            best = Some((priority, temp));
        }
    }
    best.map(|(_, temp)| temp).or_else(|| (count > 0).then(|| sum / count as f32))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(label: &str, temperature: Option<f32>) -> TemperatureSensor {
        let (kind, core_index) = classify(label);
        TemperatureSensor {
            id: None,
            label: label.to_owned(),
            kind,
            core_index,
            temperature,
            max: None,
            critical: None,
        }
    }

    #[test]
    fn parses_bare_and_prefixed_core_labels() {
        assert_eq!(classify("Core 0"), (Kind::CpuCore, Some(0)));
        assert_eq!(classify("coretemp Core 12"), (Kind::CpuCore, Some(12)));
        assert_eq!(classify("coretemp Core 3 Model X"), (Kind::CpuCore, Some(3)));
        assert_eq!(classify("coretemp Package id 0"), (Kind::CpuPackage, None));
        assert_eq!(classify("Core Voltage 0"), (Kind::Other, None));
        assert_eq!(classify("coretemp Core X"), (Kind::Other, None));
        assert_eq!(classify("nvme Composite Core 0"), (Kind::Nvme, None));
    }

    #[test]
    fn hottest_package_wins_regardless_of_sensor_order() {
        let mut sensors = [
            reading("coretemp Package id 0", Some(45.0)),
            reading("coretemp Package id 1", Some(50.0)),
            reading("coretemp Package id X", Some(65.0)),
            reading("k10temp Tctl", Some(60.0)),
        ];
        assert_eq!(apply_cpu_temperatures(&sensors, &mut []), Some(50.0));
        sensors.reverse();
        assert_eq!(apply_cpu_temperatures(&sensors, &mut []), Some(50.0));
    }

    #[test]
    fn only_valid_cores_contribute_to_the_fallback() {
        let sensors = [
            reading("nvme Composite", Some(52.0)),
            reading("acpitz temp1", Some(28.0)),
            reading("coretemp Core 1", None),
            reading("coretemp Core 0", Some(37.0)),
            reading("Core 7", Some(39.0)),
        ];
        let mut cpus = vec![CpuUsage::default(); 2];
        assert_eq!(apply_cpu_temperatures(&sensors[..3], &mut cpus), None);
        assert_eq!(apply_cpu_temperatures(&sensors, &mut cpus), Some(38.0));
        assert_eq!(cpus[0].temperature, Some(37.0));
        assert_eq!(cpus[1].temperature, None);
    }

    #[test]
    fn package_die_thermal_and_control_take_priority_over_cores() {
        let mut sensors = [
            reading("coretemp Package id 0", Some(51.0)),
            reading("k10temp Tdie", Some(52.0)),
            reading("cpu_thermal temp1", Some(53.0)),
            reading("k10temp Tctl", Some(54.0)),
            reading("Core 0", Some(55.0)),
        ];
        for i in 0..sensors.len() {
            let mut cpus = [CpuUsage::default()];
            assert_eq!(apply_cpu_temperatures(&sensors, &mut cpus), sensors[i].temperature);
            assert_eq!(cpus[0].temperature, Some(55.0));
            sensors[i].temperature = None;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rescans_only_at_the_minute_boundary() {
        let mut sampler = TemperatureSampler::new();
        sampler.sample();
        let deadline = sampler.next_scan;
        tokio::time::advance(Duration::from_secs(59)).await;
        sampler.sample();
        assert_eq!(sampler.next_scan, deadline);
        tokio::time::advance(Duration::from_secs(1)).await;
        sampler.sample();
        assert_eq!(sampler.next_scan, deadline + RESCAN_INTERVAL);
    }
}
