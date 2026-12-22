use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use landscape_common::concurrency::{spawn_task, task_label};
use landscape_common::memtrack::{subsystem_from_task_label, with_tag};
use landscape_common::system::info::{LandscapeStatus, LoadAvg, MemUsage};
use sysinfo::System;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::cpu::CpuSampler;
use super::temperature::{TemperatureSampler, apply_cpu_temperatures};

/// Clones share a single sampler and its latest system status snapshot.
#[derive(Clone)]
pub struct SystemStatusService {
    inner: Arc<ServiceInner>,
}

struct ServiceInner {
    status: Arc<ArcSwap<LandscapeStatus>>,
    stop_token: CancellationToken,
    tracker: TaskTracker,
}

impl Drop for ServiceInner {
    fn drop(&mut self) {
        self.stop_token.cancel();
    }
}

impl SystemStatusService {
    pub fn start() -> Self {
        let inner = Arc::new(ServiceInner {
            status: Arc::new(ArcSwap::from_pointee(LandscapeStatus::default())),
            stop_token: CancellationToken::new(),
            tracker: TaskTracker::new(),
        });

        // Keep the service owner out of the task so dropping the last handle cancels it.
        let sampler = Self::run_sampler(inner.status.clone(), inner.stop_token.clone());
        spawn_task(task_label::task::SYS_STATUS_SAMPLER, inner.tracker.track_future(sampler));
        inner.tracker.close();
        Self { inner }
    }

    pub fn snapshot(&self) -> Arc<LandscapeStatus> {
        self.inner.status.load_full()
    }

    pub fn cpu_count(&self) -> usize {
        self.inner.status.load().cpus.len()
    }

    /// Stop sampling and wait for any in-flight sample. The last snapshot remains readable.
    pub async fn stop(&self) {
        self.inner.stop_token.cancel();
        self.inner.tracker.wait().await;
    }

    async fn run_sampler(status: Arc<ArcSwap<LandscapeStatus>>, stop_token: CancellationToken) {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let tag = subsystem_from_task_label(task_label::task::SYS_STATUS_SAMPLER);
        let mut sampler = None;
        loop {
            tokio::select! {
                biased;
                _ = stop_token.cancelled() => break,
                _ = interval.tick() => {}
            }

            // sysinfo and hwmon use synchronous file I/O. Await each read so samples
            // never overlap and stop() waits for the in-flight read to finish.
            let previous = status.load_full();
            let result = tokio::task::spawn_blocking(move || {
                with_tag(tag, || {
                    let mut sampler = match sampler {
                        Some(sampler) => sampler,
                        None => Sampler::new()?,
                    };
                    let snapshot = sampler.sample(&previous);
                    Ok::<_, sysinfo::Error>((sampler, snapshot))
                })
            })
            .await;

            match result {
                Ok(Ok((state, snapshot))) => {
                    sampler = Some(state);
                    status.store(Arc::new(snapshot));
                }
                Ok(Err(error)) => {
                    tracing::error!(%error, "Failed to initialize system status sampling");
                    break;
                }
                Err(error) => {
                    tracing::error!(%error, "System status sampler failed");
                    break;
                }
            }
        }
    }
}

struct Sampler {
    sys: System,
    cpu: CpuSampler,
    temperatures: TemperatureSampler,
}

impl Sampler {
    fn new() -> Result<Self, sysinfo::Error> {
        Ok(Self {
            sys: System::new()?,
            cpu: CpuSampler::default(),
            temperatures: TemperatureSampler::new(),
        })
    }

    fn sample(&mut self, previous: &LandscapeStatus) -> LandscapeStatus {
        let mut cpus = self.cpu.sample(&mut self.sys, &previous.cpus);
        let temperature_sensors = self.temperatures.sample();
        let global_cpu_temp =
            apply_cpu_temperatures(&temperature_sensors, &mut cpus, &self.cpu.topology);
        self.sys.refresh_memory();
        LandscapeStatus {
            uptime: System::uptime().unwrap_or(previous.uptime),
            load_avg: System::load_average()
                .map(LoadAvg::from)
                .unwrap_or_else(|_| previous.load_avg.clone()),
            global_cpu_info: self.sys.global_cpu_usage(),
            cpus,
            temperature_sensors,
            global_cpu_temp,
            mem: MemUsage {
                total_mem: self.sys.total_memory(),
                used_mem: self.sys.used_memory(),
                total_swap: self.sys.total_swap(),
                used_swap: self.sys.used_swap(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Arc, Duration, SystemStatusService};

    #[tokio::test(start_paused = true)]
    async fn clones_share_one_sampler_and_stop_together() {
        let service = SystemStatusService::start();
        let reader = service.clone();
        let initial = reader.snapshot();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let first = service.snapshot();
        assert!(!Arc::ptr_eq(&initial, &first));
        assert!(Arc::ptr_eq(&first, &reader.snapshot()));
        assert_eq!(reader.cpu_count(), first.cpus.len());

        tokio::time::sleep(Duration::from_secs(1)).await;
        let latest = reader.snapshot();
        assert!(!Arc::ptr_eq(&first, &latest));
        tokio::join!(service.stop(), reader.stop());
        assert!(service.inner.tracker.is_empty());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(Arc::ptr_eq(&latest, &service.snapshot()));
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_last_handle_stops_the_sampler() {
        let service = SystemStatusService::start();
        let tracker = service.inner.tracker.clone();
        let reader = service.clone();
        drop(service);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(tracker.len(), 1);
        drop(reader);
        tokio::time::timeout(Duration::from_millis(100), tracker.wait()).await.unwrap();
    }
}
