use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

use super::config::{DdnsJob, IpFamily};
use crate::utils::time::get_f64_timestamp;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum DdnsSyncStatus {
    #[default]
    Idle,
    Syncing,
    Success,
    Error,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum DdnsSyncReason {
    Disabled,
    NotConfigured,
    #[default]
    Pending,
    Publishing,
    Published,
    UpToDate,
    WaitingWanIp,
    NoMatchingSource,
    SourceNotImplemented,
    WaitingLanDeviceIp,
    WaitingWanPdPrefix,
    ProviderProfileMissing,
    ProviderUnsupported,
    AuthFailed,
    RateLimited,
    Timeout,
    NetworkError,
    RemoteRejected,
    UnknownError,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DdnsFamilyStatus {
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false, value_type = Vec<String>))]
    pub last_published_ips: Vec<IpAddr>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub last_sync_at: Option<f64>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub message: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub last_error: Option<String>,
    #[serde(default)]
    pub status: DdnsSyncStatus,
    #[serde(default)]
    pub reason: DdnsSyncReason,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub next_retry_at: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DdnsRecordStatus {
    pub name: String,
    pub ipv4: DdnsFamilyStatus,
    pub ipv6: DdnsFamilyStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DdnsJobStatus {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub job_id: Uuid,
    pub status: DdnsSyncStatus,
    pub reason: DdnsSyncReason,
    pub records: Vec<DdnsRecordStatus>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub message: Option<String>,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub next_retry_at: Option<f64>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub last_update_at: Option<f64>,
}

impl DdnsJobStatus {
    pub fn from_config(job: &DdnsJob) -> Self {
        let reason = if job.enable && job.records.iter().any(|record| record.enable) {
            DdnsSyncReason::Pending
        } else {
            DdnsSyncReason::Disabled
        };
        Self {
            job_id: job.id,
            status: DdnsSyncStatus::Idle,
            reason,
            records: job
                .records
                .iter()
                .map(|record| DdnsRecordStatus {
                    name: record.name.clone(),
                    ipv4: DdnsFamilyStatus::from_tracking(
                        job.enable && record.enable,
                        job.has_source_for_family(IpFamily::Ipv4),
                    ),
                    ipv6: DdnsFamilyStatus::from_tracking(
                        job.enable && record.enable,
                        job.has_source_for_family(IpFamily::Ipv6),
                    ),
                })
                .collect(),
            message: None,
            retryable: false,
            next_retry_at: None,
            last_update_at: None,
        }
    }
}

impl DdnsFamilyStatus {
    pub fn from_enabled(enabled: bool) -> Self {
        Self::from_tracking(enabled, true)
    }

    pub fn from_tracking(enabled: bool, configured: bool) -> Self {
        let reason = if enabled { DdnsSyncReason::Pending } else { DdnsSyncReason::Disabled };
        let reason = if enabled && !configured { DdnsSyncReason::NotConfigured } else { reason };
        Self {
            last_published_ips: Vec::new(),
            last_sync_at: None,
            message: None,
            last_error: None,
            status: DdnsSyncStatus::Idle,
            reason,
            retryable: false,
            next_retry_at: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DdnsTaskPhase {
    ResolvingSource,
    Publishing,
    CleaningUp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DdnsTaskProgress {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub job_id: Uuid,
    pub phase: DdnsTaskPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub phase_detail: Option<String>,
    pub started_at: f64,
    pub updated_at: f64,
}

impl DdnsTaskProgress {
    pub fn new(job_id: Uuid) -> Self {
        let now = get_f64_timestamp();
        Self {
            job_id,
            phase: DdnsTaskPhase::ResolvingSource,
            phase_detail: None,
            started_at: now,
            updated_at: now,
        }
    }

    pub fn advance(&mut self, phase: DdnsTaskPhase, detail: Option<String>) {
        self.phase = phase;
        self.phase_detail = detail;
        self.updated_at = get_f64_timestamp();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ddns_task_progress_timestamps_use_milliseconds() {
        let mut progress = DdnsTaskProgress::new(Uuid::new_v4());
        assert!(progress.started_at > 1_000_000_000_000.0);
        progress.advance(DdnsTaskPhase::Publishing, None);
        assert!(progress.updated_at >= progress.started_at);
        assert!(progress.updated_at > 1_000_000_000_000.0);
    }
}
