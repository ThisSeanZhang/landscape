use landscape_macro::{LdCreate, LdUpdate};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::database::ServiceConfigError;
use crate::database::repository::LandscapeDBStore;
use crate::database::validator::ValidatableConfig;
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

use super::error::WanShaperConfigError;

/// Maximum egress rate accepted in the config (10 Gbps in kbps).
pub const MAX_EGRESS_KBPS: u32 = 10_000_000;
/// CAKE stores the per-packet overhead as `s16`; keep the config within its range.
pub const OVERHEAD_MIN: i32 = i16::MIN as i32;
pub const OVERHEAD_MAX: i32 = i16::MAX as i32;
/// Maximum minimum-packet-size compensation (CAKE stores it as `u16`).
pub const MAX_MPU: u16 = 1500;

/// Per-WAN-link egress shaper configuration (one row per `wan_links.id`).
///
/// Enforcement is the leaf `cake` (`bandwidth = egress_kbps` plus overhead/MPU
/// compensation), attached under the iface's HTB dispatcher. Classification
/// (which tin a packet enters) is NOT configured here — it comes from the
/// `qos_class` produced by the DNS/IP/port flow rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, LdCreate, LdUpdate)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WanLinkShaperConfig {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,

    /// Referenced WAN link (`wan_links.id`); exactly one shaper per link.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub link_id: Uuid,

    /// Pure remark; the reference key is `link_id`.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub remark: String,

    #[serde(default)]
    pub enable: bool,

    /// Egress shaping rate in kbps (a CAKE leaf's `bandwidth`).
    #[serde(default)]
    pub egress_kbps: u32,

    /// Per-packet encapsulation overhead for CAKE (`None` = derive from the
    /// link kind + VLAN layers). Signed, matching CAKE's `s16` storage.
    #[serde(default)]
    pub overhead: Option<i32>,
    /// Minimum packet size for CAKE (`None` = derive from the link kind).
    #[serde(default)]
    pub mpu: Option<u16>,

    #[serde(default)]
    pub diffserv: DiffservMode,

    #[serde(default)]
    pub ack_filter: bool,
    /// Clear DSCP on egress (PPPoE path needs the eBPF-side wash as well).
    #[serde(default)]
    pub wash: bool,

    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

/// CAKE diffserv bucket mode.
///
/// Only the four-tin layout is offered: classification maps the semantic
/// `QosClass` directly to a tin minor (`Bulk=1`, `BestEffort=2`, `Video=3`,
/// `Voice=4`). The three-tin layout has no separate Video tin and would need
/// mode-aware folding, so it is intentionally not supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DiffservMode {
    /// Bulk / BestEffort / Video / Voice (four tins, `1:1`..`1:4`).
    #[default]
    Diffserv4,
    /// Single fair-queue tin, `skb->priority` ignored.
    BestEffort,
}

impl LandscapeDBStore<Uuid> for WanLinkShaperConfig {
    fn get_id(&self) -> Uuid {
        self.id
    }

    fn get_update_at(&self) -> f64 {
        self.update_at
    }

    fn set_update_at(&mut self, ts: f64) {
        self.update_at = ts;
    }
}

impl ValidatableConfig for WanLinkShaperConfig {
    fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.enable && (self.egress_kbps == 0 || self.egress_kbps > MAX_EGRESS_KBPS) {
            return Err(WanShaperConfigError::InvalidEgressKbps {
                value: self.egress_kbps,
                max: MAX_EGRESS_KBPS,
            }
            .into());
        }
        if let Some(overhead) = self.overhead
            && !(OVERHEAD_MIN..=OVERHEAD_MAX).contains(&overhead)
        {
            return Err(WanShaperConfigError::InvalidOverhead { value: overhead }.into());
        }
        if let Some(mpu) = self.mpu
            && mpu > MAX_MPU
        {
            return Err(WanShaperConfigError::InvalidMpu { value: mpu }.into());
        }
        Ok(())
    }
}
