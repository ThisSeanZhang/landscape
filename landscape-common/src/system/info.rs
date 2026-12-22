use std::sync::Arc;

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use sysinfo::System;

use crate::VERSION;

pub static LAND_SYS_BASE_INFO: Lazy<LandscapeSystemInfo> = Lazy::new(LandscapeSystemInfo::new);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct XdpRedirectAbleInfo {
    pub ifname: String,
    pub redirect_able: bool,
}

/// System Basic Information
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LandscapeSystemInfo {
    /// Hostname
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub host_name: Option<String>,
    /// System Name (e.g., Linux)
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub system_name: Option<String>,
    /// Kernel Version
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub kernel_version: Option<String>,
    /// OS Version
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub os_version: Option<String>,
    /// Landscape Version
    pub landscape_version: String,
    /// CPU Architecture
    pub cpu_arch: String,
    /// System Start Time (Timestamp)
    pub start_at: u64,
}

impl Default for LandscapeSystemInfo {
    fn default() -> Self {
        Self::new()
    }
}

impl LandscapeSystemInfo {
    pub fn new() -> LandscapeSystemInfo {
        let start_at = System::boot_time().unwrap_or_default();
        let cpu_arch = System::cpu_arch();
        let host_name = System::host_name().ok();
        let system_name = System::name().ok();
        let kernel_version = System::kernel_version().ok();
        let os_version = System::os_version().ok();
        let landscape_version = VERSION.to_string();

        LandscapeSystemInfo {
            start_at,
            host_name,
            system_name,
            kernel_version,
            os_version,
            landscape_version,
            cpu_arch,
        }
    }
}

/// CPU Usage Information
#[derive(Clone, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CpuUsage {
    /// CPU Usage Percentage
    pub usage: f32,
    /// CPU Name
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub name: Arc<str>,
    /// Vendor ID
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub vendor_id: Arc<str>,
    /// Brand
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub brand: Arc<str>,
    /// Frequency in MHz
    pub frequency: u64,
    /// Temperature in Celsius (Optional)
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub temperature: Option<f32>,
}

impl From<&sysinfo::Cpu> for CpuUsage {
    fn from(cpu: &sysinfo::Cpu) -> Self {
        CpuUsage {
            usage: cpu.usage(),
            name: cpu.name().into(),
            vendor_id: cpu.vendor_id().into(),
            brand: cpu.brand().into(),
            frequency: cpu.frequency(),
            temperature: None, // Populated later via Components
        }
    }
}

/// Memory Usage Information
#[derive(Clone, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MemUsage {
    /// Total Memory in Bytes
    pub total_mem: u64,
    /// Used Memory in Bytes
    pub used_mem: u64,
    /// Total Swap in Bytes
    pub total_swap: u64,
    /// Used Swap in Bytes
    pub used_swap: u64,
}

/// System Load Average
#[derive(Clone, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LoadAvg {
    /// Average load within one minute.
    pub one: f64,
    /// Average load within five minutes.
    pub five: f64,
    /// Average load within fifteen minutes.
    pub fifteen: f64,
}

impl From<sysinfo::LoadAvg> for LoadAvg {
    fn from(sysinfo::LoadAvg { one, five, fifteen }: sysinfo::LoadAvg) -> Self {
        LoadAvg { one, five, fifteen }
    }
}

/// Channel identified from the sensor label. Unrecognized channels remain visible as other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum TemperatureSensorKind {
    CpuPackage,
    CpuDie,
    CpuThermal,
    CpuControl,
    CpuCore,
    Nvme,
    Other,
}

/// One temperature channel reported by sysinfo. All readings are in degrees Celsius.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TemperatureSensor {
    /// OS-provided identifier, which can change after a reboot.
    pub id: Option<String>,
    pub label: String,
    pub kind: TemperatureSensorKind,
    /// Physical core number if the sensor reports one.
    pub core_index: Option<usize>,
    /// Current reading, absent if the sensor cannot be read.
    pub temperature: Option<f32>,
    /// Highest temperature reported or observed by sysinfo.
    pub max: Option<f32>,
    /// Hardware critical threshold.
    pub critical: Option<f32>,
}

/// Landscape Runtime Status
#[derive(Clone, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LandscapeStatus {
    /// Global CPU Usage Percentage
    pub global_cpu_info: f32,
    /// Global/Package CPU Temperature in Celsius
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub global_cpu_temp: Option<f32>,
    /// All discovered temperature channels, including non-CPU sensors.
    #[serde(default)]
    pub temperature_sensors: Vec<TemperatureSensor>,
    /// Per-CPU Usage Information
    pub cpus: Vec<CpuUsage>,
    /// Memory Usage Information
    pub mem: MemUsage,
    /// System Uptime in Seconds
    pub uptime: u64,
    /// Load Average Information
    pub load_avg: LoadAvg,
}
