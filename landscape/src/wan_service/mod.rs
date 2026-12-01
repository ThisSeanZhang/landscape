use std::path::PathBuf;

use landscape_common::{
    domain::iface::{IfaceCpuSoftBalance, IfaceServiceError},
    domain::lan::ipv6::mark_wan_iid,
};

pub mod dhcpv4_client;
pub mod ipv6pd_client;
pub mod pppd_service;
pub mod pppoe_client;
pub mod wan_route_service;

/// Generate a WAN namespace IID for IPv6 PD / static NAT6 sharing.
pub fn generate_wan_iid() -> u64 {
    mark_wan_iid(rand::random::<u64>())
}

pub(crate) fn setting_iface_balance(
    iface_name: &str,
    balance: IfaceCpuSoftBalance,
) -> Result<(), IfaceServiceError> {
    let queues_path = PathBuf::from(format!("/sys/class/net/{}/queues", iface_name));
    if !queues_path.exists() {
        return Ok(());
    }

    let entries = std::fs::read_dir(&queues_path).map_err(|e| {
        tracing::error!("reading {:?} failed: {e:?}", queues_path);
        IfaceServiceError::SetCpuBalanceFailed { iface_name: iface_name.to_string() }
    })?;

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();

        if name.starts_with("tx-") {
            let xps_path = entry.path().join("xps_cpus");
            if xps_path.exists()
                && let Err(e) = std::fs::write(&xps_path, &balance.xps)
            {
                tracing::error!("setting xps_cpus for {} at {:?} error: {:?}", name, xps_path, e);
                return Err(IfaceServiceError::SetCpuBalanceFailed {
                    iface_name: iface_name.to_string(),
                });
            }
        }

        if name.starts_with("rx-") {
            let rps_path = entry.path().join("rps_cpus");
            if rps_path.exists()
                && let Err(e) = std::fs::write(&rps_path, &balance.rps)
            {
                tracing::error!("setting rps_cpus for {} at {:?} error: {:?}", name, rps_path, e);
                return Err(IfaceServiceError::SetCpuBalanceFailed {
                    iface_name: iface_name.to_string(),
                });
            }
        }
    }

    Ok(())
}

pub fn cpu_nums() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

#[cfg(test)]
mod tests {

    use landscape_common::domain::iface::IfaceCpuSoftBalance;

    use super::setting_iface_balance;

    #[test]
    fn test_setting_balance() {
        setting_iface_balance("ens6", IfaceCpuSoftBalance { xps: "6".into(), rps: "6".into() })
            .unwrap();
    }

    #[test]
    fn test_reset_balance() {
        setting_iface_balance("ens6", IfaceCpuSoftBalance { xps: "0".into(), rps: "0".into() })
            .unwrap();
    }
}
