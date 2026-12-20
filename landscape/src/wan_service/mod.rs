use std::path::{Path, PathBuf};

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
    write_queue_masks(&queues_path, iface_name, &balance)
}

fn write_queue_masks(
    queues_path: &Path,
    iface_name: &str,
    balance: &IfaceCpuSoftBalance,
) -> Result<(), IfaceServiceError> {
    if !queues_path.exists() {
        return Ok(());
    }

    let entries = std::fs::read_dir(queues_path).map_err(|e| {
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
    use super::*;

    #[test]
    fn sets_and_resets_queue_masks_without_touching_host_interfaces() {
        let queues = tempfile::tempdir().unwrap();
        let tx = queues.path().join("tx-0/xps_cpus");
        let rx = queues.path().join("rx-0/rps_cpus");
        for file in [&tx, &rx] {
            std::fs::create_dir(file.parent().unwrap()).unwrap();
            std::fs::write(file, "0").unwrap();
        }
        for (xps, rps) in [("6", "3"), ("0", "0")] {
            let balance = IfaceCpuSoftBalance { xps: xps.into(), rps: rps.into() };
            write_queue_masks(queues.path(), "test0", &balance).unwrap();
            assert_eq!(std::fs::read_to_string(&tx).unwrap(), xps);
            assert_eq!(std::fs::read_to_string(&rx).unwrap(), rps);
        }
    }

    #[test]
    fn queue_write_failure_identifies_the_interface() {
        let queues = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(queues.path().join("rx-0/rps_cpus")).unwrap();
        let balance = IfaceCpuSoftBalance { xps: "0".into(), rps: "0".into() };
        assert!(matches!(
            write_queue_masks(queues.path(), "test0", &balance),
            Err(IfaceServiceError::SetCpuBalanceFailed { iface_name }) if iface_name == "test0"
        ));
    }
}
