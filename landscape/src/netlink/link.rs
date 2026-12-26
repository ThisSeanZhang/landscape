use futures::stream::TryStreamExt;
use landscape_common::domain::iface::{SysIface, VlanCreateError};
use rtnetlink::Handle;

use super::convert::parse_link_message;
use super::handle::create_handle;

pub async fn get_iface_by_name(name: &str) -> Option<SysIface> {
    let handle = create_handle().ok()?;
    let mut links = handle.link().get().match_name(name.to_string()).execute();

    if let Ok(Some(msg)) = links.try_next().await { parse_link_message(msg) } else { None }
}

pub async fn get_iface_by_name_with_handle(handle: &Handle, name: &str) -> Option<SysIface> {
    let mut links = handle.link().get().match_name(name.to_string()).execute();

    if let Ok(Some(msg)) = links.try_next().await { parse_link_message(msg) } else { None }
}

pub async fn get_all_devices() -> Vec<SysIface> {
    let handle = match create_handle() {
        Ok(h) => h,
        Err(_) => return vec![],
    };
    let mut links = handle.link().get().execute();
    let mut result = vec![];
    while let Some(msg) = links.try_next().await.unwrap() {
        if let Some(data) = parse_link_message(msg) {
            if data.is_lo() {
                continue;
            }
            result.push(data);
        }
    }
    result
}

pub async fn create_bridge(name: String) -> bool {
    use rtnetlink::LinkBridge;

    let handle = match create_handle() {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("create netlink handle for bridge '{name}' failed: {e:?}");
            return false;
        }
    };
    match handle.link().add(LinkBridge::new(&name).build()).execute().await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!("create bridge '{name}' failed: {e:?}");
            false
        }
    }
}

pub async fn create_vlan(
    name: String,
    parent_index: u32,
    vlan_id: u16,
) -> Result<(), VlanCreateError> {
    create_vlan_with_state(&name, parent_index, vlan_id, false).await
}

pub(crate) async fn create_vlan_with_state(
    name: &str,
    parent_index: u32,
    vlan_id: u16,
    up: bool,
) -> Result<(), VlanCreateError> {
    let handle = match create_handle() {
        Ok(h) => h,
        Err(e) => {
            let detail = format!("failed to create netlink handle: {e}");
            tracing::error!(name, %detail, "create vlan netlink handle failed");
            return Err(VlanCreateError::Failed { name: name.to_string(), detail });
        }
    };

    match create_vlan_link(&handle, name, parent_index, vlan_id, up).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let error = classify_vlan_error(name, e);
            log_vlan_create_error(name, parent_index, vlan_id, &error);
            Err(error)
        }
    }
}

async fn create_vlan_link(
    handle: &Handle,
    name: &str,
    parent_index: u32,
    vlan_id: u16,
    up: bool,
) -> Result<(), rtnetlink::Error> {
    use rtnetlink::LinkVlan;

    let vlan = LinkVlan::new(name, parent_index, vlan_id);
    let vlan = if up { vlan.up() } else { vlan };
    let result = handle.link().add(vlan.build()).execute().await;
    // Linux refuses IFF_UP on a VLAN whose parent is administratively down.
    // Keep it configurable without changing the parent's administrative state.
    match result {
        Err(rtnetlink::Error::NetlinkError(err)) if up && err.raw_code() == -libc::ENETDOWN => {
            handle.link().add(LinkVlan::new(name, parent_index, vlan_id).build()).execute().await
        }
        result => result,
    }
}

fn classify_vlan_error(name: &str, error: rtnetlink::Error) -> VlanCreateError {
    match error {
        rtnetlink::Error::NetlinkError(err) => {
            classify_vlan_errno(name, err.raw_code(), err.to_string())
        }
        other => VlanCreateError::Failed {
            name: name.to_string(),
            detail: format!("netlink error: {other}"),
        },
    }
}

fn classify_vlan_errno(name: &str, code: i32, detail: String) -> VlanCreateError {
    let name = name.to_string();
    if code == -libc::EPERM || code == -libc::EACCES {
        VlanCreateError::PermissionDenied { name, detail }
    } else if code == -libc::EEXIST {
        VlanCreateError::AlreadyExists { name }
    } else if code == -libc::ENODEV {
        VlanCreateError::ParentNotFound { name }
    } else if code == -libc::ENETDOWN {
        VlanCreateError::ParentDown { name }
    } else if code == -libc::EOPNOTSUPP {
        VlanCreateError::KernelUnsupported { name, detail }
    } else {
        VlanCreateError::Failed {
            name,
            detail: format!("netlink error (errno {code}): {detail}"),
        }
    }
}

fn log_vlan_create_error(name: &str, parent_index: u32, vlan_id: u16, error: &VlanCreateError) {
    tracing::error!(
        name,
        parent_index,
        vlan_id,
        error = %error,
        "create vlan failed"
    );
}

/// Delete the exact interface checked by the service, without resolving a reused name.
pub(crate) async fn delete_link_by_index(index: u32) -> bool {
    let Ok(handle) = create_handle() else { return false };
    if let Err(error) = handle.link().del(index).execute().await {
        tracing::error!(index, %error, "failed to delete interface");
        return false;
    }
    true
}

pub async fn delete_link(name: String) -> bool {
    let handle = match create_handle() {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("create netlink handle for deleting link '{name}' failed: {e:?}");
            return false;
        }
    };
    let mut result = handle.link().get().match_name(name.clone()).execute();
    loop {
        match result.try_next().await {
            Ok(link) => match link {
                Some(link) => match handle.link().del(link.header.index).execute().await {
                    Ok(()) => return true,
                    Err(e) => {
                        tracing::error!("delete link '{name}' failed: {e:?}");
                    }
                },
                None => {
                    return false;
                }
            },
            Err(e) => {
                tracing::error!("lookup link '{name}' for delete failed: {e:?}");
                return false;
            }
        }
    }
}

pub async fn delete_bridge(name: String) -> bool {
    delete_link(name).await
}

pub async fn delete_vlan(name: String) -> bool {
    delete_link(name).await
}

/// Attach the link to a bridge (its controller).
/// This is equivalent to ip link set LINK master BRIDGE.
/// To succeed, both the bridge and the link that is being attached must be UP.
pub async fn set_controller(link_name: &str, master_index: Option<u32>) -> Option<SysIface> {
    if let Some(dev) = get_iface_by_name(link_name).await {
        use netlink_packet_route::link::{LinkAttribute, LinkMessage};

        let handle = match create_handle() {
            Ok(h) => h,
            Err(e) => {
                tracing::error!("create netlink handle for '{link_name}' failed: {e:?}");
                return None;
            }
        };
        let mut msg = LinkMessage::default();
        msg.header.index = dev.index;
        msg.attributes = vec![LinkAttribute::Controller(master_index.unwrap_or(0))];

        match handle.link().change(msg).execute().await {
            Ok(()) => Some(dev),
            Err(e) => {
                tracing::error!(
                    "set controller {:?} on '{}' failed: {e:?}",
                    master_index,
                    link_name
                );
                None
            }
        }
    } else {
        None
    }
}

pub async fn change_dev_status(iface_name: &str, up: bool) -> Option<SysIface> {
    if let Some(dev) = get_iface_by_name(iface_name).await {
        let status = if up { "up" } else { "down" };
        match std::process::Command::new("ip").args(["link", "set", iface_name, status]).output() {
            Ok(output) if output.status.success() => Some(dev),
            Ok(output) => {
                tracing::error!(
                    "ip link set {} {} exited with {}: {}",
                    iface_name,
                    status,
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
                None
            }
            Err(e) => {
                tracing::error!("failed to execute ip link set {iface_name} {status}: {e}");
                None
            }
        }
    } else {
        None
    }
}

/// Authoritative netlink interface lookup that distinguishes confirmed absence
/// (`Ok(None)` on `ENODEV` or empty dump) from netlink or parse failures (`Err`).
pub async fn probe_iface_by_name(name: &str) -> Result<Option<SysIface>, String> {
    let handle = create_handle().map_err(|e| format!("create netlink handle failed: {e}"))?;
    let mut links = handle.link().get().match_name(name.to_string()).execute();
    match links.try_next().await {
        Ok(Some(msg)) => parse_link_message(msg)
            .map(Some)
            .ok_or_else(|| format!("failed to parse netlink link message for '{name}'")),
        Ok(None) => Ok(None),
        Err(rtnetlink::Error::NetlinkError(err)) if err.raw_code() == -libc::ENODEV => Ok(None),
        Err(err) => Err(format!("netlink lookup by name '{name}' failed: {err}")),
    }
}

/// Authoritative netlink lookup by kernel `ifindex`, distinguishing confirmed
/// absence (`Ok(None)` on `ENODEV`) from netlink or parse errors (`Err`).
pub async fn probe_iface_by_index(index: u32) -> Result<Option<SysIface>, String> {
    let handle = create_handle().map_err(|e| format!("create netlink handle failed: {e}"))?;
    let mut links = handle.link().get().match_index(index).execute();
    match links.try_next().await {
        Ok(Some(msg)) => parse_link_message(msg)
            .map(Some)
            .ok_or_else(|| format!("failed to parse netlink link message for ifindex {index}")),
        Ok(None) => Ok(None),
        Err(rtnetlink::Error::NetlinkError(err)) if err.raw_code() == -libc::ENODEV => Ok(None),
        Err(err) => Err(format!("netlink lookup by ifindex {index} failed: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_vlan_errno_maps_common_kernel_failures() {
        assert!(matches!(
            classify_vlan_errno("eth0.100", -libc::EPERM, "denied".into()),
            VlanCreateError::PermissionDenied { name, .. } if name == "eth0.100"
        ));
        assert!(matches!(
            classify_vlan_errno("eth0.100", -libc::EEXIST, "exists".into()),
            VlanCreateError::AlreadyExists { name } if name == "eth0.100"
        ));
        assert!(matches!(
            classify_vlan_errno("eth0.100", -libc::ENODEV, "missing".into()),
            VlanCreateError::ParentNotFound { name } if name == "eth0.100"
        ));
        assert!(matches!(
            classify_vlan_errno("eth0.100", -libc::ENETDOWN, "down".into()),
            VlanCreateError::ParentDown { name } if name == "eth0.100"
        ));
        assert!(matches!(
            classify_vlan_errno("eth0.100", -libc::EOPNOTSUPP, "unsupported".into()),
            VlanCreateError::KernelUnsupported { name, .. } if name == "eth0.100"
        ));
        assert!(matches!(
            classify_vlan_errno("eth0.100", -libc::EINVAL, "invalid".into()),
            VlanCreateError::Failed { name, .. } if name == "eth0.100"
        ));
    }
}
