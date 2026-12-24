//! Native container networking (`none`, `veth`, `bridge`) via `rtnetlink` and
//! Linux network namespaces (`/run/netns/ld-<hash>`).
//!
//! All `unshare(CLONE_NEWNET)` and `setns(CLONE_NEWNET)` calls run inside
//! dedicated short-lived OS threads (`std::thread::spawn`) that exit
//! immediately after completing their netlink work, so Tokio worker threads
//! never change network namespace.

use std::{
    fs::File,
    net::{IpAddr, Ipv4Addr},
    os::fd::AsRawFd as _,
    path::{Path, PathBuf},
};

use futures::TryStreamExt as _;
use landscape_common::system::container::{
    ContainerNetworkConfig, ContainerNetworkMode,
    network::{CONTAINER_BRIDGE_MAX_SUFFIX_LEN, CONTAINER_BRIDGE_PREFIX},
};
use netlink_packet_route::route::RouteScope;
use nix::{
    errno::Errno,
    mount::{MntFlags, MsFlags, mount, umount2},
    sched::{CloneFlags, setns, unshare},
};
use rtnetlink::{LinkBridge, LinkUnspec, LinkVeth, RouteMessageBuilder};
use sha2::{Digest as _, Sha256};

use crate::{
    bundle::validate_container_id,
    error::{ContainerError, ContainerResult},
};

const NETNS_RUN_DIR: &str = "/run/netns";
const CONTAINER_IFNAME: &str = "eth0";

/// Resolved network attachment parameters for starting a container.
#[derive(Debug, Clone)]
pub enum NetworkAttachment {
    /// Isolated network namespace (loopback only).
    None,
    /// Point-to-point routed veth directly to the host.
    Veth { container_ipv4: Option<Ipv4Addr>, host_ipv4: Option<Ipv4Addr>, mac: Option<[u8; 6]> },
    /// Veth attached to a managed host bridge.
    Bridge {
        network: ContainerNetworkConfig,
        container_ipv4: Option<Ipv4Addr>,
        mac: Option<[u8; 6]>,
    },
}

/// Active network resources created for a container, passed into `BundleOptions`.
#[derive(Debug, Clone)]
pub struct AttachedNetwork {
    pub netns_path: PathBuf,
    pub host_veth: String,
    pub host_ifindex: u32,
    pub dns_server: Option<String>,
}

/// Live interface & route snapshot read from inside a container's network namespace.
#[derive(Debug, Clone, Default)]
pub struct LiveNetnsInfo {
    pub mac: Option<String>,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    pub ipv4_gateway: Option<String>,
    pub ipv6_gateway: Option<String>,
}

/// Parse a `aa:bb:cc:dd:ee:ff` MAC string into 6 bytes.
pub fn parse_mac(mac: &str) -> ContainerResult<[u8; 6]> {
    let parts: Vec<&str> = mac.trim().split(':').collect();
    if parts.len() != 6 {
        return Err(ContainerError::Runtime(format!("invalid MAC address: {mac:?}")));
    }
    let mut out = [0u8; 6];
    for (slot, part) in out.iter_mut().zip(parts) {
        if part.len() != 2 {
            return Err(ContainerError::Runtime(format!("invalid MAC address: {mac:?}")));
        }
        *slot = u8::from_str_radix(part, 16)
            .map_err(|_| ContainerError::Runtime(format!("invalid MAC address: {mac:?}")))?;
    }
    if out == [0u8; 6] || (out[0] & 1) != 0 {
        return Err(ContainerError::Runtime(format!(
            "MAC address must be a non-zero unicast address: {mac:?}"
        )));
    }
    Ok(out)
}

/// Deterministic 8-hex-char identifier derived from `container_id` so Linux
/// interface names (`ldv-<8hex>`, `ldp-<8hex>`) always stay within `IFNAMSIZ`.
fn short_id(container_id: &str) -> String {
    let digest = Sha256::digest(container_id.as_bytes());
    format!("{:02x}{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2], digest[3])
}

pub fn netns_path_for(container_id: &str) -> PathBuf {
    Path::new(NETNS_RUN_DIR).join(format!("ld-{}", short_id(container_id)))
}

pub fn host_veth_name_for(container_id: &str) -> String {
    format!("ldv-{}", short_id(container_id))
}

fn peer_veth_name_for(container_id: &str) -> String {
    format!("ldp-{}", short_id(container_id))
}

fn validate_managed_bridge_name(bridge_name: &str) -> ContainerResult<()> {
    let Some(suffix) = bridge_name.strip_prefix(CONTAINER_BRIDGE_PREFIX) else {
        return Err(ContainerError::Runtime(format!(
            "container bridge name {bridge_name:?} must start with {CONTAINER_BRIDGE_PREFIX:?}"
        )));
    };
    if suffix.is_empty()
        || suffix.len() > CONTAINER_BRIDGE_MAX_SUFFIX_LEN
        || !suffix.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ContainerError::Runtime(format!(
            "invalid container bridge name {bridge_name:?} (suffix must be 1..={CONTAINER_BRIDGE_MAX_SUFFIX_LEN} chars)"
        )));
    }
    Ok(())
}

/// Ensure a managed host bridge (`br-ld*`) exists, carries **only**
/// `<gateway>/<prefix>` as its IPv4 address (converging gateway/prefix changes
/// idempotently), and is UP.
pub async fn ensure_bridge(config: &ContainerNetworkConfig) -> ContainerResult<u32> {
    validate_managed_bridge_name(&config.bridge_name)?;
    let gateway: Ipv4Addr = config.gateway.parse().map_err(|_| {
        ContainerError::Runtime(format!("invalid bridge gateway IPv4: {:?}", config.gateway))
    })?;
    if !is_valid_unicast_ipv4(gateway)
        || !ipv4_is_valid_host_in_subnet(gateway, gateway, config.prefix)
    {
        return Err(ContainerError::Runtime(format!(
            "invalid bridge gateway {gateway}/{}",
            config.prefix
        )));
    }

    let (conn, handle, _) = rtnetlink::new_connection()
        .map_err(|e| ContainerError::Runtime(format!("rtnetlink connection failed: {e}")))?;
    let conn_task = tokio::spawn(conn);

    let result = async {
        let (index, created_new) = match find_link_index(&handle, &config.bridge_name).await? {
            Some(idx) => (idx, false),
            None => {
                handle
                    .link()
                    .add(LinkBridge::new(&config.bridge_name).build())
                    .execute()
                    .await
                    .map_err(|e| {
                        ContainerError::Runtime(format!(
                            "failed to create bridge '{}': {e}",
                            config.bridge_name
                        ))
                    })?;
                let idx =
                    find_link_index(&handle, &config.bridge_name).await?.ok_or_else(|| {
                        ContainerError::Runtime(format!(
                            "bridge '{}' created but not found",
                            config.bridge_name
                        ))
                    })?;
                (idx, true)
            }
        };

        let configure_result = async {
            sync_bridge_ipv4(&handle, index, &config.bridge_name, gateway, config.prefix).await?;
            handle
                .link()
                .set(LinkUnspec::new_with_index(index).up().build())
                .execute()
                .await
                .map_err(|e| {
                    ContainerError::Runtime(format!(
                        "failed to bring bridge '{}' up: {e}",
                        config.bridge_name
                    ))
                })?;
            Ok::<(), ContainerError>(())
        }
        .await;

        if let Err(err) = configure_result {
            if created_new {
                let _ = handle.link().del(index).execute().await;
            }
            return Err(err);
        }
        Ok::<u32, ContainerError>(index)
    }
    .await;

    conn_task.abort();
    result
}

/// Declaratively converge a Landscape-managed bridge's IPv4 addresses to
/// exactly `<gateway>/<prefix>`:
/// - If `<gateway>/<prefix>` already exists, keeps it.
/// - If `<gateway>` exists with a different prefix, removes that stale prefix
///   first (Linux returns `EEXIST` otherwise) and adds `<gateway>/<prefix>`.
/// - Removes any other stale IPv4 addresses after `<gateway>/<prefix>` is active.
async fn sync_bridge_ipv4(
    handle: &rtnetlink::Handle,
    index: u32,
    bridge_name: &str,
    gateway: Ipv4Addr,
    prefix: u8,
) -> ContainerResult<()> {
    let mut addrs = handle.address().get().set_link_index_filter(index).execute();
    let mut exact_present = false;
    let mut same_ip_other_prefix = Vec::new();
    let mut other_ipv4_addrs = Vec::new();

    while let Some(msg) = addrs.try_next().await.map_err(|e| {
        ContainerError::Runtime(format!(
            "failed to enumerate addresses on bridge '{bridge_name}': {e}"
        ))
    })? {
        let ipv4 = msg.attributes.iter().find_map(|attr| match attr {
            netlink_packet_route::address::AddressAttribute::Local(IpAddr::V4(ip))
            | netlink_packet_route::address::AddressAttribute::Address(IpAddr::V4(ip)) => Some(*ip),
            _ => None,
        });
        let Some(ip) = ipv4 else {
            continue;
        };
        if ip == gateway && msg.header.prefix_len == prefix {
            exact_present = true;
        } else if ip == gateway {
            same_ip_other_prefix.push(msg);
        } else {
            other_ipv4_addrs.push(msg);
        }
    }

    // Same IP with a different prefix must be removed before adding the new
    // prefix because Linux rejects same-IP add with EEXIST. Record removed
    // prefixes so we can best-effort restore the previous address if adding
    // the new prefix fails.
    let mut removed_same_ip_prefixes = Vec::new();
    for stale in same_ip_other_prefix {
        let old_prefix = stale.header.prefix_len;
        handle.address().del(stale).execute().await.map_err(|e| {
            ContainerError::Runtime(format!(
                "failed to remove stale prefix for {gateway} on bridge '{bridge_name}': {e}"
            ))
        })?;
        removed_same_ip_prefixes.push(old_prefix);
    }

    if !exact_present
        && let Err(e) = handle.address().add(index, IpAddr::V4(gateway), prefix).execute().await
    {
        for old_prefix in removed_same_ip_prefixes {
            let _ = handle.address().add(index, IpAddr::V4(gateway), old_prefix).execute().await;
        }
        return Err(ContainerError::Runtime(format!(
            "failed to add {gateway}/{prefix} on bridge '{bridge_name}': {e}"
        )));
    }

    for stale in other_ipv4_addrs {
        handle.address().del(stale).execute().await.map_err(|e| {
            ContainerError::Runtime(format!(
                "failed to remove old IPv4 from bridge '{bridge_name}': {e}"
            ))
        })?;
    }

    Ok(())
}

/// Sweep container-owned `ldv-*` host veth interfaces and `/run/netns/ld-*`
/// bind-mounts, skipping any container IDs in `exclude_container_ids` (e.g.
/// containers that failed to stop cleanly and may still be running). Does NOT
/// touch managed bridges.
pub async fn cleanup_all_stale_container_networks(exclude_container_ids: &[String]) {
    let excluded_veths: std::collections::HashSet<String> =
        exclude_container_ids.iter().map(|id| host_veth_name_for(id)).collect();
    let excluded_netns: std::collections::HashSet<String> =
        exclude_container_ids.iter().map(|id| format!("ld-{}", short_id(id))).collect();

    if let Ok((conn, handle, _)) = rtnetlink::new_connection() {
        let conn_task = tokio::spawn(conn);
        let mut links = handle.link().get().execute();
        let mut to_delete = Vec::new();
        while let Ok(Some(msg)) = links.try_next().await {
            let should_delete = msg.attributes.iter().any(|attr| {
                matches!(
                    attr,
                    netlink_packet_route::link::LinkAttribute::IfName(name)
                        if name.starts_with("ldv-") && !excluded_veths.contains(name)
                )
            });
            if should_delete {
                to_delete.push(msg.header.index);
            }
        }
        for idx in to_delete {
            let _ = handle.link().del(idx).execute().await;
        }
        conn_task.abort();
    }

    let _ = tokio::task::spawn_blocking(move || {
        let dir = Path::new(NETNS_RUN_DIR);
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with("ld-") && !excluded_netns.contains(name_str.as_ref()) {
                let _ = remove_named_netns(&entry.path());
            }
        }
    })
    .await;
}

/// Delete a managed host bridge if it exists.
pub async fn delete_bridge(bridge_name: &str) -> ContainerResult<()> {
    validate_managed_bridge_name(bridge_name)?;
    let (conn, handle, _) = rtnetlink::new_connection()
        .map_err(|e| ContainerError::Runtime(format!("rtnetlink connection failed: {e}")))?;
    let conn_task = tokio::spawn(conn);

    let result = async {
        if let Some(index) = find_link_index(&handle, bridge_name).await? {
            handle.link().del(index).execute().await.map_err(|e| {
                ContainerError::Runtime(format!("failed to delete bridge '{bridge_name}': {e}"))
            })?;
        }
        Ok::<(), ContainerError>(())
    }
    .await;

    conn_task.abort();
    result
}

/// Prepare networking for `container_id` according to `attachment`.
///
/// Returns `Ok(None)` for [`NetworkAttachment::None`], or `Ok(Some(AttachedNetwork))`
/// containing the netns path and optional DNS server to pass into `BundleOptions`.
/// On failure any partially created veth/netns is cleaned up before returning.
pub async fn attach_container_network(
    container_id: &str,
    attachment: &NetworkAttachment,
) -> ContainerResult<Option<AttachedNetwork>> {
    validate_container_id(container_id)?;

    // Validate bridge/veth parameters BEFORE detaching any existing resources
    // so an invalid request never tears down live networking.
    match attachment {
        NetworkAttachment::Bridge { network, container_ipv4, .. } => {
            validate_managed_bridge_name(&network.bridge_name)?;
            let gw: Ipv4Addr = network.gateway.parse().map_err(|_| {
                ContainerError::Runtime(format!(
                    "invalid bridge gateway IPv4: {:?}",
                    network.gateway
                ))
            })?;
            if !is_valid_unicast_ipv4(gw) || !ipv4_is_valid_host_in_subnet(gw, gw, network.prefix) {
                return Err(ContainerError::Runtime(format!(
                    "invalid bridge gateway {gw}/{}",
                    network.prefix
                )));
            }
            if let Some(ip) = container_ipv4
                && (*ip == gw
                    || !is_valid_unicast_ipv4(*ip)
                    || !ipv4_is_valid_host_in_subnet(*ip, gw, network.prefix))
            {
                return Err(ContainerError::Runtime(format!(
                    "container IPv4 {ip} is not a valid host address in bridge subnet {gw}/{}",
                    network.prefix
                )));
            }
        }
        NetworkAttachment::Veth { container_ipv4, host_ipv4, .. } => {
            if let Some(ip) = container_ipv4
                && !is_valid_unicast_ipv4(*ip)
            {
                return Err(ContainerError::Runtime(format!("invalid veth container_ipv4: {ip}")));
            }
            if let Some(ip) = host_ipv4
                && !is_valid_unicast_ipv4(*ip)
            {
                return Err(ContainerError::Runtime(format!("invalid veth host_ipv4: {ip}")));
            }
            if let (Some(c_ip), Some(h_ip)) = (container_ipv4, host_ipv4)
                && c_ip == h_ip
            {
                return Err(ContainerError::Runtime(format!(
                    "veth container_ipv4 and host_ipv4 must be distinct (both are {c_ip})"
                )));
            }
        }
        _ => {}
    }

    // Tear down any stale netns/veth from a prior run (including when
    // switching a container to `None` mode).
    detach_container_network(container_id).await?;

    if matches!(attachment, NetworkAttachment::None) {
        return Ok(None);
    }

    let netns_path = netns_path_for(container_id);
    let host_veth = host_veth_name_for(container_id);
    let peer_veth = peer_veth_name_for(container_id);

    let setup_result: ContainerResult<AttachedNetwork> = async {
        // 1. Create the named netns on a dedicated OS thread.
        let ns_path_clone = netns_path.clone();
        tokio::task::spawn_blocking(move || create_named_netns(&ns_path_clone))
            .await
            .map_err(|_| ContainerError::Runtime("netns creation thread panicked".to_string()))??;

        let (conn, handle, _) = rtnetlink::new_connection()
            .map_err(|e| ContainerError::Runtime(format!("rtnetlink connection failed: {e}")))?;
        let conn_task = tokio::spawn(conn);

        let host_setup: ContainerResult<(u32, Option<String>)> = async {
            // 2. Create veth pair on host.
            handle
                .link()
                .add(LinkVeth::new(&host_veth, &peer_veth).build())
                .execute()
                .await
                .map_err(|e| {
                    ContainerError::Runtime(format!(
                        "failed to create veth pair '{host_veth}'/'{peer_veth}': {e}"
                    ))
                })?;

            let host_idx = find_link_index(&handle, &host_veth).await?.ok_or_else(|| {
                ContainerError::Runtime(format!("host veth '{host_veth}' not found after create"))
            })?;
            let peer_idx = find_link_index(&handle, &peer_veth).await?.ok_or_else(|| {
                ContainerError::Runtime(format!("peer veth '{peer_veth}' not found after create"))
            })?;

            let dns_server = match attachment {
                NetworkAttachment::None => None,
                NetworkAttachment::Bridge { network, .. } => {
                    let bridge_idx = ensure_bridge(network).await?;
                    handle
                        .link()
                        .set(
                            LinkUnspec::new_with_index(host_idx)
                                .controller(bridge_idx)
                                .up()
                                .build(),
                        )
                        .execute()
                        .await
                        .map_err(|e| {
                            ContainerError::Runtime(format!(
                                "failed to attach '{host_veth}' to bridge '{}': {e}",
                                network.bridge_name
                            ))
                        })?;
                    Some(network.gateway.clone())
                }
                NetworkAttachment::Veth { container_ipv4, host_ipv4, .. } => {
                    if let Some(host_ip) = host_ipv4 {
                        add_ipv4_ignore_exists(&handle, host_idx, *host_ip, 32).await?;
                    }
                    handle
                        .link()
                        .set(LinkUnspec::new_with_index(host_idx).up().build())
                        .execute()
                        .await
                        .map_err(|e| {
                            ContainerError::Runtime(format!(
                                "failed to bring host veth '{host_veth}' up: {e}"
                            ))
                        })?;
                    if let Some(dst_ip) = container_ipv4 {
                        let route = RouteMessageBuilder::<Ipv4Addr>::new()
                            .destination_prefix(*dst_ip, 32)
                            .output_interface(host_idx)
                            .scope(RouteScope::Link)
                            .build();
                        add_route_ignore_exists(&handle, route).await?;
                    }
                    host_ipv4.map(|ip| ip.to_string())
                }
            };

            // 3. Move peer veth into the container's netns.
            let ns_file = File::open(&netns_path)?;
            handle
                .link()
                .set(LinkUnspec::new_with_index(peer_idx).setns_by_fd(ns_file.as_raw_fd()).build())
                .execute()
                .await
                .map_err(|e| {
                    ContainerError::Runtime(format!(
                        "failed to move '{peer_veth}' into netns {}: {e}",
                        netns_path.display()
                    ))
                })?;

            Ok((host_idx, dns_server))
        }
        .await;

        conn_task.abort();
        let (host_ifindex, dns_server) = host_setup?;

        // 4. Configure `lo`, `eth0` (rename, MAC, IPv4, UP), and routes inside
        // the container netns on a dedicated short-lived OS thread.
        let ns_path_clone = netns_path.clone();
        let peer_clone = peer_veth.clone();
        let attachment_clone = attachment.clone();
        tokio::task::spawn_blocking(move || {
            configure_container_netns(&ns_path_clone, &peer_clone, &attachment_clone)
        })
        .await
        .map_err(|_| ContainerError::Runtime("netns config thread panicked".to_string()))??;

        Ok(AttachedNetwork { netns_path, host_veth, host_ifindex, dns_server })
    }
    .await;

    match setup_result {
        Ok(attached) => Ok(Some(attached)),
        Err(err) => {
            let _ = detach_container_network(container_id).await;
            Err(err)
        }
    }
}

/// Remove the host veth (which also destroys its peer) and unmount + delete
/// the named network namespace for `container_id`.
///
/// Always attempts both veth removal and netns teardown so a failure in one
/// does not leak the other, returning the first error encountered.
pub async fn detach_container_network(container_id: &str) -> ContainerResult<()> {
    validate_container_id(container_id)?;
    let host_veth = host_veth_name_for(container_id);
    let netns_path = netns_path_for(container_id);

    let veth_result: ContainerResult<()> = match rtnetlink::new_connection() {
        Ok((conn, handle, _)) => {
            let conn_task = tokio::spawn(conn);
            let res = async {
                if let Some(idx) = find_link_index(&handle, &host_veth).await? {
                    match handle.link().del(idx).execute().await {
                        Ok(()) => {}
                        Err(rtnetlink::Error::NetlinkError(err))
                            if err.raw_code() == -libc::ENODEV => {}
                        Err(e) => {
                            return Err(ContainerError::Runtime(format!(
                                "failed to delete host veth '{host_veth}': {e}"
                            )));
                        }
                    }
                }
                Ok(())
            }
            .await;
            conn_task.abort();
            res
        }
        Err(e) => Err(ContainerError::Runtime(format!("rtnetlink connection failed: {e}"))),
    };

    let netns_result =
        tokio::task::spawn_blocking(move || remove_named_netns(&netns_path))
            .await
            .map_err(|_| ContainerError::Runtime("netns cleanup task panicked".to_string()))?;

    veth_result.and(netns_result)
}

/// Read live `eth0` addresses, MAC, and default gateways from inside
/// `container_id`'s network namespace. Returns `None` if the netns does not
/// exist or cannot be inspected.
pub async fn inspect_container_network(container_id: &str) -> Option<LiveNetnsInfo> {
    validate_container_id(container_id).ok()?;
    let ns_path = netns_path_for(container_id);
    if !ns_path.exists() {
        return None;
    }

    tokio::task::spawn_blocking(move || inspect_container_netns(&ns_path)).await.ok().flatten()
}

fn inspect_container_netns(netns_path: &Path) -> Option<LiveNetnsInfo> {
    let ns_path = netns_path.to_path_buf();
    let handle = std::thread::Builder::new()
        .name("ld-netns-inspect".to_string())
        .spawn(move || -> Option<LiveNetnsInfo> {
            let ns_file = File::open(&ns_path).ok()?;
            setns(&ns_file, CloneFlags::CLONE_NEWNET).ok()?;

            let rt = tokio::runtime::Builder::new_current_thread().enable_io().build().ok()?;
            rt.block_on(async move {
                let (conn, handle, _) = rtnetlink::new_connection().ok()?;
                let conn_task = tokio::spawn(conn);

                let res = async {
                    let mut info = LiveNetnsInfo::default();
                    let mut eth_idx = None;

                    let mut links =
                        handle.link().get().match_name(CONTAINER_IFNAME.to_string()).execute();
                    if let Ok(Some(msg)) = links.try_next().await {
                        eth_idx = Some(msg.header.index);
                        for attr in &msg.attributes {
                            if let netlink_packet_route::link::LinkAttribute::Address(bytes) = attr
                                && bytes.len() == 6
                            {
                                info.mac = Some(format!(
                                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
                                ));
                            }
                        }
                    }

                    if let Some(idx) = eth_idx {
                        let mut addrs = handle.address().get().set_link_index_filter(idx).execute();
                        while let Ok(Some(msg)) = addrs.try_next().await {
                            let ip = msg.attributes.iter().find_map(|attr| match attr {
                                netlink_packet_route::address::AddressAttribute::Local(ip)
                                | netlink_packet_route::address::AddressAttribute::Address(ip) => {
                                    Some(*ip)
                                }
                                _ => None,
                            });
                            if let Some(ip) = ip {
                                let cidr = format!("{ip}/{}", msg.header.prefix_len);
                                match ip {
                                    IpAddr::V4(_) => {
                                        if !info.ipv4_addrs.contains(&cidr) {
                                            info.ipv4_addrs.push(cidr);
                                        }
                                    }
                                    IpAddr::V6(_) => {
                                        if !info.ipv6_addrs.contains(&cidr) {
                                            info.ipv6_addrs.push(cidr);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let mut routes_v4 = handle
                        .route()
                        .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
                        .execute();
                    while let Ok(Some(msg)) = routes_v4.try_next().await {
                        if msg.header.destination_prefix_length == 0 {
                            for attr in &msg.attributes {
                                if let netlink_packet_route::route::RouteAttribute::Gateway(
                                    netlink_packet_route::route::RouteAddress::Inet(gw),
                                ) = attr
                                {
                                    info.ipv4_gateway = Some(gw.to_string());
                                    break;
                                }
                            }
                            if info.ipv4_gateway.is_some() {
                                break;
                            }
                        }
                    }

                    let mut routes_v6 = handle
                        .route()
                        .get(RouteMessageBuilder::<std::net::Ipv6Addr>::new().build())
                        .execute();
                    while let Ok(Some(msg)) = routes_v6.try_next().await {
                        if msg.header.destination_prefix_length == 0 {
                            for attr in &msg.attributes {
                                if let netlink_packet_route::route::RouteAttribute::Gateway(
                                    netlink_packet_route::route::RouteAddress::Inet6(gw),
                                ) = attr
                                {
                                    info.ipv6_gateway = Some(gw.to_string());
                                    break;
                                }
                            }
                            if info.ipv6_gateway.is_some() {
                                break;
                            }
                        }
                    }

                    Some(info)
                }
                .await;

                conn_task.abort();
                res
            })
        })
        .ok()?;

    handle.join().ok().flatten()
}

/// Helper to build a [`NetworkAttachment`] from persisted container/network fields.
pub fn build_attachment(
    mode: ContainerNetworkMode,
    bridge_network: Option<ContainerNetworkConfig>,
    ipv4: Option<&str>,
    host_ipv4: Option<&str>,
    mac: Option<&str>,
) -> ContainerResult<NetworkAttachment> {
    let container_ipv4 = match ipv4 {
        Some(s) => Some(
            s.trim()
                .parse::<Ipv4Addr>()
                .map_err(|_| ContainerError::Runtime(format!("invalid container ipv4: {s:?}")))?,
        ),
        None => None,
    };
    let host_ipv4 = match host_ipv4 {
        Some(s) => Some(
            s.trim()
                .parse::<Ipv4Addr>()
                .map_err(|_| ContainerError::Runtime(format!("invalid host ipv4: {s:?}")))?,
        ),
        None => None,
    };
    let mac = match mac {
        Some(s) => Some(parse_mac(s)?),
        None => None,
    };

    match mode {
        ContainerNetworkMode::None => Ok(NetworkAttachment::None),
        ContainerNetworkMode::Veth => {
            Ok(NetworkAttachment::Veth { container_ipv4, host_ipv4, mac })
        }
        ContainerNetworkMode::Bridge => {
            let network = bridge_network.ok_or_else(|| {
                ContainerError::Runtime("bridge mode requires a container network".to_string())
            })?;
            Ok(NetworkAttachment::Bridge { network, container_ipv4, mac })
        }
    }
}

fn create_named_netns(path: &Path) -> ContainerResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    remove_named_netns(path)?;
    File::create(path)?;

    let target = path.to_path_buf();
    let handle = std::thread::Builder::new().name("ld-netns-create".to_string()).spawn(
        move || -> ContainerResult<()> {
            unshare(CloneFlags::CLONE_NEWNET)
                .map_err(|e| ContainerError::Io(std::io::Error::from(e)))?;
            mount(
                Some("/proc/thread-self/ns/net"),
                target.as_path(),
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
            .map_err(|e| ContainerError::Io(std::io::Error::from(e)))?;
            Ok(())
        },
    )?;

    handle
        .join()
        .map_err(|_| ContainerError::Runtime("netns create OS thread panicked".to_string()))?
}

fn remove_named_netns(path: &Path) -> ContainerResult<()> {
    if !path.exists() {
        return Ok(());
    }
    match umount2(path, MntFlags::MNT_DETACH) {
        Ok(()) | Err(Errno::EINVAL) | Err(Errno::ENOENT) => {}
        Err(error) => return Err(ContainerError::Io(std::io::Error::from(error))),
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn configure_container_netns(
    netns_path: &Path,
    peer_veth: &str,
    attachment: &NetworkAttachment,
) -> ContainerResult<()> {
    let ns_path = netns_path.to_path_buf();
    let peer_name = peer_veth.to_string();
    let attachment = attachment.clone();

    let handle = std::thread::Builder::new().name("ld-netns-config".to_string()).spawn(
        move || -> ContainerResult<()> {
            let ns_file = File::open(&ns_path)?;
            setns(&ns_file, CloneFlags::CLONE_NEWNET)
                .map_err(|e| ContainerError::Io(std::io::Error::from(e)))?;

            let rt = tokio::runtime::Builder::new_current_thread().enable_io().build()?;
            rt.block_on(async move {
                let (conn, handle, _) = rtnetlink::new_connection().map_err(|e| {
                    ContainerError::Runtime(format!("in-netns rtnetlink failed: {e}"))
                })?;
                let conn_task = tokio::spawn(conn);

                let res = async {
                    if let Some(lo_idx) = find_link_index(&handle, "lo").await? {
                        handle
                            .link()
                            .set(LinkUnspec::new_with_index(lo_idx).up().build())
                            .execute()
                            .await
                            .map_err(|e| {
                                ContainerError::Runtime(format!("failed to bring lo up: {e}"))
                            })?;
                    }

                    let eth_idx = find_link_index(&handle, &peer_name).await?.ok_or_else(|| {
                        ContainerError::Runtime(format!(
                            "peer veth '{peer_name}' not found inside container netns"
                        ))
                    })?;

                    let mut set_builder =
                        LinkUnspec::new_with_index(eth_idx).name(CONTAINER_IFNAME);
                    let mac = match &attachment {
                        NetworkAttachment::Bridge { mac, .. }
                        | NetworkAttachment::Veth { mac, .. } => *mac,
                        NetworkAttachment::None => None,
                    };
                    if let Some(mac_bytes) = mac {
                        set_builder = set_builder.address(mac_bytes.to_vec());
                    }
                    handle.link().set(set_builder.up().build()).execute().await.map_err(|e| {
                        ContainerError::Runtime(format!(
                            "failed to configure {CONTAINER_IFNAME}: {e}"
                        ))
                    })?;

                    match &attachment {
                        NetworkAttachment::Bridge { network, container_ipv4, .. } => {
                            if let Some(ip) = container_ipv4 {
                                add_ipv4_ignore_exists(&handle, eth_idx, *ip, network.prefix)
                                    .await?;
                                let gw: Ipv4Addr = network.gateway.parse().map_err(|_| {
                                    ContainerError::Runtime(format!(
                                        "invalid gateway IPv4: {:?}",
                                        network.gateway
                                    ))
                                })?;
                                let default_route = RouteMessageBuilder::<Ipv4Addr>::new()
                                    .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                                    .gateway(gw)
                                    .output_interface(eth_idx)
                                    .build();
                                add_route_ignore_exists(&handle, default_route).await?;
                            }
                        }
                        NetworkAttachment::Veth { container_ipv4, host_ipv4, .. } => {
                            if let Some(ip) = container_ipv4 {
                                add_ipv4_ignore_exists(&handle, eth_idx, *ip, 32).await?;
                            }
                            if let Some(gw) = host_ipv4 {
                                // Point-to-point on-link host route + default gateway.
                                let peer_route = RouteMessageBuilder::<Ipv4Addr>::new()
                                    .destination_prefix(*gw, 32)
                                    .output_interface(eth_idx)
                                    .scope(RouteScope::Link)
                                    .build();
                                add_route_ignore_exists(&handle, peer_route).await?;

                                let default_route = RouteMessageBuilder::<Ipv4Addr>::new()
                                    .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                                    .gateway(*gw)
                                    .output_interface(eth_idx)
                                    .build();
                                add_route_ignore_exists(&handle, default_route).await?;
                            }
                        }
                        NetworkAttachment::None => {}
                    }

                    Ok::<(), ContainerError>(())
                }
                .await;

                conn_task.abort();
                res
            })
        },
    )?;

    handle
        .join()
        .map_err(|_| ContainerError::Runtime("netns config OS thread panicked".to_string()))?
}

async fn find_link_index(handle: &rtnetlink::Handle, name: &str) -> ContainerResult<Option<u32>> {
    let mut links = handle.link().get().match_name(name.to_string()).execute();
    match links.try_next().await {
        Ok(Some(msg)) => Ok(Some(msg.header.index)),
        Ok(None) => Ok(None),
        Err(rtnetlink::Error::NetlinkError(err)) if err.raw_code() == -libc::ENODEV => Ok(None),
        Err(e) => Err(ContainerError::Runtime(format!("netlink lookup '{name}' failed: {e}"))),
    }
}

async fn add_ipv4_ignore_exists(
    handle: &rtnetlink::Handle,
    index: u32,
    ip: Ipv4Addr,
    prefix: u8,
) -> ContainerResult<()> {
    match handle.address().add(index, IpAddr::V4(ip), prefix).execute().await {
        Ok(()) => Ok(()),
        Err(rtnetlink::Error::NetlinkError(err)) if err.raw_code() == -libc::EEXIST => Ok(()),
        Err(e) => Err(ContainerError::Runtime(format!("failed to add IP {ip}/{prefix}: {e}"))),
    }
}

async fn add_route_ignore_exists(
    handle: &rtnetlink::Handle,
    route: netlink_packet_route::route::RouteMessage,
) -> ContainerResult<()> {
    match handle.route().add(route).execute().await {
        Ok(()) => Ok(()),
        Err(rtnetlink::Error::NetlinkError(err)) if err.raw_code() == -libc::EEXIST => Ok(()),
        Err(e) => Err(ContainerError::Runtime(format!("failed to add route: {e}"))),
    }
}

fn is_valid_unicast_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast() && !ip.is_loopback()
}

/// Pick the lowest unused valid unicast host IPv4 address within the bridge
/// subnet (`gateway`/`prefix`), excluding `gateway` itself and any IP in
/// `occupied`.
pub fn allocate_bridge_ipv4(
    gateway: Ipv4Addr,
    prefix: u8,
    occupied: &std::collections::HashSet<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    if prefix == 0 || prefix >= 32 {
        return None;
    }
    let mask = !0u32 << (32 - prefix);
    let net_u32 = u32::from(gateway) & mask;
    let bcast_u32 = net_u32 | !mask;
    let (start, end) = if prefix == 31 {
        (net_u32, bcast_u32)
    } else {
        (net_u32.checked_add(1)?, bcast_u32.checked_sub(1)?)
    };

    for addr_u32 in start..=end {
        let candidate = Ipv4Addr::from(addr_u32);
        if candidate != gateway
            && is_valid_unicast_ipv4(candidate)
            && !occupied.contains(&candidate)
        {
            return Some(candidate);
        }
    }
    None
}

fn ipv4_is_valid_host_in_subnet(ip: Ipv4Addr, network_addr: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 || prefix > 32 {
        return false;
    }
    let mask = if prefix == 32 { u32::MAX } else { !0u32 << (32 - prefix) };
    let ip_u32 = u32::from(ip);
    let net_u32 = u32::from(network_addr) & mask;
    if (ip_u32 & mask) != net_u32 {
        return false;
    }
    if prefix <= 30 {
        let broadcast_u32 = net_u32 | !mask;
        if ip_u32 == net_u32 || ip_u32 == broadcast_u32 {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_ipv4_subnet_membership() {
        let gw: Ipv4Addr = "10.199.0.1".parse().unwrap();
        assert!(ipv4_is_valid_host_in_subnet("10.199.0.2".parse().unwrap(), gw, 24));
        assert!(!ipv4_is_valid_host_in_subnet("10.199.0.0".parse().unwrap(), gw, 24));
        assert!(!ipv4_is_valid_host_in_subnet("10.199.0.255".parse().unwrap(), gw, 24));
        assert!(!ipv4_is_valid_host_in_subnet("10.199.1.2".parse().unwrap(), gw, 24));
        assert!(!ipv4_is_valid_host_in_subnet("10.199.0.2".parse().unwrap(), gw, 32));
        // RFC 3021 /31 allows both addresses as point-to-point hosts.
        assert!(ipv4_is_valid_host_in_subnet("10.199.0.0".parse().unwrap(), gw, 31));
    }

    #[test]
    fn validates_managed_bridge_prefix_and_length() {
        assert!(validate_managed_bridge_name("br-ld0").is_ok());
        assert!(validate_managed_bridge_name("br-ld1234567890").is_ok()); // 15 chars
        assert!(validate_managed_bridge_name("br-ld12345678901").is_err()); // 16 chars
        assert!(validate_managed_bridge_name("br-ld").is_err()); // empty suffix
        assert!(validate_managed_bridge_name("br_lan").is_err()); // wrong prefix
        assert!(validate_managed_bridge_name("docker0").is_err()); // wrong prefix
    }

    #[test]
    fn deterministic_short_names_fit_linux_ifnamsiz() {
        let id = "550e8400-e29b-41d4-a716-446655440000";
        let host = host_veth_name_for(id);
        let peer = peer_veth_name_for(id);
        let ns = netns_path_for(id);
        assert!(host.len() < 16);
        assert!(peer.len() < 16);
        assert!(host.starts_with("ldv-"));
        assert!(peer.starts_with("ldp-"));
        assert!(ns.starts_with(NETNS_RUN_DIR));
        assert_eq!(host, host_veth_name_for(id));
    }

    #[test]
    fn allocates_lowest_unused_bridge_ipv4() {
        use std::collections::HashSet;

        let gw: Ipv4Addr = "10.199.0.1".parse().unwrap();
        let empty = HashSet::new();
        assert_eq!(allocate_bridge_ipv4(gw, 24, &empty), Some("10.199.0.2".parse().unwrap()));

        let occupied: HashSet<Ipv4Addr> =
            ["10.199.0.2".parse().unwrap(), "10.199.0.3".parse().unwrap()].into_iter().collect();
        assert_eq!(allocate_bridge_ipv4(gw, 24, &occupied), Some("10.199.0.4".parse().unwrap()));

        // /30 has 2 host addresses (.1 gateway, .2 usable)
        assert_eq!(allocate_bridge_ipv4(gw, 30, &empty), Some("10.199.0.2".parse().unwrap()));
        let full_30: HashSet<Ipv4Addr> = ["10.199.0.2".parse().unwrap()].into_iter().collect();
        assert_eq!(allocate_bridge_ipv4(gw, 30, &full_30), None);

        // /31 point-to-point picks the peer address
        assert_eq!(
            allocate_bridge_ipv4("10.199.0.0".parse().unwrap(), 31, &empty),
            Some("10.199.0.1".parse().unwrap())
        );

        // /32 has no other host address
        assert_eq!(allocate_bridge_ipv4(gw, 32, &empty), None);
    }

    #[test]
    fn parses_valid_mac_and_rejects_invalid() {
        assert_eq!(parse_mac("02:42:ac:11:00:02").unwrap(), [0x02, 0x42, 0xac, 0x11, 0x00, 0x02]);
        assert!(parse_mac("02:42:ac:11:00").is_err());
        assert!(parse_mac("zz:42:ac:11:00:02").is_err());
        assert!(parse_mac("02:4:ac:11:00:02").is_err());
        assert!(parse_mac("00:00:00:00:00:00").is_err());
        assert!(parse_mac("ff:ff:ff:ff:ff:ff").is_err());
        assert!(parse_mac("01:00:5e:00:00:01").is_err());
    }
}
