use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use landscape_common::domain::wan::link::GatewayArpTarget;
use landscape_common::net::MacAddr;
use landscape_ebpf::chain::wan_ctrl::{CtrlKind, VlanEncap, VlanKey, WanCtrlHub};
use tokio::io::Interest;
use tokio::time::{Instant, timeout_at};

use super::{build_arp_request_packet, open_arp_socket, open_l2_socket, parse_arp_reply};

/// Broadcast one IPv4 ARP request on the given WAN interface.
/// Returns the gateway's advertised MAC, or `None` if no matching reply arrives in time.
/// Socket and send failures are returned to the caller.
pub async fn probe_gateway_mac(
    ifindex: u32,
    local_mac: MacAddr,
    local_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    timeout: Duration,
) -> io::Result<Option<MacAddr>> {
    GatewayArpTarget { ifindex, local_mac, local_ip, gateway_ip }.validate()?;

    let socket = open_arp_socket(ifindex)?;
    let request = build_arp_request_packet(gateway_ip, local_mac, local_ip);
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ARP timeout is too large"))?;
    let sent =
        timeout_at(deadline, socket.async_io(Interest::WRITABLE, |s| s.send(&request))).await??;
    if sent != request.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "incomplete ARP request"));
    }

    let mut frame = [0u8; 42]; // Ethernet header and Ethernet/IPv4 ARP payload, excluding padding.
    while Instant::now() < deadline {
        let read = socket.async_io(Interest::READABLE, |mut s| s.read(&mut frame));
        let len = match timeout_at(deadline, read).await {
            Ok(received) => received?,
            Err(_) => break,
        };
        if let Some(mac) = gateway_reply(&frame[..len], local_mac, local_ip, gateway_ip) {
            return Ok(Some(mac));
        }
    }
    Ok(None)
}

/// Broadcast one VLAN-tagged IPv4 ARP request over a TX-only `AF_PACKET` socket
/// and receive the ARP reply from the eBPF `WanCtrlHub` (`CtrlKind::Arp`).
pub async fn probe_gateway_mac_vlan(
    ctrl_hub: &Arc<WanCtrlHub>,
    vlan: VlanEncap,
    vlan_key: VlanKey,
    target: GatewayArpTarget,
    timeout: Duration,
) -> io::Result<Option<MacAddr>> {
    target.validate()?;
    let GatewayArpTarget { ifindex, local_mac, local_ip, gateway_ip } = target;

    let (mut rx, _guard) =
        ctrl_hub.subscribe(vlan_key, CtrlKind::Arp, 64).map_err(io::Error::other)?;
    let socket = open_l2_socket(ifindex, 0)?;
    let untagged = build_arp_request_packet(gateway_ip, local_mac, local_ip);
    let request = vlan.wrap_eth_frame(&untagged);
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ARP timeout is too large"))?;
    let sent =
        timeout_at(deadline, socket.async_io(Interest::WRITABLE, |s| s.send(&request))).await??;
    if sent != request.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "incomplete ARP request"));
    }

    while Instant::now() < deadline {
        let frame = match timeout_at(deadline, rx.recv()).await {
            Ok(Some(frame)) => frame,
            Ok(None) | Err(_) => break,
        };
        let stripped = VlanEncap::strip_inline_vlans(&frame.data);
        if let Some(mac) = gateway_reply(stripped.as_ref(), local_mac, local_ip, gateway_ip) {
            return Ok(Some(mac));
        }
    }
    Ok(None)
}

fn gateway_reply(
    frame: &[u8],
    local_mac: MacAddr,
    local_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
) -> Option<MacAddr> {
    let (mac, ip) = parse_arp_reply(frame)?;
    (ip == gateway_ip
        && !mac.is_zero()
        && mac.is_unicast()
        && frame[32..38] == local_mac.octets()
        && frame[38..42] == local_ip.octets())
    .then_some(mac)
}

/// If `frame` is an Ethernet/IPv4 ARP Request asking for `local_ip`, build an
/// untagged ARP Reply advertising `local_mac`.
pub fn build_arp_reply_for_request(
    frame: &[u8],
    local_mac: MacAddr,
    local_ip: Ipv4Addr,
) -> Option<Vec<u8>> {
    if frame.len() < 42
        || frame[12..14] != [0x08, 0x06]
        || frame[14..20] != [0x00, 0x01, 0x08, 0x00, 0x06, 0x04]
        || frame[20..22] != [0x00, 0x01]
    {
        return None;
    }
    if frame[38..42] != local_ip.octets() {
        return None;
    }
    let sender_mac = &frame[22..28];
    let sender_ip = &frame[28..32];
    let mut reply = Vec::with_capacity(42);
    reply.extend_from_slice(sender_mac);
    reply.extend_from_slice(&local_mac.octets());
    reply.extend_from_slice(&[0x08, 0x06]);
    reply.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02]);
    reply.extend_from_slice(&local_mac.octets());
    reply.extend_from_slice(&local_ip.octets());
    reply.extend_from_slice(sender_mac);
    reply.extend_from_slice(sender_ip);
    Some(reply)
}

#[cfg(test)]
mod tests;
