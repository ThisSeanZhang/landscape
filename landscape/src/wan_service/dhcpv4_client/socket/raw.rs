use landscape_common::net_proto::udp::dhcp::DhcpV4Message;
use landscape_ebpf::chain::wan_ctrl::{CtrlFrame, CtrlKind, CtrlSubGuard, VlanEncap, WanCtrlHub};
use libc::{AF_PACKET, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_RAW};
use socket2::{SockAddr, Socket};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::FromRawFd;
use std::sync::Arc;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

use super::frame::build_raw_frame;

const DHCP4_CTRL_RX_CAP: usize = 256;

/// Initial-phase DHCPv4 transport: TX via a TX-only `AF_PACKET` socket
/// (`sll_protocol = 0`, zero RX/clone overhead) and RX via the global
/// [`WanCtrlHub`] ringbuf demultiplexer.
pub(crate) struct RawPacketSocket {
    tx: AsyncFd<Socket>,
    rx: mpsc::Receiver<CtrlFrame>,
    _sub_guard: CtrlSubGuard,
    ifindex: u32,
    vlan_encap: VlanEncap,
    mac: [u8; 6],
    client_port: u16,
    server_port: u16,
}

impl RawPacketSocket {
    pub(crate) fn new(
        hub: &Arc<WanCtrlHub>,
        ifindex: u32,
        vlan_encap: VlanEncap,
        mac: [u8; 6],
        client_port: u16,
        server_port: u16,
    ) -> io::Result<Self> {
        let raw_fd = unsafe { libc::socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        if raw_fd == -1 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { Socket::from_raw_fd(raw_fd) };

        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = AF_PACKET as u16;
        addr.sll_ifindex = ifindex as i32;
        addr.sll_protocol = 0;
        socket.bind(&sockaddr_ll_to_sockaddr(addr))?;

        let (rx, sub_guard) = hub
            .subscribe(vlan_encap.to_vlan_key(ifindex), CtrlKind::Ipv4Ctrl, DHCP4_CTRL_RX_CAP)
            .map_err(io::Error::other)?;

        Ok(Self {
            tx: AsyncFd::new(socket)?,
            rx,
            _sub_guard: sub_guard,
            ifindex,
            vlan_encap,
            mac,
            client_port,
            server_port,
        })
    }

    pub(crate) async fn send_dhcp_packet(
        &self,
        msg: &DhcpV4Message,
        dest_ip: Ipv4Addr,
    ) -> io::Result<()> {
        let plain = build_raw_frame(
            self.mac,
            Ipv4Addr::UNSPECIFIED,
            dest_ip,
            self.client_port,
            self.server_port,
            msg,
        )?;
        let packet = self.vlan_encap.wrap_eth_frame(&plain);

        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = AF_PACKET as u16;
        addr.sll_ifindex = self.ifindex as i32;
        addr.sll_protocol = 0;
        addr.sll_halen = 6;
        addr.sll_addr[..6].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        let dest = sockaddr_ll_to_sockaddr(addr);

        loop {
            let mut guard = self.tx.writable().await?;
            match guard.try_io(|inner| inner.get_ref().send_to(&packet, &dest)) {
                Ok(result) => {
                    result?;
                    return Ok(());
                }
                Err(_would_block) => continue,
            }
        }
    }

    pub(crate) async fn recv_frame(&mut self) -> io::Result<Vec<u8>> {
        match self.rx.recv().await {
            Some(frame) => Ok(frame.data.to_vec()),
            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "wan_ctrl_hub channel closed")),
        }
    }
}

fn sockaddr_ll_to_sockaddr(addr: libc::sockaddr_ll) -> SockAddr {
    unsafe {
        let mut storage = std::mem::zeroed::<socket2::SockAddrStorage>();
        std::ptr::copy_nonoverlapping(&addr, &mut storage as *mut _ as *mut libc::sockaddr_ll, 1);
        SockAddr::new(storage, std::mem::size_of::<libc::sockaddr_ll>() as u32)
    }
}
