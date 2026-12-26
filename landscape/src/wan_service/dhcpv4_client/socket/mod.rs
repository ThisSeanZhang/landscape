mod frame;
mod raw;

use bytes::BytesMut;
use landscape_common::domain::flow::mark::{MarkType, SocketMark};
use landscape_common::net_proto::NetProtoCodec;
use landscape_common::net_proto::udp::dhcp::{DhcpV4Message, try_decode_dhcpv4};
use landscape_ebpf::chain::wan_ctrl::{CtrlFrame, VlanEncap, WanCtrlHub};
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::NonZeroU32;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use frame::decode_raw_frame;
use raw::RawPacketSocket;

pub(crate) struct AdaptiveDhcpV4Socket {
    ctrl_hub: Arc<WanCtrlHub>,
    ifindex: u32,
    vlan_encap: VlanEncap,
    chain_id: u16,
    mac_addr: [u8; 6],
    client_port: u16,
    server_port: u16,
    raw: Option<RawPacketSocket>,
    udp: Option<(Ipv4Addr, UdpSocket)>,
}

impl AdaptiveDhcpV4Socket {
    pub(crate) fn new(
        ctrl_hub: Arc<WanCtrlHub>,
        ifindex: u32,
        vlan_encap: VlanEncap,
        chain_id: u16,
        mac_addr: [u8; 6],
        client_port: u16,
        server_port: u16,
    ) -> Self {
        Self {
            ctrl_hub,
            ifindex,
            vlan_encap,
            chain_id,
            mac_addr,
            client_port,
            server_port,
            raw: None,
            udp: None,
        }
    }

    pub(crate) fn update_lease(&mut self, ip: Option<Ipv4Addr>) -> io::Result<()> {
        // The CtrlHub subscription must already be live when the first rebind
        // goes out. It also carries broadcast NAKs during unicast renewal.
        let udp_result =
            update_udp(&mut self.udp, ip, self.ifindex, self.client_port, self.chain_id);
        if self.raw.as_mut().is_some_and(|raw| {
            let rx = raw.rx.get_mut();
            rx.is_closed() && rx.is_empty()
        }) {
            // Drain queued replies before replacing a dead subscription.
            self.raw = None;
        }
        if self.raw.is_none() {
            self.raw = Some(RawPacketSocket::new(
                &self.ctrl_hub,
                self.ifindex,
                self.vlan_encap,
                self.mac_addr,
                self.client_port,
                self.server_port,
            )?);
        }
        udp_result
    }

    pub(crate) fn udp_bound(&self) -> bool {
        self.udp.is_some()
    }

    pub(crate) async fn send(&self, msg: &DhcpV4Message, dest_ip: Ipv4Addr) -> io::Result<()> {
        // AF_PACKET provides the link's explicit VLAN tags for broadcasts.
        // Never send a unicast request to the raw socket's broadcast MAC.
        if dest_ip.is_broadcast()
            && let Some(raw) = &self.raw
        {
            return raw.send_dhcp_packet(msg, dest_ip).await;
        }
        let Some((_, udp)) = &self.udp else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "No DHCP socket for destination",
            ));
        };
        let mut buf = BytesMut::new();
        msg.encode(&mut buf).map_err(|e| io::Error::other(e.to_string()))?;
        udp.send_to(&buf, (dest_ip, self.server_port)).await?;
        Ok(())
    }

    pub(crate) async fn recv(&self) -> io::Result<DhcpV4Message> {
        // Only the channel receiver needs exclusive access. Both transports
        // must remain available to send while a receive is pending.
        let mut raw = match &self.raw {
            Some(raw) => Some(raw.rx.lock().await),
            None => None,
        };
        recv_packet(
            raw.as_deref_mut(),
            self.udp.as_ref().map(|(_, udp)| udp),
            self.client_port,
            self.server_port,
        )
        .await
    }
}

async fn recv_packet(
    mut raw: Option<&mut mpsc::Receiver<CtrlFrame>>,
    udp: Option<&UdpSocket>,
    client_port: u16,
    server_port: u16,
) -> io::Result<DhcpV4Message> {
    let mut udp_buf = [0u8; 2048];
    loop {
        tokio::select! {
            frame = async {
                match raw.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let frame = frame.ok_or_else(|| io::Error::new(
                    io::ErrorKind::BrokenPipe, "wan_ctrl_hub channel closed",
                ))?;
                if let Some(msg) = decode_raw_frame(&frame.data, client_port, server_port) {
                    return Ok(msg);
                }
            }
            res = async {
                match udp {
                    Some(udp) => udp.recv_from(&mut udp_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                let (len, addr) = res?;
                if addr.port() == server_port && let Some(msg) = try_decode_dhcpv4(&udp_buf[..len]) {
                    return Ok(msg);
                }
            }
        }
    }
}

fn update_udp(
    udp: &mut Option<(Ipv4Addr, UdpSocket)>,
    ip: Option<Ipv4Addr>,
    ifindex: u32,
    client_port: u16,
    chain_id: u16,
) -> io::Result<()> {
    if udp.as_ref().map(|(addr, _)| *addr) == ip {
        return Ok(());
    }
    // Do not keep listening on a previous address if the new bind fails.
    *udp = None;
    let Some(ip) = ip else { return Ok(()) };
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.set_broadcast(true)?;
    if chain_id != 0 {
        // Carry SkipRouteAndStage so outbound renew packets ride the link's
        // terminal exit prog (e.g. VLAN/PPPoE encap) directly.
        socket.set_mark(u32::from(SocketMark::new(MarkType::SkipRouteAndStage { chain_id }, 0)))?;
    }
    // Native VLAN ingress is decapsulated on the session interface. Bind
    // both it and ciaddr so multiple WAN clients can share port 68.
    socket.bind_device_by_index_v4(NonZeroU32::new(ifindex))?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddrV4::new(ip, client_port).into())?;
    *udp = Some((ip, UdpSocket::from_std(socket.into())?));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::fsm::{DhcpState, DhcpV4Fsm, FsmAction, FsmEvent};
    use super::super::test_fsm::{SERVER_IP, TEST_MAC, ack_msg, server_msg};
    use super::*;
    use landscape_common::net_proto::dhcp::{
        DhcpV4MessageType as MessageType, DhcpV4Option as DhcpOption,
    };
    use landscape_ebpf::chain::wan_ctrl::CtrlKind;
    use std::time::Duration;

    fn loopback_index() -> u32 {
        pnet::datalink::interfaces().into_iter().find(|iface| iface.is_loopback()).unwrap().index
    }

    async fn rebinding() -> (DhcpV4Fsm, u32) {
        let mut fsm = DhcpV4Fsm::new(TEST_MAC, "test-host".into());
        let DhcpState::Discovering { xid, .. } = fsm.state else { unreachable!() };
        let mut offer = server_msg(MessageType::Offer, xid);
        offer.set_yiaddr(Ipv4Addr::LOCALHOST);
        fsm.on_event(FsmEvent::Recv(offer));
        fsm.on_event(FsmEvent::TimerFired);
        fsm.on_sent();
        fsm.on_event(FsmEvent::Recv(ack_msg(xid, Ipv4Addr::LOCALHOST, 100)));
        tokio::time::advance(Duration::from_secs(50)).await;
        fsm.on_event(FsmEvent::TimerFired);
        fsm.on_sent();
        tokio::time::advance(Duration::from_millis(37_500)).await;
        fsm.on_event(FsmEvent::TimerFired);
        fsm.on_sent();
        let DhcpState::Rebind { lease } = &fsm.state else { panic!("expected Rebind") };
        let xid = lease.xid;
        (fsm, xid)
    }

    #[tokio::test(start_paused = true)]
    async fn rebind_accepts_unicast_from_a_different_server_with_ctrlhub_active() {
        let failover = Ipv4Addr::new(127, 0, 0, 2);
        let server = UdpSocket::bind((failover, 0)).await.unwrap();
        let server_port = server.local_addr().unwrap().port();
        let ifindex = loopback_index();
        // Policy routing may otherwise send loopback traffic via another device.
        socket2::SockRef::from(&server).bind_device_by_index_v4(NonZeroU32::new(ifindex)).unwrap();
        let mut udp = None;
        update_udp(&mut udp, Some(Ipv4Addr::LOCALHOST), ifindex, 0, 0).unwrap();
        let local = udp.as_ref().unwrap().1.local_addr().unwrap();
        assert_eq!(local.ip(), Ipv4Addr::LOCALHOST);
        let (_tx, mut rx) = mpsc::channel(1);
        let (mut fsm, xid) = rebinding().await;
        let mut ack = ack_msg(xid, Ipv4Addr::LOCALHOST, 3600);
        ack.opts_mut().insert(DhcpOption::ServerIdentifier(failover));
        let mut bytes = BytesMut::new();
        ack.encode(&mut bytes).unwrap();
        server.send_to(&bytes, local).await.unwrap();

        // A rebind must retain even a datagram already queued on the renew socket.
        update_udp(&mut udp, fsm.leased_ip(), ifindex, local.port(), 0).unwrap();
        let client = &udp.as_ref().unwrap().1;
        assert_eq!(
            socket2::SockRef::from(client).device_index_v4().unwrap(),
            NonZeroU32::new(ifindex)
        );
        let reply = tokio::time::timeout(
            Duration::from_secs(1),
            recv_packet(Some(&mut rx), Some(client), local.port(), server_port),
        )
        .await
        .unwrap()
        .unwrap();
        fsm.on_event(FsmEvent::Recv(reply));
        assert!(matches!(fsm.state, DhcpState::Bound { .. }));
        tokio::time::advance(Duration::from_secs(1800)).await;
        assert!(matches!(
            fsm.on_event(FsmEvent::TimerFired).first(),
            Some(FsmAction::Send { dest, .. }) if *dest == failover
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn rebind_accepts_vlan_and_qinq_broadcast_ack_and_nak_with_udp_active() {
        let ifindex = loopback_index();
        let mut udp = None;
        update_udp(&mut udp, Some(Ipv4Addr::LOCALHOST), ifindex, 0, 0).unwrap();
        let client = &udp.as_ref().unwrap().1;
        let port = client.local_addr().unwrap().port();
        let (tx, mut rx) = mpsc::channel(1);
        for (vlan, kind) in [
            (VlanEncap::Single { vid: 41, pcp: 3 }, MessageType::Ack),
            (
                VlanEncap::QinQ {
                    outer_tpid: 0x88a8,
                    s_vid: 100,
                    s_pcp: 2,
                    c_vid: 41,
                    c_pcp: 1,
                },
                MessageType::Nak,
            ),
        ] {
            let (mut fsm, xid) = rebinding().await;
            let msg = if kind == MessageType::Ack {
                ack_msg(xid, Ipv4Addr::LOCALHOST, 100)
            } else {
                server_msg(kind, xid)
            };
            let frame =
                frame::build_raw_frame([1; 6], SERVER_IP, Ipv4Addr::BROADCAST, 67, port, &msg)
                    .unwrap();
            tx.send(CtrlFrame {
                vlan: vlan.to_vlan_key(ifindex),
                kind: CtrlKind::Ipv4Ctrl,
                l3_offset: 14 + 4 * u16::from(vlan.layers()),
                data: vlan.wrap_eth_frame(&frame).into(),
            })
            .await
            .unwrap();

            let reply = tokio::time::timeout(
                Duration::from_secs(1),
                recv_packet(Some(&mut rx), Some(client), port, 67),
            )
            .await
            .unwrap()
            .unwrap();
            let actions = fsm.on_event(FsmEvent::Recv(reply));
            if kind == MessageType::Ack {
                assert!(matches!(fsm.state, DhcpState::Bound { .. }));
                assert!(matches!(actions.first(), Some(FsmAction::BindLease(_))));
            } else {
                assert!(matches!(fsm.state, DhcpState::Discovering { .. }));
                assert!(matches!(actions.first(), Some(FsmAction::ReleaseLease)));
            }
        }
    }

    #[tokio::test]
    async fn address_change_bind_failure_and_release_never_leave_a_stale_udp_socket() {
        let ifindex = loopback_index();
        let mut udp = None;
        update_udp(&mut udp, Some(Ipv4Addr::LOCALHOST), ifindex, 0, 0).unwrap();
        let old = udp.as_ref().unwrap().1.local_addr().unwrap();
        let new_ip = Ipv4Addr::new(127, 0, 0, 3);
        let conflict = UdpSocket::bind((new_ip, 0)).await.unwrap();
        let port = conflict.local_addr().unwrap().port();
        assert!(update_udp(&mut udp, Some(new_ip), ifindex, port, 0).is_err());
        assert!(udp.is_none());
        let _released = UdpSocket::bind(old).await.unwrap();
        drop(conflict);
        update_udp(&mut udp, Some(new_ip), ifindex, port, 0).unwrap();
        assert_eq!(udp.as_ref().unwrap().1.local_addr().unwrap().ip(), new_ip);
        update_udp(&mut udp, None, ifindex, port, 0).unwrap();
        assert!(udp.is_none());
        UdpSocket::bind((new_ip, port)).await.unwrap();
    }
}
