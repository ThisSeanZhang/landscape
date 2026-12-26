//! Socket binding shared by clients that must use a specific WAN link.

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};

use landscape_common::domain::flow::mark::SocketMark;
use socket2::{SockAddr, Socket};

#[derive(Debug, Clone)]
pub struct WanSocketBinding {
    pub iface_name: String,
    pub ifindex: u32,
    pub src: IpAddr,
    pub chain_id: u16,
}

impl WanSocketBinding {
    /// Apply to a fresh socket before connecting or sending. Tokio sockets
    /// can be borrowed through `socket2::SockRef`. Discard the socket on error.
    pub fn bind(&self, socket: &Socket) -> io::Result<()> {
        socket.bind_device(Some(self.iface_name.as_bytes()))?;
        socket.bind(&SockAddr::from(self.socket_addr(self.src, 0)))?;
        if let Some(mark) = self.mark() {
            socket.set_mark(mark)?;
        }
        Ok(())
    }

    /// Link-local IPv6 addresses need the link's scope on both ends.
    pub fn socket_addr(&self, ip: IpAddr, port: u16) -> SocketAddr {
        match ip {
            IpAddr::V6(addr) if addr.is_unicast_link_local() => {
                SocketAddr::V6(SocketAddrV6::new(addr, port, 0, self.ifindex))
            }
            _ => SocketAddr::new(ip, port),
        }
    }

    /// SkipRoute selects the link's IPv4 policy table and TC egress chain
    /// while retaining policy stages (including NAT). Chain 0 is unassigned.
    fn mark(&self) -> Option<u32> {
        (self.chain_id != 0).then(|| u32::from(SocketMark::skip_route(self.chain_id)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, SockRef, Type};
    use std::net::Ipv4Addr;

    fn loopback(chain_id: u16) -> WanSocketBinding {
        WanSocketBinding {
            iface_name: "lo".to_owned(),
            ifindex: 1,
            src: Ipv4Addr::LOCALHOST.into(),
            chain_id,
        }
    }

    #[test]
    fn skip_route_mark_omits_unassigned_chain() {
        assert_eq!(loopback(0).mark(), None);
        assert_eq!(loopback(3).mark(), Some(0x0200_0003));
    }

    #[test]
    fn only_link_local_ipv6_uses_interface_scope() {
        let binding = WanSocketBinding { ifindex: 7, ..loopback(0) };
        let local = "fe80::1".parse().unwrap();
        assert_eq!(binding.socket_addr(local, 443), "[fe80::1%7]:443".parse().unwrap());
        let global = "2001:db8::1".parse().unwrap();
        assert_eq!(binding.socket_addr(global, 443), "[2001:db8::1]:443".parse().unwrap());
        assert_eq!(binding.socket_addr(binding.src, 53), "127.0.0.1:53".parse().unwrap());
    }

    #[tokio::test]
    async fn binds_tokio_tcp_socket_before_connect() {
        let binding = loopback(0);
        let listener = tokio::net::TcpListener::bind((binding.src, 0)).await.unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        let sock = SockRef::from(&socket);
        binding.bind(&sock).unwrap();
        assert_eq!(sock.device().unwrap().as_deref(), Some(&b"lo"[..]));
        assert_eq!(socket.local_addr().unwrap().ip(), binding.src);
        assert_eq!(sock.mark().unwrap(), 0);
        let stream = socket.connect(listener.local_addr().unwrap()).await.unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), binding.src);
    }

    #[test]
    fn tcp_and_udp_bind_the_same_wan_source_device_and_mark() {
        for kind in [Type::STREAM, Type::DGRAM] {
            let socket = Socket::new(Domain::IPV4, kind, None).unwrap();
            if let Err(err) = socket.set_mark(0) {
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                eprintln!("skipping: SO_MARK requires CAP_NET_ADMIN or CAP_NET_RAW");
                return;
            }
            let binding = loopback(3);
            binding.bind(&socket).unwrap();
            assert_eq!(socket.device().unwrap().as_deref(), Some(&b"lo"[..]));
            assert_eq!(socket.local_addr().unwrap().as_socket().unwrap().ip(), binding.src);
            assert_eq!(socket.mark().unwrap(), 0x0200_0003);
        }
    }
}
