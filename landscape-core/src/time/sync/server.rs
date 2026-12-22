//! Stateless unicast SNTP responder. Only plain v3/v4 client requests are supported.
use std::{
    io::{self, IoSlice, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    time::{SystemTime, UNIX_EPOCH},
};

use md5::{Digest, Md5};
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use socket2::{Domain, Socket, Type};
use tokio::{io::Interest, net::UdpSocket, sync::watch};
use tokio_util::sync::CancellationToken;

use super::{NtpQueryResult, StatusRef, store_status};
use crate::time::ntp::NTP_UNIX_OFFSET_SECS;

pub(super) async fn run(
    port: u16,
    mut enabled: watch::Receiver<bool>,
    stop: CancellationToken,
    state: StatusRef,
) {
    loop {
        let active = *enabled.borrow_and_update();
        if active {
            let result = tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                changed = enabled.changed() => {
                    if changed.is_err() { break; }
                    continue;
                }
                result = serve(port, &state) => result,
            };
            if let Err(err) = result {
                tracing::warn!(port, error = %err, "NTP server stopped");
                set_status(&state, false, Some(format!("UDP {port}: {err}")));
            }
        } else {
            set_status(&state, false, None);
        }
        // After a bind failure wait for the next toggle, without retrying in a loop.
        tokio::select! {
            _ = stop.cancelled() => break,
            changed = enabled.changed() => if changed.is_err() { break; },
        }
    }
    set_status(&state, false, None);
}

fn set_status(state: &StatusRef, running: bool, error: Option<String>) {
    store_status(state, |status| {
        status.server_running = running;
        status.server_error = error.clone();
    });
}

fn bind(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
        setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true)?;
    } else {
        setsockopt(&socket, sockopt::Ipv4PacketInfo, &true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

async fn serve(port: u16, state: &StatusRef) -> io::Result<()> {
    let v4 = bind((Ipv4Addr::UNSPECIFIED, port).into())?;
    let v6 = match bind((Ipv6Addr::UNSPECIFIED, port).into()) {
        Ok(socket) => socket,
        Err(err) if err.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            tracing::info!(port, "IPv6 unavailable, serving NTP on IPv4 only");
            set_status(state, true, None);
            return respond(&v4, state).await;
        }
        Err(err) => return Err(err),
    };
    set_status(state, true, None);
    tokio::select! {
        result = respond(&v4, state) => result,
        result = respond(&v6, state) => result,
    }
}

async fn respond(socket: &UdpSocket, state: &StatusRef) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let mut buf = [0u8; 48];
    let mut ancillary = nix::cmsg_space!(libc::in_pktinfo, libc::in6_pktinfo);
    loop {
        tokio::task::consume_budget().await;
        let (peer, info) = socket
            .async_io(Interest::READABLE, || {
                let mut iov = [IoSliceMut::new(&mut buf)];
                let msg = recvmsg::<SockaddrStorage>(
                    fd,
                    &mut iov,
                    Some(&mut ancillary),
                    MsgFlags::empty(),
                )?;
                let plain = msg.bytes == 48 && !msg.flags.contains(MsgFlags::MSG_TRUNC);
                Ok((msg.address.filter(|_| plain), msg.cmsgs()?.next()))
            })
            .await?;
        let Some(peer) = peer else { continue };
        let received = SystemTime::now();
        // Use the request's destination as the source even on multi-address interfaces.
        let control = match &info {
            Some(ControlMessageOwned::Ipv4PacketInfo(pkt)) => ControlMessage::Ipv4PacketInfo(pkt),
            Some(ControlMessageOwned::Ipv6PacketInfo(pkt)) => ControlMessage::Ipv6PacketInfo(pkt),
            _ => continue,
        };
        let reference = state.reference.load();
        let Some(reply) = response(&buf, received, reference.as_deref()) else { continue };
        if let Err(err) =
            sendmsg(fd, &[IoSlice::new(&reply)], &[control], MsgFlags::empty(), Some(&peer))
        {
            tracing::debug!(error = %err, "failed to send NTP response");
        }
    }
}

fn timestamp(time: SystemTime) -> [u8; 8] {
    let elapsed = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = elapsed.as_secs().wrapping_add(NTP_UNIX_OFFSET_SECS);
    let fraction = (u64::from(elapsed.subsec_nanos()) << 32) / 1_000_000_000;
    ((seconds << 32) | fraction).to_be_bytes()
}

fn response(
    request: &[u8; 48],
    received: SystemTime,
    reference: Option<&NtpQueryResult>,
) -> Option<[u8; 48]> {
    let version = (request[0] >> 3) & 7;
    if !matches!(version, 3 | 4) || request[0] & 7 != 3 {
        return None;
    }
    // Some SNTP clients read the transmit timestamp without checking LI or stratum.
    // Stay silent until we can serve a synchronized time at a valid downstream stratum.
    let sample = reference.filter(|s| (1..15).contains(&s.stratum) && s.leap < 3)?;
    let mut reply = [0u8; 48];
    reply[0] = (sample.leap << 6) | (version << 3) | 4;
    reply[1] = sample.stratum + 1;
    reply[2] = request[2];
    reply[3] = (-10_i8) as u8; // Millisecond precision.
    let delay = sample.root_delay_secs + sample.delay_ms / 1000.0;
    let age = received.duration_since(sample.synced_time).unwrap_or_default().as_secs_f64();
    // Account for local precision and 15 ppm drift since the last clock update.
    let dispersion = sample.root_dispersion_secs + 0.001 + age * 15e-6;
    reply[4..8].copy_from_slice(&((delay * 65536.0) as i32).to_be_bytes());
    reply[8..12].copy_from_slice(&((dispersion * 65536.0) as u32).to_be_bytes());
    match sample.peer {
        IpAddr::V4(ip) => reply[12..16].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => reply[12..16].copy_from_slice(&Md5::digest(ip.octets())[..4]),
    }
    reply[16..24].copy_from_slice(&timestamp(sample.synced_time));
    reply[24..32].copy_from_slice(&request[40..48]);
    reply[32..40].copy_from_slice(&timestamp(received));
    reply[40..48].copy_from_slice(&timestamp(SystemTime::now()));
    Some(reply)
}
