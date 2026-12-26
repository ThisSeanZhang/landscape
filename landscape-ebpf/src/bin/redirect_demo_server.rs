use std::{
    io::{self, Read as _, Write as _},
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream, UdpSocket},
    os::fd::{AsRawFd as _, OwnedFd},
    thread,
    time::Duration,
};

use clap::{Parser, ValueEnum};
use nix::sys::socket::{
    AddressFamily, Backlog, SockFlag, SockType, SockaddrIn, SockaddrIn6, bind, listen, setsockopt,
    socket,
    sockopt::{IpTransparent, Ipv6V6Only, ReuseAddr},
};

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Proto {
    Tcp,
    Udp,
    Both,
}

impl Proto {
    fn tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Both)
    }

    fn udp(self) -> bool {
        matches!(self, Self::Udp | Self::Both)
    }
}

#[derive(Debug, Parser)]
#[command(about = "Local transparent TCP/UDP listener for Flow egress verification")]
struct Args {
    #[arg(short = 'a', long = "addr", default_value = "0.0.0.0", env = "LAND_PROXY_SERVER_ADDR")]
    addr: Ipv4Addr,

    #[arg(long = "addr6", default_value = "::", env = "LAND_PROXY_SERVER_ADDR_V6")]
    addr6: Ipv6Addr,

    #[arg(short = 'p', long = "port", default_value_t = 12345, env = "LAND_PROXY_SERVER_PORT")]
    port: u16,

    #[arg(long = "proto", value_enum, default_value_t = Proto::Tcp)]
    proto: Proto,

    /// Echo received bytes/datagrams back to the sender.
    /// Note: UDP echo replies from the listener's local address rather than the
    /// original transparent destination address.
    #[arg(long = "echo")]
    echo: bool,
}

fn set_ipv6_transparent(fd: std::os::fd::RawFd) -> io::Result<()> {
    let enabled: libc::c_int = 1;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_TRANSPARENT,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn create_socket(family: AddressFamily, sock_type: SockType) -> io::Result<OwnedFd> {
    let fd = socket(family, sock_type, SockFlag::empty(), None)?;
    setsockopt(&fd, ReuseAddr, &true)?;
    match family {
        AddressFamily::Inet => {
            setsockopt(&fd, IpTransparent, &true)?;
        }
        AddressFamily::Inet6 => {
            setsockopt(&fd, Ipv6V6Only, &true)?;
            set_ipv6_transparent(fd.as_raw_fd())?;
        }
        _ => unreachable!(),
    }
    Ok(fd)
}

fn bind_tcp_v4(addr: Ipv4Addr, port: u16) -> io::Result<TcpListener> {
    let fd = create_socket(AddressFamily::Inet, SockType::Stream)?;
    let sockaddr = SockaddrIn::from(SocketAddrV4::new(addr, port));
    bind(fd.as_raw_fd(), &sockaddr)?;
    listen(&fd, Backlog::new(128).unwrap())?;
    Ok(TcpListener::from(fd))
}

fn bind_tcp_v6(addr: Ipv6Addr, port: u16) -> io::Result<TcpListener> {
    let fd = create_socket(AddressFamily::Inet6, SockType::Stream)?;
    let sockaddr = SockaddrIn6::from(SocketAddrV6::new(addr, port, 0, 0));
    bind(fd.as_raw_fd(), &sockaddr)?;
    listen(&fd, Backlog::new(128).unwrap())?;
    Ok(TcpListener::from(fd))
}

fn bind_udp_v4(addr: Ipv4Addr, port: u16) -> io::Result<UdpSocket> {
    let fd = create_socket(AddressFamily::Inet, SockType::Datagram)?;
    let sockaddr = SockaddrIn::from(SocketAddrV4::new(addr, port));
    bind(fd.as_raw_fd(), &sockaddr)?;
    Ok(UdpSocket::from(fd))
}

fn bind_udp_v6(addr: Ipv6Addr, port: u16) -> io::Result<UdpSocket> {
    let fd = create_socket(AddressFamily::Inet6, SockType::Datagram)?;
    let sockaddr = SockaddrIn6::from(SocketAddrV6::new(addr, port, 0, 0));
    bind(fd.as_raw_fd(), &sockaddr)?;
    Ok(UdpSocket::from(fd))
}

fn handle_client(mut client: TcpStream, echo: bool) {
    let local_addr = client.local_addr();
    let peer_addr = client.peer_addr();

    println!("New TCP connection:");
    println!("\tlocal: {local_addr:?}");
    println!("\tpeer: {peer_addr:?}");

    if echo {
        let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = [0u8; 4096];
        let mut received_any = false;
        loop {
            match client.read(&mut buf) {
                Ok(0) => {
                    if !received_any {
                        println!("\tpeer closed without data");
                    }
                    break;
                }
                Ok(n) => {
                    received_any = true;
                    println!("\treceived: {}", String::from_utf8_lossy(&buf[..n]));
                    let _ = io::stdout().flush();
                    if let Err(error) = client.write_all(&buf[..n]) {
                        println!("\techo write failed: {error}");
                        break;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) && received_any =>
                {
                    break;
                }
                Err(error) => {
                    println!("\techo read failed: {error}");
                    break;
                }
            }
        }
    }
    println!();
    let _ = io::stdout().flush();
}

fn run_tcp_listener(listener: TcpListener, echo: bool) {
    for client in listener.incoming() {
        match client {
            Ok(client) => {
                if echo {
                    thread::spawn(move || handle_client(client, true));
                } else {
                    handle_client(client, false);
                }
            }
            Err(error) => eprintln!("TCP accept failed: {error}"),
        }
    }
}

fn run_udp_listener(socket: UdpSocket, echo: bool) {
    let mut buf = [0u8; 65535];
    loop {
        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                println!("New UDP datagram:");
                println!("\tlocal: {:?}", socket.local_addr().ok());
                println!("\tpeer: {peer}");
                println!("\tbytes: {n}");
                if n <= 256 {
                    println!("\tpayload: {}", String::from_utf8_lossy(&buf[..n]));
                }
                // Note: send_to on a wildcard-bound transparent UDP socket replies
                // from the local interface address, not the original destination.
                if echo && let Err(error) = socket.send_to(&buf[..n], peer) {
                    println!("\techo send failed: {error}");
                }
                println!();
                let _ = io::stdout().flush();
            }
            Err(error) => {
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                eprintln!("UDP receive failed: {error}");
                break;
            }
        }
    }
}

fn log_bind_error(label: &str, error: io::Error) {
    eprintln!("{label} listener unavailable: {error}");
}

extern "C" fn exit_on_signal(_: libc::c_int) {
    // The test binary is often PID 1 inside its container, where unhandled
    // SIGTERM is ignored before libcontainer escalates to SIGKILL.
    unsafe { libc::_exit(0) };
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, exit_on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, exit_on_signal as *const () as libc::sighandler_t);
    }
}

fn main() {
    install_signal_handlers();
    let args = Args::parse();

    let mut tcp_v4 = None;
    let mut tcp_v6 = None;
    let mut udp_v4 = None;
    let mut udp_v6 = None;

    if args.proto.tcp() {
        match bind_tcp_v4(args.addr, args.port) {
            Ok(listener) => tcp_v4 = Some(listener),
            Err(error) => log_bind_error("IPv4 TCP", error),
        }
        match bind_tcp_v6(args.addr6, args.port) {
            Ok(listener) => tcp_v6 = Some(listener),
            Err(error) => log_bind_error("IPv6 TCP", error),
        }
    }

    if args.proto.udp() {
        match bind_udp_v4(args.addr, args.port) {
            Ok(socket) => udp_v4 = Some(socket),
            Err(error) => log_bind_error("IPv4 UDP", error),
        }
        match bind_udp_v6(args.addr6, args.port) {
            Ok(socket) => udp_v6 = Some(socket),
            Err(error) => log_bind_error("IPv6 UDP", error),
        }
    }

    if tcp_v4.is_none() && tcp_v6.is_none() && udp_v4.is_none() && udp_v6.is_none() {
        panic!("no listener could be bound");
    }

    println!(
        "listening on {:?} (addr={}:{}, addr6=[{}]:{})",
        args.proto, args.addr, args.port, args.addr6, args.port
    );
    let _ = io::stdout().flush();

    let mut handles = Vec::new();
    if let Some(listener) = tcp_v4 {
        handles.push(thread::spawn(move || run_tcp_listener(listener, args.echo)));
    }
    if let Some(listener) = tcp_v6 {
        handles.push(thread::spawn(move || run_tcp_listener(listener, args.echo)));
    }
    if let Some(socket) = udp_v4 {
        handles.push(thread::spawn(move || run_udp_listener(socket, args.echo)));
    }
    if let Some(socket) = udp_v6 {
        handles.push(thread::spawn(move || run_udp_listener(socket, args.echo)));
    }

    for handle in handles {
        let _ = handle.join();
    }
}
