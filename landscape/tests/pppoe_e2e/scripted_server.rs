use super::cmd::{enter_netns, resolve_iface};
use landscape_common::net::MacAddr;
use landscape_common::net_proto::ppp::PointToPoint;
use landscape_common::net_proto::pppoe::{PPPoEFrame, PPPoETag};
use std::net::Ipv4Addr;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

// ── scripted PPPoE server ────────────────────────────────────────────────────

pub(super) enum ScriptedServerMode {
    /// Full successful session (PADO/PADS, LCP, PAP, IPCP with one Nak
    /// round, IPv6CP).  After establishment it keeps answering LCP echo
    /// requests until the client terminates the session; returns once the
    /// client's LCP Terminate-Request has been answered.
    Success,
    /// Same successful session, but the server disappears right after
    /// establishment (simulates server-side loss: nothing answers the
    /// client's keepalive afterwards).
    SuccessThenVanish,
    /// Establishes a session, then sends a PPPoE PADT (the way a BR forces
    /// a session down).  Frames for the terminated session are ignored
    /// afterwards; the server keeps serving so the client must redial and
    /// establish a second session (notified again via `established`).
    SuccessThenPadt,
    /// Restart LCP after the first installation, keeping the original SID.
    RestartOnline,
    /// Repeat the final IPCP request, then replace the gateway without restarting LCP.
    ReconfigureIpcp,
    /// Send another Configure-Request in place of the first CHAP Success.
    RestartDuringChap,
    /// Rejects PAP via LCP Protocol-Reject (a fatal error for the client).
    ProtocolRejectPap,
}

pub(super) struct ScriptedServerHandle {
    established_rx: Receiver<()>,
    /// Signalled once the server sees an echo request for a session that
    /// has completed negotiation server-side (`established`).  That echo
    /// necessarily comes from the client's keepalive loop — the
    /// negotiation-entry echo predates the establishment — so the test
    /// may stop the client without racing the session setup.  For
    /// SuccessThenPadt this is only armed after the second session has
    /// re-established (the first session's post-establishment echo
    /// triggers the PADT instead).
    keepalive2_rx: Option<Receiver<()>>,
    done_rx: Receiver<Result<(), String>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ScriptedServerHandle {
    /// Wait until the server has observed a fully established session
    /// (client acked our IPv6CP peer request).
    pub(super) fn established(&self, timeout: Duration) -> Result<(), String> {
        self.established_rx
            .recv_timeout(timeout)
            .map_err(|e| format!("session never established: {e}"))
    }

    /// Wait until the client's keepalive for the (re-)established session
    /// is provably running (the server received an echo request after
    /// negotiation completed server-side).
    pub(super) fn wait_keepalive_echo(&mut self, timeout: Duration) -> Result<(), String> {
        match self.keepalive2_rx.take() {
            Some(rx) => rx
                .recv_timeout(timeout)
                .map_err(|e| format!("second-session keepalive echo never seen: {e}")),
            None => Ok(()),
        }
    }

    /// Wait for the server script to finish its expected interaction.
    pub(super) fn wait(mut self) -> Result<(), String> {
        let result = self
            .done_rx
            .recv_timeout(Duration::from_secs(15))
            .map_err(|e| format!("scripted server did not finish: {e}"))?;
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| "scripted server thread panicked".to_string())?;
        }
        result
    }
}

impl Drop for ScriptedServerHandle {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) fn start_scripted_server(
    server_ns: String,
    server_iface: String,
    server_mac: MacAddr,
    mode: ScriptedServerMode,
) -> ScriptedServerHandle {
    let (established_tx, established_rx) = std::sync::mpsc::channel();
    let (keepalive2_tx, keepalive2_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let result = run_scripted_server(
            &server_ns,
            &server_iface,
            server_mac,
            mode,
            established_tx,
            keepalive2_tx,
        );
        let _ = done_tx.send(result);
    });

    ScriptedServerHandle {
        established_rx,
        keepalive2_rx: Some(keepalive2_rx),
        done_rx,
        thread: Some(thread),
    }
}

fn run_scripted_server(
    server_ns: &str,
    server_iface: &str,
    server_mac: MacAddr,
    mode: ScriptedServerMode,
    established_tx: Sender<()>,
    keepalive2_tx: Sender<()>,
) -> Result<(), String> {
    enter_netns(server_ns)?;

    let iface = resolve_iface(server_iface)?;
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            (libc::ETH_P_ALL as u16).to_be() as i32,
        )
    };
    if fd < 0 {
        return Err(format!("socket AF_PACKET: {}", std::io::Error::last_os_error()));
    }

    // Non-blocking-ish receive so the loop can re-check its deadline.
    let tv = libc::timeval { tv_sec: 0, tv_usec: 500_000 };
    let setopt_result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if setopt_result != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("SO_RCVTIMEO: {err}"));
    }

    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_ifindex = iface.index as i32;
    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    let bind_result = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if bind_result != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("bind AF_PACKET: {err}"));
    }

    let result = scripted_server_loop(fd, server_mac, mode, established_tx, keepalive2_tx);
    unsafe { libc::close(fd) };
    result
}

fn scripted_server_loop(
    fd: i32,
    server_mac: MacAddr,
    mode: ScriptedServerMode,
    established_tx: Sender<()>,
    keepalive2_tx: Sender<()>,
) -> Result<(), String> {
    let mut buf = [0_u8; 2048];
    let mut client_mac: Option<MacAddr> = None;
    let mut sent_ipcp_nak = false;
    let mut sent_ipcp_peer_request = false;
    let mut sent_ipv6cp_peer_request = false;
    let mut notified_established = false;
    let mut sent_padt = false;
    let mut restarted = false;
    let chap = matches!(mode, ScriptedServerMode::RestartDuringChap);
    let mut authenticated = false;
    let mut rechallenged = false;
    let mut repeated_ipcp = false;
    // Current session id; bumped when a SuccessThenPadt session is torn
    // down so stale frames of the terminated session are ignored.
    let mut session_id = 0x1234_u16;
    let deadline = Instant::now() + Duration::from_secs(60);

    while Instant::now() < deadline {
        let len = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if len <= 0 {
            continue;
        }
        let packet = &buf[..len as usize];
        let broadcast = [0xff_u8; 6];
        if packet.len() < 20 || (packet[0..6] != server_mac.octets() && packet[0..6] != broadcast) {
            continue;
        }

        let Some(frame) = PPPoEFrame::new(&packet[14..]) else {
            continue;
        };
        let source_mac = MacAddr::from_arry(&packet[6..12]).ok_or("invalid client mac")?;
        client_mac = Some(source_mac);

        if restarted && (frame.code != 0 || frame.sid != session_id) {
            return Err("unexpected discovery or SID change during LCP restart".into());
        }
        match frame.code {
            // PADI → PADO
            0x09 => {
                let mut payload = vec![];
                let mut host_uniq = None;
                for tag in PPPoETag::from_bytes(&frame.payload) {
                    if let PPPoETag::HostUniq(id) = tag {
                        host_uniq = Some(id);
                    }
                }
                PPPoETag::AcName(b"test-ac".to_vec()).write_to(&mut payload);
                PPPoETag::ServiceName(vec![]).write_to(&mut payload);
                PPPoETag::RelaySessionId(vec![1, 2, 3, 4]).write_to(&mut payload);
                if let Some(id) = host_uniq {
                    payload.extend(PPPoETag::HostUniq(id).decode_options());
                }
                send_pppoe(fd, source_mac, server_mac, 0x8863, 0x07, 0, payload)?;
            }
            // PADR → PADS + our LCP config request
            0x19 => {
                let mut payload = PPPoETag::ServiceName(vec![]).decode_options();
                let tags = PPPoETag::from_bytes(&frame.payload);
                if !tags.iter().any(|t| matches!(t, PPPoETag::RelaySessionId(v) if v == &[1,2,3,4]))
                {
                    return Err("PADR missed relay identifier".into());
                }
                for tag in tags {
                    if let PPPoETag::HostUniq(id) = tag {
                        payload.extend(PPPoETag::HostUniq(id).decode_options());
                    }
                }
                send_pppoe(fd, source_mac, server_mac, 0x8863, 0x65, session_id, payload)?;
                let lcp_request = ppp_lcp_request(1, 1492, 0x1020_3040, chap);
                send_session(fd, source_mac, server_mac, session_id, lcp_request)?;
            }
            // Session data
            0x00 => {
                if frame.sid != session_id {
                    // Stale frame of a terminated session: ignore it so the
                    // client's keepalive goes unanswered.
                    continue;
                }
                let Some(ppp) = PointToPoint::new(&frame.payload) else {
                    continue;
                };
                if chap && !authenticated && (ppp.is_ipcp() || ppp.is_ipv6cp()) {
                    return Err("NCP started before second CHAP success".into());
                }
                if ppp.is_lcp_config() {
                    if ppp.is_request() {
                        send_session(fd, source_mac, server_mac, session_id, ppp.gen_ack())?;
                        if chap {
                            let id = if restarted { 2 } else { 1 };
                            let mut challenge = vec![16];
                            challenge.extend([id; 16]);
                            send_session(
                                fd,
                                source_mac,
                                server_mac,
                                session_id,
                                ppp_payload(0xc223, 1, id, challenge),
                            )?;
                        }
                    }
                    if ppp.is_termination() {
                        send_session(
                            fd,
                            source_mac,
                            server_mac,
                            session_id,
                            ppp.get_termination_ack(),
                        )?;
                        return Ok(());
                    }
                    if ppp.is_echo_request() {
                        if chap && notified_established && !rechallenged {
                            rechallenged = true;
                            let challenge =
                                ppp_payload(0xc223, 1, 3, b"\x10abcdefghijklmnoppeer".to_vec());
                            send_session(fd, source_mac, server_mac, session_id, challenge)?;
                            continue;
                        }
                        if matches!(mode, ScriptedServerMode::ReconfigureIpcp)
                            && notified_established
                        {
                            if !repeated_ipcp {
                                repeated_ipcp = true;
                                let retry = ppp_ipcp_request(7, Ipv4Addr::new(10, 0, 0, 1));
                                send_session(fd, source_mac, server_mac, session_id, retry)?;
                            }
                            if !restarted {
                                continue;
                            }
                        }
                        if matches!(mode, ScriptedServerMode::RestartOnline)
                            && notified_established
                            && !restarted
                        {
                            restarted = true;
                            sent_ipcp_nak = false;
                            sent_ipcp_peer_request = false;
                            sent_ipv6cp_peer_request = false;
                            notified_established = false;
                            send_session(
                                fd,
                                source_mac,
                                server_mac,
                                session_id,
                                ppp_lcp_request(11, 1400, 0xaabb_ccdd, false),
                            )?;
                            continue;
                        }
                        // Tear down the first SuccessThenPadt session once
                        // the client's keepalive is provably running: the
                        // negotiation phase also sends an initial echo, so
                        // gate on having seen the final IPv6CP ack — the
                        // next echo after that necessarily comes from the
                        // keepalive loop.
                        if matches!(mode, ScriptedServerMode::SuccessThenPadt)
                            && notified_established
                            && !sent_padt
                        {
                            sent_padt = true;
                            send_pppoe(
                                fd,
                                source_mac,
                                server_mac,
                                0x8863,
                                0xa7,
                                session_id,
                                vec![],
                            )?;
                            // Accept a fresh session afterwards; frames for
                            // the terminated one are ignored via the sid
                            // check below.
                            session_id = session_id.wrapping_add(1);
                            sent_ipcp_nak = false;
                            sent_ipcp_peer_request = false;
                            sent_ipv6cp_peer_request = false;
                            notified_established = false;
                            // Do not answer this echo: the session is gone.
                            continue;
                        }
                        // An echo for a session that completed negotiation
                        // can only come from the client's keepalive loop
                        // (the negotiation-entry echo predates it) — tell
                        // the test it may stop the client without racing
                        // the session setup.  For SuccessThenPadt this is
                        // only armed after the second session has
                        // re-established: the first session's echo above
                        // triggers the PADT instead.
                        let keepalive_probe = restarted
                            || matches!(mode, ScriptedServerMode::Success)
                            || (matches!(mode, ScriptedServerMode::SuccessThenPadt) && sent_padt);
                        if keepalive_probe && notified_established {
                            let _ = keepalive2_tx.send(());
                        }
                        send_session(
                            fd,
                            source_mac,
                            server_mac,
                            session_id,
                            ppp.gen_reply_with_magic(if restarted && !repeated_ipcp {
                                0xaabb_ccdd
                            } else {
                                0x1020_3040
                            }),
                        )?;
                    }
                } else if chap && ppp.is_chap() {
                    let expected = if rechallenged {
                        3
                    } else if restarted {
                        2
                    } else {
                        1
                    };
                    if ppp.code != 2 || ppp.id != expected || ppp.payload.first() != Some(&16) {
                        return Err("unexpected CHAP response".into());
                    }
                    let reply = if restarted {
                        authenticated = true;
                        ppp_payload(0xc223, 3, ppp.id, b"OK".to_vec())
                    } else {
                        restarted = true;
                        ppp_lcp_request(11, 1400, 0xaabb_ccdd, true)
                    };
                    send_session(fd, source_mac, server_mac, session_id, reply)?;
                    if rechallenged {
                        let _ = keepalive2_tx.send(());
                    }
                } else if ppp.is_pap_auth() {
                    if matches!(mode, ScriptedServerMode::ProtocolRejectPap) {
                        send_session(
                            fd,
                            source_mac,
                            server_mac,
                            session_id,
                            ppp_lcp_protocol_reject(3, 0xc023),
                        )?;
                        return Ok(());
                    }
                    send_session(fd, source_mac, server_mac, session_id, ppp_pap_ack(ppp.id))?;
                } else if ppp.is_ipcp() {
                    if repeated_ipcp && !restarted {
                        if !ppp.is_ack() || ppp.id != 7 {
                            return Err("duplicate IPCP request should only trigger an Ack".into());
                        }
                        restarted = true;
                        let changed = ppp_ipcp_request(9, Ipv4Addr::new(10, 0, 0, 2));
                        send_session(fd, source_mac, server_mac, session_id, changed)?;
                        continue;
                    }
                    if ppp.is_request() {
                        if sent_ipcp_nak {
                            send_session(fd, source_mac, server_mac, session_id, ppp.gen_ack())?;
                        } else {
                            sent_ipcp_nak = true;
                            send_session(
                                fd,
                                source_mac,
                                server_mac,
                                session_id,
                                ppp_ipcp_nak(
                                    ppp.id,
                                    Ipv4Addr::new(10, 0, 0, if restarted { 101 } else { 100 }),
                                ),
                            )?;
                        }
                        if !sent_ipcp_peer_request {
                            sent_ipcp_peer_request = true;
                            send_session(
                                fd,
                                source_mac,
                                server_mac,
                                session_id,
                                ppp_ipcp_request(7, Ipv4Addr::new(10, 0, 0, 1)),
                            )?;
                        }
                    }
                } else if ppp.is_ipv6cp() {
                    if ppp.is_request() {
                        send_session(fd, source_mac, server_mac, session_id, ppp.gen_ack())?;
                        if !sent_ipv6cp_peer_request {
                            sent_ipv6cp_peer_request = true;
                            send_session(
                                fd,
                                source_mac,
                                server_mac,
                                session_id,
                                ppp_ipv6cp_request(
                                    8,
                                    vec![0x02, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x00, 0x22],
                                ),
                            )?;
                        }
                    }
                    if ppp.is_ack() && !notified_established {
                        // The client acked our IPv6CP peer request: session
                        // negotiation is complete on the server side.
                        notified_established = true;
                        let _ = established_tx.send(());
                        if matches!(mode, ScriptedServerMode::SuccessThenVanish) {
                            return Ok(());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Err(format!("scripted server timed out; saw_client={}", client_mac.is_some()))
}

fn send_pppoe(
    fd: i32,
    dst: MacAddr,
    src: MacAddr,
    eth_proto: u16,
    code: u8,
    sid: u16,
    payload: Vec<u8>,
) -> Result<(), String> {
    let frame = PPPoEFrame {
        ver: 1,
        t: 1,
        code,
        sid,
        length: payload.len() as u16,
        payload,
    };
    send_eth(fd, dst, src, eth_proto, frame.convert_to_payload())
}

fn send_session(
    fd: i32,
    dst: MacAddr,
    src: MacAddr,
    sid: u16,
    payload: Vec<u8>,
) -> Result<(), String> {
    send_pppoe(fd, dst, src, 0x8864, 0, sid, payload)
}

fn send_eth(
    fd: i32,
    dst: MacAddr,
    src: MacAddr,
    eth_proto: u16,
    payload: Vec<u8>,
) -> Result<(), String> {
    let packet =
        [dst.octets().as_ref(), src.octets().as_ref(), &eth_proto.to_be_bytes(), payload.as_ref()]
            .concat();
    let sent = unsafe { libc::send(fd, packet.as_ptr() as *const libc::c_void, packet.len(), 0) };
    if sent < 0 {
        Err(format!("send raw packet: {}", std::io::Error::last_os_error()))
    } else {
        Ok(())
    }
}

fn ppp_lcp_request(id: u8, mru: u16, magic: u32, chap: bool) -> Vec<u8> {
    let mut payload = vec![1, 4];
    payload.extend(mru.to_be_bytes());
    if chap {
        payload.extend([3, 5, 0xc2, 0x23, 5]);
    } else {
        payload.extend([3, 4, 0xc0, 0x23]);
    }
    payload.extend([5, 6]);
    payload.extend(magic.to_be_bytes());
    ppp_payload(0xc021, 1, id, payload)
}

fn ppp_lcp_protocol_reject(id: u8, proto: u16) -> Vec<u8> {
    ppp_payload(0xc021, 8, id, proto.to_be_bytes().to_vec())
}

fn ppp_pap_ack(id: u8) -> Vec<u8> {
    ppp_payload(0xc023, 2, id, vec![2, b'O', b'K'])
}

fn ppp_ipcp_nak(id: u8, ip: Ipv4Addr) -> Vec<u8> {
    let ip = ip.octets();
    ppp_payload(
        0x8021,
        3,
        id,
        vec![3, 6, ip[0], ip[1], ip[2], ip[3], 129, 6, 192, 0, 2, 53, 131, 6, 192, 0, 2, 54],
    )
}

fn ppp_ipcp_request(id: u8, ip: Ipv4Addr) -> Vec<u8> {
    let ip = ip.octets();
    ppp_payload(0x8021, 1, id, vec![3, 6, ip[0], ip[1], ip[2], ip[3]])
}

fn ppp_ipv6cp_request(id: u8, interface_id: Vec<u8>) -> Vec<u8> {
    let mut payload = vec![1, 10];
    payload.extend(interface_id);
    ppp_payload(0x8057, 1, id, payload)
}

fn ppp_payload(proto: u16, code: u8, id: u8, payload: Vec<u8>) -> Vec<u8> {
    let mut result = vec![];
    result.extend(proto.to_be_bytes());
    result.push(code);
    result.push(id);
    result.extend((payload.len() as u16 + 4).to_be_bytes());
    result.extend(payload);
    result
}
