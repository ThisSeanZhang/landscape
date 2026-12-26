mod host_routes;
use host_routes::WanHostRoutes;

use std::{
    cmp::Reverse,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use landscape_common::net_proto::udp::dhcp::{
    Decodable, Decoder, Dhcpv6MessageType, Encodable, Encoder, get_solicit_options,
    v6::{self, DhcpOption, DhcpOptions, Message, OptionCode},
};
use landscape_ebpf::chain::wan_ctrl::CtrlKind;
use landscape_ebpf::chain::wan_link::WanLinkDataplane;

use arc_swap::ArcSwap;
use socket2::{Domain, Protocol, Type};
use tokio::{net::UdpSocket, time::Instant};
use uuid::Uuid;

use crate::netlink::address::get_existing_linklocal;
use crate::{
    netlink::ipv6::{del_iface_ip, deprecate_iface_ip},
    sys_service::route::IpRouteService,
};
use landscape_common::domain::flow::mark::{MarkType, SocketMark};

use landscape_common::{
    LANDSCAPE_DEFAULE_DHCP_V6_SERVER_PORT,
    domain::lan::ipv6::checked_allocate_subnet,
    domain::wan::ipv6_pd::LDIAPrefix,
    domain::wan::link::runtime_status::{PdLease, WanPdPhase, swap_if_changed},
    domain::wan::link::{WanIpv6Prefix, WanLinkStateHandle},
    event::hub::IAPrefixEventSender,
    service::{ServiceHandle, ServiceStatus},
    utils::time::get_f64_timestamp,
};
use landscape_common::{
    concurrency::task_label,
    event::hub::IAPrefixEvent,
    net::MacAddr,
    route::{RouteTargetInfo, WanRouteTarget},
};
use landscape_core::pd_prefix::IAPrefixMap;

pub const IPV6_TIMEOUT_DEFAULT_DURACTION: u64 = 10;
pub const IPV6_TIMEOUT_RENEW_DURACTION: u64 = 10;
pub const IPV6_TIMEOUT_REBIND_DURACTION: u64 = 20;
const MAX_CONNECT_RETRY_BACKOFF_SECS: u64 = 10 * 60;
const MAX_REQUEST_ATTEMPTS: u8 = 5;

/// How long a replaced PD /128 stays around (deprecated) so in-flight flows
/// can drain. Capped by the old prefix's remaining valid lifetime; the kernel
/// removes it when this lifetime expires.
const PD_PREFIX_RETIRE_GRACE: Duration = Duration::from_secs(5 * 60);

static DHCPV6_MULTICAST: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x1, 0x2);

fn calc_connect_retry_backoff_secs(failure_count: u32) -> u64 {
    let exp = failure_count.saturating_sub(1).min(31);
    let secs = IPV6_TIMEOUT_DEFAULT_DURACTION.saturating_mul(1u64 << exp);
    secs.min(MAX_CONNECT_RETRY_BACKOFF_SECS)
}

/// NoBinding recovery keeps the original binding time and exchange deadline.
#[derive(Clone, Copy, Debug)]
pub enum RequestOrigin {
    Advertise,
    Renew(Instant),
    Rebind(Instant),
}

#[derive(Clone, Debug)]
pub enum Ipv6PdState {
    /// 初始状态
    Solicit {
        xid: u32,
    },
    /// 发起地址请求
    Request {
        xid: u32,
        service_id: Vec<u8>,
        iapd: v6::IAPD,
        service_sock: SocketAddr,
        server_unicast: Option<Ipv6Addr>,
        send_times: u8,
        origin: RequestOrigin,
    },

    /// 地址激活使用
    Bound {
        xid: u32,
        service_id: Vec<u8>,
        iapd: v6::IAPD,
        server_unicast: Option<Ipv6Addr>,
        bound_time: Instant,
    },
    /// 确认当前地址状态
    Confirm,
    /// Renew 续订 T1 事件触发
    Renew {
        xid: u32,
        service_id: Vec<u8>,
        iapd: v6::IAPD,
        server_unicast: Option<Ipv6Addr>,
        renew_time: Instant,
        bound_time: Instant,
    },
    WaitToRebind {
        // 用于在 WaitToRebind 是也可确认 Renew 最后一次发送的数据包
        xid: u32,
        service_id: Vec<u8>,
        iapd: v6::IAPD,
        server_unicast: Option<Ipv6Addr>,
        bound_time: Instant,
    },
    /// 续订超时
    Rebind {
        xid: u32,
        service_id: Vec<u8>,
        iapd: v6::IAPD,
        server_unicast: Option<Ipv6Addr>,
        rebind_time: Instant,
        bound_time: Instant,
    },
    Release {
        xid: u32,
        service_id: Vec<u8>,
    },
    Decline,
    /// 结束
    Stop,
}

fn get_new_ipv6_xid() -> u32 {
    let mut xid = rand::random();
    xid &= 0x00FFFFFF;
    xid
}
impl Ipv6PdState {
    pub fn init_status() -> Ipv6PdState {
        Ipv6PdState::Solicit { xid: get_new_ipv6_xid() }
    }

    pub fn get_xid(&self) -> u32 {
        match self {
            Ipv6PdState::Solicit { xid, .. } => *xid,
            // Ipv6PdState::Advertise { xid, .. } => xid.clone(),
            Ipv6PdState::Request { xid, .. } => *xid,
            Ipv6PdState::Bound { xid, .. } => *xid,
            Ipv6PdState::Confirm => todo!(),
            Ipv6PdState::Renew { xid, .. } => *xid,
            Ipv6PdState::WaitToRebind { xid, .. } => *xid,
            Ipv6PdState::Rebind { xid, .. } => *xid,
            Ipv6PdState::Release { xid, .. } => *xid,
            Ipv6PdState::Decline => todo!(),
            Ipv6PdState::Stop => 0,
        }
    }

    pub fn into_release(self) -> Option<(Vec<u8>, v6::IAPD, Option<Ipv6Addr>)> {
        match self {
            Ipv6PdState::Solicit { .. } => None,
            Ipv6PdState::Request { service_id, iapd, server_unicast, .. }
            | Ipv6PdState::Bound { service_id, iapd, server_unicast, .. }
            | Ipv6PdState::Renew { service_id, iapd, server_unicast, .. }
            | Ipv6PdState::WaitToRebind { service_id, iapd, server_unicast, .. }
            // TODO: simple exit
            | Ipv6PdState::Rebind { service_id, iapd, server_unicast, .. } => {
                Some((service_id, iapd, server_unicast))
            }
            Ipv6PdState::Confirm => None,
            Ipv6PdState::Release { .. } => None,
            Ipv6PdState::Decline => None,
            Ipv6PdState::Stop => None,
        }
    }
}

impl Ipv6PdState {
    pub fn can_handle_message(&self, message_type: &Dhcpv6MessageType) -> bool {
        match self {
            Ipv6PdState::Solicit { .. } => matches!(message_type, Dhcpv6MessageType::Advertise),
            Ipv6PdState::Request { .. } => {
                matches!(message_type, Dhcpv6MessageType::Reply)
            }
            Ipv6PdState::Renew { .. } => {
                matches!(message_type, Dhcpv6MessageType::Reply)
            }
            Ipv6PdState::WaitToRebind { .. } => {
                matches!(message_type, Dhcpv6MessageType::Reply)
            }
            Ipv6PdState::Rebind { .. } => {
                matches!(message_type, Dhcpv6MessageType::Reply)
            }
            _ => false,
        }
    }

    pub fn check_service_id(&self, new_v6_msg: &Message) -> bool {
        let Some(DhcpOption::ServerId(id)) = new_v6_msg.opts().get(OptionCode::ServerId) else {
            return false;
        };
        if id.is_empty() {
            return false;
        }
        match self {
            Ipv6PdState::Solicit { .. } | Ipv6PdState::Rebind { .. } => true,
            Ipv6PdState::Request { service_id, .. }
            | Ipv6PdState::Renew { service_id, .. }
            | Ipv6PdState::WaitToRebind { service_id, .. } => service_id == id,
            _ => false,
        }
    }
}

fn state_label(status: &Ipv6PdState) -> &'static str {
    match status {
        Ipv6PdState::Solicit { .. } => "Solicit",
        Ipv6PdState::Request { .. } => "Request",
        Ipv6PdState::Bound { .. } => "Bound",
        Ipv6PdState::Confirm => "Confirm",
        Ipv6PdState::Renew { .. } => "Renew",
        Ipv6PdState::WaitToRebind { .. } => "WaitToRebind",
        Ipv6PdState::Rebind { .. } => "Rebind",
        Ipv6PdState::Release { .. } => "Release",
        Ipv6PdState::Decline => "Decline",
        Ipv6PdState::Stop => "Stop",
    }
}

fn gen_client_id(config_mac: MacAddr) -> Vec<u8> {
    let mut result = Vec::with_capacity(10);
    result.extend_from_slice(&[0x00, 0x03, 0x00, 0x01]);
    result.extend_from_slice(&config_mac.octets());
    result
}

/// Re-bind the session's IPv6CP link-local if anything (iface reset,
/// DAD conflict, an external manager) removed it; without it the socket
/// has no source address and the sends fail. Verified by read-back.
fn ensure_session_linklocal(iface_name: &str, session_ll: Option<Ipv6Addr>) -> bool {
    let Some(ll) = session_ll else { return true };
    if get_existing_linklocal(iface_name).as_ref() == Some(&ll) {
        return true;
    }
    tracing::warn!(iface = iface_name, linklocal = %ll, "session link-local missing; force re-binding");
    let _ = std::process::Command::new("ip")
        .args(["-6", "addr", "replace", &format!("{}/64", ll), "dev", iface_name])
        .output();
    match get_existing_linklocal(iface_name) {
        Some(current) if current == ll => true,
        current => {
            tracing::error!(
                iface = iface_name,
                expected = %ll,
                found = ?current,
                "session link-local force-bind failed; DHCPv6 has no stable source"
            );
            false
        }
    }
}

fn create_pd_socket(
    socket_addr: &SocketAddr,
    iface_name: &[u8],
    chain_id: u16,
) -> std::io::Result<UdpSocket> {
    let socket = socket2::Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    if let Err(err) = socket.set_reuse_port(true) {
        tracing::warn!("set_reuse_port failed (non-fatal): {err:?}");
    }
    // Scope the bind to this WAN device before claiming the wildcard port.
    // Otherwise a DHCPv6 client bound to another interface (e.g. dhcpcd on
    // the management NIC) makes bind() return EADDRINUSE.
    socket.bind_device(Some(iface_name))?;
    socket.bind(&(*socket_addr).into())?;
    socket.set_nonblocking(true)?;
    // All sends (Solicit / Renew / Release) carry the session's chain in
    // the SkipRouteAndStage mark: the WAN egress entry hands the packet to
    // the link's chain root directly and the root bypasses the policy
    // stages on this mark, so the control plane rides the PPP terminal
    // unfiltered.
    socket.set_mark(u32::from(SocketMark::new(MarkType::SkipRouteAndStage { chain_id }, 0)))?;
    UdpSocket::from_std(socket.into())
}

/// 从 Advertise/Reply 中解析 Server Unicast option(RFC 8415 §21.12)。
/// 仅当服务器通过该 option 显式授权时,客户端才可以单播 Release 等消息。
fn extract_server_unicast(msg: &v6::Message) -> Option<Ipv6Addr> {
    match msg.opts().get(OptionCode::ServerUnicast) {
        Some(DhcpOption::ServerUnicast(addr)) => Some(*addr),
        _ => None,
    }
}

/// Release 的发送目标(RFC 8415 §18.2/§21.12):
/// 服务器授权了 Server Unicast option 时单播到该地址,否则返回 None(组播)。
fn release_target(server_unicast: Option<Ipv6Addr>) -> Option<SocketAddr> {
    server_unicast
        .map(|addr| SocketAddr::new(IpAddr::V6(addr), LANDSCAPE_DEFAULE_DHCP_V6_SERVER_PORT))
}

/// 构造 Release 消息:回显 ServerId/ClientId,并携带被释放的 IA_PD
/// (RFC 8415 §18.2.7;IA_PD 的 t1/t2 与前缀生命周期清零为惯例做法,
/// RFC 8415 未明文规定;§16.1 Release 属于新事务,使用新的随机 xid)。
/// 若 IA_PD 不含任何 IA_Prefix,则没有可释放的前缀绑定,返回 None。
fn gen_release(client_id: &[u8], service_id: Vec<u8>, iapd: v6::IAPD) -> Option<v6::Message> {
    let mut release_opts = DhcpOptions::new();
    for mut prefix in valid_prefixes(&iapd).cloned() {
        prefix.preferred_lifetime = 0;
        prefix.valid_lifetime = 0;
        release_opts.insert(DhcpOption::IAPrefix(prefix));
    }
    release_opts.get(OptionCode::IAPrefix)?;
    let release_iapd = v6::IAPD { id: iapd.id, t1: 0, t2: 0, opts: release_opts };

    let mut send_msg = v6::Message::new(Dhcpv6MessageType::Release);
    send_msg.set_xid_num(get_new_ipv6_xid());
    send_msg.opts_mut().insert(DhcpOption::ServerId(service_id));
    send_msg.opts_mut().insert(DhcpOption::ClientId(client_id.to_vec()));
    send_msg.opts_mut().insert(v6::DhcpOption::ElapsedTime(0));
    send_msg.opts_mut().insert(DhcpOption::IAPD(release_iapd));
    Some(send_msg)
}

#[allow(clippy::too_many_arguments)]
pub async fn dhcp_v6_pd_client(
    link_id: Uuid,
    chain_id: u16,
    iface_name: String,
    ifindex: u32,
    is_pppoe_session: bool,
    // session's IPv6CP link-local (WanSessionIface::v6_linklocal); kept
    // bound on the iface as a stable DHCPv6 source (chain steering is
    // the SkipRouteAndStage SO_MARK above, not the address)
    session_ll: Option<Ipv6Addr>,
    // for ebpf map setting
    mac_addr: Option<MacAddr>,
    // for pd request
    config_mac: MacAddr,
    expected_pd_len: u8,
    client_port: u16,
    service_status: ServiceHandle,
    wan_route_info: RouteTargetInfo,
    route_service: IpRouteService,
    chain_dataplane: Arc<WanLinkDataplane>,
    prefix_map: IAPrefixMap,
    shared_wan_iid: Arc<u64>,
    prefix_sender: IAPrefixEventSender,
    pd_runtime: Arc<ArcSwap<WanPdPhase>>,
    link_state: WanLinkStateHandle,
) {
    let client_id = gen_client_id(config_mac);
    service_status.just_change_status(ServiceStatus::Staring);

    // if let Err(e) = std::process::Command::new("sysctl")
    //     .args(["-w", &format!("net.ipv6.conf.{}.accept_ra=2", iface_name)])
    //     .output()
    // {
    //     tracing::error!("sysctl cmd exec err: {e:#?}");
    // }

    tracing::info!("DHCP V6 Client Staring");

    let socket_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), client_port);

    let socket = match create_pd_socket(&socket_addr, iface_name.as_bytes(), chain_id) {
        Ok(socket) => socket,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::AddrInUse {
                tracing::error!(
                    "failed to bind DHCPv6 PD socket on {iface_name}:{client_port}: UDP port already in use; \
                     another DHCPv6 client may hold it (check: ss -lunp 'sport = :{client_port}')"
                );
            } else {
                tracing::error!("failed to create DHCPv6 PD socket on {}: {e:?}", iface_name);
            }
            service_status.just_change_status(ServiceStatus::Failed);
            swap_if_changed(&pd_runtime, WanPdPhase::Stopped);
            return;
        }
    };

    let send_socket = Arc::new(socket);

    let recive_socket_raw = send_socket.clone();

    let (message_tx, mut message_rx) = tokio::sync::mpsc::channel::<(Vec<u8>, SocketAddr)>(1024);

    // 接收数据
    let vlan_ctrl_sub = if chain_dataplane.vlan().layers() > 0 && !is_pppoe_session {
        match chain_dataplane.ctrl_hub().subscribe(
            chain_dataplane.vlan_key(ifindex),
            CtrlKind::Ipv6Ctrl,
            256,
        ) {
            Ok(sub) => Some(sub),
            Err(err) => {
                tracing::error!(iface = %iface_name, %err, "failed to subscribe WanCtrlHub for VLAN DHCPv6 PD");
                service_status.just_change_status(ServiceStatus::Failed);
                swap_if_changed(&pd_runtime, WanPdPhase::Stopped);
                return;
            }
        }
    } else {
        None
    };
    service_status.spawn_task(task_label::task::WAN_IPV6PD_CLIENT_RENEW, async move {
        // 超时重发定时器
        let (mut ctrl_rx, _ctrl_guard) = match vlan_ctrl_sub {
            Some((rx, guard)) => (Some(rx), Some(guard)),
            None => (None, None),
        };
        let mut buf = vec![0u8; 65535];

        loop {
            tokio::select! {
                result = recive_socket_raw.recv_from(&mut buf) => {
                    // 接收数据包
                    match result {
                        Ok((len, addr)) => {
                            let message = buf[..len].to_vec();
                            if let Err(e) = message_tx.try_send((message, addr)) {
                                tracing::error!("Error sending message to channel: {:?}", e);
                            }
                        }
                        Err(e) => {
                            tracing::error!("Error receiving data: {:?}", e);
                        }
                    }
                },
                ctrl = async {
                    match &mut ctrl_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match ctrl {
                        Some(frame) => {
                            if let Some((message, addr)) =
                                decode_dhcpv6_ctrl_frame(&frame.data, client_port, ifindex)
                                && let Err(e) = message_tx.try_send((message, addr))
                            {
                                tracing::error!("Error sending VLAN DHCPv6 message to channel: {:?}", e);
                            }
                        }
                        None => break,
                    }
                },
                _ = message_tx.closed() => {
                    tracing::error!("message_tx closed");
                    break;
                }
            }
        }

        tracing::info!("DHCP recv client loop down");
    });

    service_status.just_change_status(ServiceStatus::Running);
    tracing::info!("DHCP V6 Client Running");

    // 超时次数
    let mut timeout_times: u64 = 1;
    let mut connect_failure_count: u32 = 0;
    let mut active_send = Some(Instant::now());

    let mut host_routes = WanHostRoutes::new(&route_service, &iface_name, ifindex, mac_addr);
    let mut current_wan_addr: Option<Ipv6Addr> = None;
    let mut status = Ipv6PdState::init_status();
    swap_if_changed(&pd_runtime, pd_runtime_projection(&status, current_wan_addr));
    #[cfg(debug_assertions)]
    let time = tokio::time::Instant::now();

    let stop_token = service_status.stop_token();
    let mut cleaned_up = false;
    ensure_session_linklocal(&iface_name, session_ll);
    loop {
        let status_before = state_label(&status);

        tokio::select! {
            _ = host_routes.wait_for_expiry() => {
                host_routes.expire(Instant::now()).await;
            },
            // 超时激发重发
            _ = async {
                match active_send {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                #[cfg(debug_assertions)]
                {
                    tracing::error!("Timeout active at: {:?}",  time.elapsed());
                }
                tracing::info!(
                    iface = iface_name,
                    %link_id,
                    state = status_before,
                    timeout_times,
                    prefix_remaining_secs = ?active_prefix_remaining(&status).map(|d| d.as_secs_f64()),
                    "DHCPv6 PD timer fired"
                );
                if timeout_times > 4 && matches!(status, Ipv6PdState::Solicit { .. }) {
                    status = Ipv6PdState::init_status();
                    let (next_times, backoff) =
                        reset_exchange_timer(&status, &mut connect_failure_count, &mut active_send);
                    timeout_times = next_times;
                    tracing::warn!(
                        "DHCPv6 solicit timeout exceeded limit, retry in {}s (failure_count={})",
                        backoff.as_secs(),
                        connect_failure_count
                    );
                } else {
                    ensure_session_linklocal(&iface_name, session_ll);
                    let send_outcome = send_current_status_packet(&client_id, &send_socket, &mut status).await;
                    if send_outcome.prefix_expired {
                        clear_active_pd_prefix(
                            link_id,
                            &iface_name,
                            &route_service,
                            chain_dataplane.as_ref(),
                            &prefix_map,
                            &prefix_sender,
                            &mut current_wan_addr,
                            &mut host_routes,
                            &link_state,
                        )
                        .await;
                    }
                    if send_outcome.reset_timeout {
                        timeout_times = 0;
                    }
                    let (next_times, next_timeout) =
                        get_status_timeout_config(&status, timeout_times, &mut active_send);
                    timeout_times = next_times;
                    tracing::debug!(
                        iface = iface_name,
                        %link_id,
                        state = state_label(&status),
                        timeout_times,
                        next_timeout_secs = next_timeout.as_secs_f64(),
                        "DHCPv6 PD next timer armed"
                    );
                    swap_if_changed(&pd_runtime, pd_runtime_projection(&status, current_wan_addr));
                }
            },
            message_result = message_rx.recv() => {
                // 处理接收到的数据包
                match message_result {
                    Some(data) => {
                        let need_reset_time = handle_packet(
                            link_id,
                            chain_id,
                            &iface_name,
                            ifindex,
                            &client_id,
                            &mut status,
                            data,
                            &wan_route_info,
                            &route_service,
                            chain_dataplane.as_ref(),
                            &prefix_map,
                            &mac_addr,
                            shared_wan_iid.as_ref(),
                            &mut current_wan_addr,
                            &mut host_routes,
                            &prefix_sender,
                            expected_pd_len,
                            is_pppoe_session,
                            &link_state,
                        )
                        .await;
                        if need_reset_time {
                            let (next_times, next_timeout) =
                                reset_exchange_timer(&status, &mut connect_failure_count, &mut active_send);
                            timeout_times = next_times;
                            tracing::debug!(
                                iface = iface_name,
                                %link_id,
                                state = state_label(&status),
                                timeout_times,
                                next_timeout_secs = next_timeout.as_secs_f64(),
                                "DHCPv6 PD timer reset after lease message"
                            );
                        }
                        swap_if_changed(&pd_runtime, pd_runtime_projection(&status, current_wan_addr));
                    }
                    // message_rx close
                    None => break
                }
            },
            // 停止信号(进入退出态即触发):先停用租约再发送 Release 后收尾
            () = stop_token.cancelled() => {
                // RFC 8415 §18.2.7: 客户端 MUST 在发起 Release 交换前停止使用所有被释放的租约
                clear_active_pd_prefix(
                    link_id,
                    &iface_name,
                    &route_service,
                    chain_dataplane.as_ref(),
                    &prefix_map,
                    &prefix_sender,
                    &mut current_wan_addr,
                    &mut host_routes,
                    &link_state,
                )
                .await;
                host_routes.clear_on_stop().await;
                cleaned_up = true;
                if let Some((service_id, iapd, server_unicast)) = status.into_release()
                    && let Some(send_msg) = gen_release(&client_id, service_id, iapd)
                {
                    // RFC 8415 §18.2/§21.12: 仅当服务器授权 Server Unicast option 时单播,否则组播
                    send_data(&send_msg, &send_socket, release_target(server_unicast)).await;
                }
                service_status.just_change_status(ServiceStatus::Stop);
                tracing::info!("release send and stop");
                break;
            }
        }

        let status_after = state_label(&status);
        if status_before != status_after {
            tracing::info!(
                iface = iface_name,
                %link_id,
                from = status_before,
                to = status_after,
                prefix_remaining_secs = ?active_prefix_remaining(&status).map(|d| d.as_secs_f64()),
                "DHCPv6 PD state transition"
            );
        }
    }

    if !cleaned_up {
        clear_active_pd_prefix(
            link_id,
            &iface_name,
            &route_service,
            chain_dataplane.as_ref(),
            &prefix_map,
            &prefix_sender,
            &mut current_wan_addr,
            &mut host_routes,
            &link_state,
        )
        .await;
        host_routes.clear_on_stop().await;
    }
    tracing::info!("DHCP V6 Client Stop: {:#?}", service_status);

    if !service_status.is_stop() {
        service_status.just_change_status(if service_status.is_exit() {
            ServiceStatus::Stop
        } else {
            ServiceStatus::Failed
        });
    }
    swap_if_changed(&pd_runtime, WanPdPhase::Stopped);
}

#[allow(clippy::too_many_arguments)]
async fn clear_active_pd_prefix(
    link_id: Uuid,
    iface_name: &str,
    route_service: &IpRouteService,
    chain_dataplane: &WanLinkDataplane,
    prefix_map: &IAPrefixMap,
    prefix_sender: &IAPrefixEventSender,
    current_wan_addr: &mut Option<Ipv6Addr>,
    host_routes: &mut WanHostRoutes<'_>,
    link_state: &WanLinkStateHandle,
) {
    let removed = prefix_map.remove(&link_id);
    if removed.is_some() || current_wan_addr.is_some() {
        tracing::info!(
            iface = iface_name,
            %link_id,
            prefix = ?removed.as_ref().map(|status| (
                status.actual_prefix.prefix_ip,
                status.actual_prefix.prefix_len,
            )),
            wan_addr = ?current_wan_addr,
            "Removing active DHCPv6 PD prefix and WAN address"
        );
    }
    if let Some(status) = removed.as_ref() {
        remove_ip_route(&status.actual_prefix, iface_name);
    }

    route_service.remove_ipv6_link_route(link_id).await;
    chain_dataplane.unbind_wan_ipv6();
    // Forget the confirmation so a re-acquisition of the same prefix probes again.
    chain_dataplane.clear_gateway_ns();
    link_state.clear_v6_prefix();
    if let Some(wan_addr) = current_wan_addr.take() {
        remove_wan_address(host_routes, wan_addr, iface_name).await;
    }

    if removed.is_some() {
        let _ = prefix_sender.send(IAPrefixEvent::Expired { link_id }).await;
    }
}

async fn remove_wan_address(
    host_routes: &mut WanHostRoutes<'_>,
    wan_addr: Ipv6Addr,
    iface_name: &str,
) {
    del_iface_ip(wan_addr, 128, iface_name);
    host_routes.remove(wan_addr).await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SendStatusOutcome {
    reset_timeout: bool,
    prefix_expired: bool,
}

impl SendStatusOutcome {
    const NO_CHANGE: Self = Self { reset_timeout: false, prefix_expired: false };
    const RESET_TIMEOUT: Self = Self { reset_timeout: true, prefix_expired: false };
    const PREFIX_EXPIRED: Self = Self { reset_timeout: true, prefix_expired: true };
}

// A malformed IA Prefix cannot grant or withdraw a lease (RFC 9915 §21.22).
fn checked_prefixes(iapd: &v6::IAPD) -> impl Iterator<Item = &v6::IAPrefix> {
    iapd.opts.iter().filter_map(|opt| match opt {
        DhcpOption::IAPrefix(p)
            if p.prefix_len <= 128 && p.preferred_lifetime <= p.valid_lifetime =>
        {
            Some(p)
        }
        _ => None,
    })
}

fn valid_prefixes(iapd: &v6::IAPD) -> impl Iterator<Item = &v6::IAPrefix> {
    checked_prefixes(iapd).filter(|p| p.valid_lifetime > 0)
}

// Landscape publishes one prefix per WAN. Prefer a still-preferred prefix over
// a deprecated one, breaking ties by shorter length then lower address.
fn active_prefix(iapd: &v6::IAPD) -> Option<&v6::IAPrefix> {
    valid_prefixes(iapd).max_by_key(|p| {
        (p.preferred_lifetime, p.valid_lifetime, Reverse(p.prefix_len), Reverse(p.prefix_ip))
    })
}

fn lease_projection(iapd: &v6::IAPD, wan_addr: Option<Ipv6Addr>) -> Option<PdLease> {
    let p = active_prefix(iapd)?;
    Some(PdLease {
        prefix_ip: p.prefix_ip,
        prefix_len: p.prefix_len,
        valid_secs: p.valid_lifetime,
        preferred_secs: p.preferred_lifetime,
        wan_ip: wan_addr,
    })
}

fn pd_runtime_projection(status: &Ipv6PdState, wan_addr: Option<Ipv6Addr>) -> WanPdPhase {
    match status {
        Ipv6PdState::Solicit { .. } | Ipv6PdState::Confirm => WanPdPhase::Soliciting,
        Ipv6PdState::Request { origin: RequestOrigin::Advertise, .. } => WanPdPhase::Requesting,
        Ipv6PdState::Bound { iapd, .. } => {
            lease_projection(iapd, wan_addr).map_or(WanPdPhase::Soliciting, WanPdPhase::Bound)
        }
        Ipv6PdState::Renew { iapd, .. }
        | Ipv6PdState::WaitToRebind { iapd, .. }
        | Ipv6PdState::Request { iapd, origin: RequestOrigin::Renew(_), .. } => {
            lease_projection(iapd, wan_addr).map_or(WanPdPhase::Soliciting, WanPdPhase::Renewing)
        }
        Ipv6PdState::Rebind { iapd, .. }
        | Ipv6PdState::Request { iapd, origin: RequestOrigin::Rebind(_), .. } => {
            lease_projection(iapd, wan_addr).map_or(WanPdPhase::Soliciting, WanPdPhase::Rebinding)
        }
        Ipv6PdState::Release { .. } | Ipv6PdState::Decline | Ipv6PdState::Stop => {
            WanPdPhase::Stopped
        }
    }
}

fn active_prefix_lease(status: &Ipv6PdState) -> Option<(&v6::IAPD, &Instant)> {
    match status {
        Ipv6PdState::Request {
            iapd,
            origin: RequestOrigin::Renew(bound_time) | RequestOrigin::Rebind(bound_time),
            ..
        }
        | Ipv6PdState::Bound { iapd, bound_time, .. }
        | Ipv6PdState::Renew { iapd, bound_time, .. }
        | Ipv6PdState::WaitToRebind { iapd, bound_time, .. }
        | Ipv6PdState::Rebind { iapd, bound_time, .. } => Some((iapd, bound_time)),
        _ => None,
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct LeaseRemaining {
    t1: Duration,
    t2: Duration,
    valid: Duration,
}

impl LeaseRemaining {
    // T2 is already capped by the valid lifetime. Only exchanges started
    // during Rebind may continue beyond T2.
    fn exchange_remaining(self, status: &Ipv6PdState) -> Duration {
        match status {
            Ipv6PdState::Rebind { .. }
            | Ipv6PdState::Request { origin: RequestOrigin::Rebind(_), .. } => self.valid,
            _ => self.t2,
        }
    }
}

fn lease_remaining(status: &Ipv6PdState, now: Instant) -> Option<LeaseRemaining> {
    let (iapd, bound_time) = active_prefix_lease(status)?;
    let Some(prefix) = active_prefix(iapd) else {
        return Some(LeaseRemaining::default());
    };
    // RFC 8415 §§14.2, 21.21: a zero timer is the client's choice. A
    // deprecated but still valid prefix has no preferred time left to scale.
    let valid = prefix.valid_lifetime;
    let base = match prefix.preferred_lifetime {
        0 => valid,
        preferred => preferred,
    };
    let (default_t1, default_t2) = if base == u32::MAX {
        (u32::MAX, u32::MAX)
    } else {
        ((base / 2).max(1), ((u64::from(base) * 4 / 5) as u32).max(1))
    };
    let t2 = if iapd.t2 == 0 {
        if iapd.t1 < default_t2 {
            default_t2
        } else if iapd.t1 < base {
            iapd.t1.saturating_add(((base - iapd.t1) / 2).max(1))
        } else if iapd.t1 < valid {
            iapd.t1.saturating_add(((valid - iapd.t1) / 2).max(1))
        } else {
            valid
        }
    } else {
        iapd.t2
    }
    .min(valid);
    let t1 = if iapd.t1 == 0 { default_t1 } else { iapd.t1 }.min(t2);
    let elapsed = now.saturating_duration_since(*bound_time);
    let remaining = |seconds| match seconds {
        u32::MAX => Duration::MAX,
        _ => Duration::from_secs(u64::from(seconds)).saturating_sub(elapsed),
    };
    Some(LeaseRemaining {
        t1: remaining(t1),
        t2: remaining(t2),
        valid: remaining(valid),
    })
}

fn active_prefix_remaining(status: &Ipv6PdState) -> Option<Duration> {
    lease_remaining(status, Instant::now()).map(|lease| lease.valid)
}

fn prefix_remaining_by_wall_clock(prefix: &LDIAPrefix) -> Duration {
    let elapsed = (get_f64_timestamp() - prefix.last_update_time).max(0.0);
    Duration::from_secs(prefix.valid_lifetime as u64)
        .saturating_sub(Duration::from_secs_f64(elapsed))
}

fn retirement_grace(remaining: Duration) -> Duration {
    remaining.min(PD_PREFIX_RETIRE_GRACE)
}

/// The old `/128` only needs a deprecation hint. Its `valid_lft` is set to the
/// grace period, so the kernel removes the address on its own when it expires.
fn plan_wan_addr_deprecation(
    previous_wan_addr: Option<Ipv6Addr>,
    new_wan_addr: Option<Ipv6Addr>,
    previous_remaining: Duration,
) -> Option<(Ipv6Addr, Duration)> {
    let old_addr = previous_wan_addr?;
    if new_wan_addr == Some(old_addr) {
        return None;
    }

    let grace = retirement_grace(previous_remaining);
    if grace.is_zero() {
        return None;
    }

    Some((old_addr, grace))
}

fn deprecate_previous_pd_address(
    host_routes: &mut WanHostRoutes<'_>,
    previous_wan_addr: Option<Ipv6Addr>,
    new_wan_addr: Option<Ipv6Addr>,
    previous_remaining: Duration,
    iface_name: &str,
) {
    let Some((wan_addr, grace)) =
        plan_wan_addr_deprecation(previous_wan_addr, new_wan_addr, previous_remaining)
    else {
        return;
    };
    let valid_lifetime = grace.as_secs().clamp(1, u32::MAX as u64) as u32;
    if !deprecate_iface_ip(wan_addr, 128, iface_name, valid_lifetime) {
        return;
    }
    host_routes
        .deprecate_until(wan_addr, Instant::now() + Duration::from_secs(valid_lifetime.into()));
    tracing::info!(
        iface = iface_name,
        %wan_addr,
        valid_lifetime,
        "Deprecated previous DHCPv6 PD WAN address; the kernel removes it when valid_lft expires"
    );
}

// Request and Renew identify the chosen server. Rebind goes to any server.
fn lease_message(status: &Ipv6PdState, client_id: &[u8]) -> Option<Message> {
    let (kind, iapd, server_id, started) = match status {
        Ipv6PdState::Request { service_id, iapd, .. } => {
            (Dhcpv6MessageType::Request, iapd, Some(service_id), None)
        }
        Ipv6PdState::Renew { service_id, iapd, renew_time, .. } => {
            (Dhcpv6MessageType::Renew, iapd, Some(service_id), Some(renew_time))
        }
        Ipv6PdState::Rebind { iapd, rebind_time, .. } => {
            (Dhcpv6MessageType::Rebind, iapd, None, Some(rebind_time))
        }
        _ => return None,
    };
    let mut opts = DhcpOptions::new();
    if let Some(prefix) = active_prefix(iapd) {
        opts.insert(DhcpOption::IAPrefix(prefix.clone()));
    }
    let mut msg = Message::new(kind);
    msg.set_xid_num(status.get_xid());
    msg.opts_mut().insert(DhcpOption::IAPD(v6::IAPD { id: iapd.id, t1: 0, t2: 0, opts }));
    msg.opts_mut().insert(DhcpOption::ClientId(client_id.to_vec()));
    if let Some(server_id) = server_id {
        msg.opts_mut().insert(DhcpOption::ServerId(server_id.clone()));
    }
    if let Some(started) = started {
        let elapsed = (started.elapsed().as_millis() / 10).min(u128::from(u16::MAX));
        msg.opts_mut().insert(DhcpOption::ElapsedTime(elapsed as u16));
    }
    Some(msg)
}

/// Send the packet for the current state and report state-machine side effects.
async fn send_current_status_packet(
    my_client_id: &[u8],
    send_socket: &UdpSocket,
    current_status: &mut Ipv6PdState,
) -> SendStatusOutcome {
    let (msg, outcome) = prepare_status_packet(my_client_id, current_status);
    if let Some(msg) = msg {
        tracing::debug!(
            xid = msg.xid_num(),
            message_type = ?msg.msg_type(),
            "Sending DHCPv6 PD message"
        );
        send_data(&msg, send_socket, None).await;
    }
    outcome
}

fn prepare_status_packet(
    my_client_id: &[u8],
    current_status: &mut Ipv6PdState,
) -> (Option<Message>, SendStatusOutcome) {
    let now = Instant::now();
    let remaining = lease_remaining(current_status, now);
    if remaining.is_some_and(|lease| lease.valid.is_zero()) {
        tracing::warn!(
            state = state_label(current_status),
            "DHCPv6 PD prefix valid lifetime expired; restarting solicitation"
        );
        *current_status = Ipv6PdState::init_status();
        return (None, SendStatusOutcome::PREFIX_EXPIRED);
    }

    // Check the deadline and attempt budget before constructing another packet.
    let exhausted = matches!(current_status, Ipv6PdState::Request { send_times, .. }
        if *send_times >= MAX_REQUEST_ATTEMPTS);
    let rebind = remaining.is_some_and(|lease| {
        lease.exchange_remaining(current_status).is_zero() || (exhausted && lease.t2.is_zero())
    });
    match current_status {
        Ipv6PdState::Request {
            service_id,
            iapd,
            server_unicast,
            origin: RequestOrigin::Renew(bound_time) | RequestOrigin::Rebind(bound_time),
            ..
        }
        | Ipv6PdState::Bound { service_id, iapd, server_unicast, bound_time, .. }
        | Ipv6PdState::Renew { service_id, iapd, server_unicast, bound_time, .. }
        | Ipv6PdState::WaitToRebind { service_id, iapd, server_unicast, bound_time, .. }
            if rebind =>
        {
            *current_status = Ipv6PdState::Rebind {
                xid: get_new_ipv6_xid(),
                service_id: service_id.clone(),
                rebind_time: now,
                bound_time: *bound_time,
                iapd: iapd.clone(),
                server_unicast: *server_unicast,
            };
            return (None, SendStatusOutcome::RESET_TIMEOUT);
        }
        Ipv6PdState::Request { origin: RequestOrigin::Advertise, .. } if exhausted => {
            tracing::warn!("DHCPv6 PD Request attempts exhausted; restarting solicitation");
            *current_status = Ipv6PdState::init_status();
            return (None, SendStatusOutcome::RESET_TIMEOUT);
        }
        Ipv6PdState::Request { .. } if exhausted => {
            // Leave the final Request xid valid until T2.
            return (None, SendStatusOutcome::NO_CHANGE);
        }
        Ipv6PdState::Bound { .. } if remaining.is_some_and(|lease| !lease.t1.is_zero()) => {
            return (None, SendStatusOutcome::NO_CHANGE);
        }
        Ipv6PdState::Bound { service_id, iapd, server_unicast, bound_time, .. } => {
            *current_status = Ipv6PdState::Renew {
                xid: get_new_ipv6_xid(),
                service_id: service_id.clone(),
                renew_time: now,
                bound_time: *bound_time,
                iapd: iapd.clone(),
                server_unicast: *server_unicast,
            };
            return (None, SendStatusOutcome::RESET_TIMEOUT);
        }
        Ipv6PdState::Solicit { xid } => {
            let mut msg = Message::new(Dhcpv6MessageType::Solicit);
            msg.set_opts(get_solicit_options());
            msg.set_xid_num(*xid);
            msg.opts_mut().insert(DhcpOption::ClientId(my_client_id.to_vec()));

            return (Some(msg), SendStatusOutcome::NO_CHANGE);
        }
        _ => {}
    }

    let msg = lease_message(current_status, my_client_id);
    match current_status {
        Ipv6PdState::Request { send_times, .. } => {
            *send_times += 1;
        }
        // Keep the last Renew xid valid while waiting for T2 when not even
        // the minimum retry interval fits. Longer retries are capped below.
        Ipv6PdState::Renew {
            xid, service_id, iapd, server_unicast, bound_time, ..
        } if remaining
            .is_some_and(|lease| lease.t2 <= Duration::from_secs(IPV6_TIMEOUT_RENEW_DURACTION)) =>
        {
            *current_status = Ipv6PdState::WaitToRebind {
                xid: *xid,
                service_id: service_id.clone(),
                bound_time: *bound_time,
                iapd: iapd.clone(),
                server_unicast: *server_unicast,
            };
            return (msg, SendStatusOutcome::RESET_TIMEOUT);
        }
        _ => {}
    }
    (msg, SendStatusOutcome::NO_CHANGE)
}

async fn send_data(msg: &v6::Message, send_socket: &UdpSocket, target_sock: Option<SocketAddr>) {
    let target_sock = if let Some(target_sock) = target_sock {
        target_sock
    } else {
        SocketAddr::new(IpAddr::V6(DHCPV6_MULTICAST), LANDSCAPE_DEFAULE_DHCP_V6_SERVER_PORT)
    };
    let mut buf = Vec::new();
    let mut e = Encoder::new(&mut buf);
    if let Err(e) = msg.encode(&mut e) {
        tracing::error!("msg encode error: {e:?}");
        return;
    }
    match send_socket.send_to(&buf, &target_sock).await {
        Ok(len) => {
            tracing::debug!("send dhcpv6 fram: {msg:?},  len: {len:?}");
        }
        Err(e) => {
            tracing::error!("target sock addr: {target_sock:?}, error: {:?}", e);
        }
    }
}

fn get_status_timeout_config(
    current_status: &Ipv6PdState,
    prev_timeout_times: u64,
    deadline: &mut Option<Instant>,
) -> (u64, Duration) {
    // Sample the clock once, so even time spent arming the timer cannot move
    // T1, T2 or expiry past the deadline measured from receipt of the Reply.
    let now = Instant::now();
    let retry =
        Duration::from_secs(IPV6_TIMEOUT_DEFAULT_DURACTION.saturating_mul(prev_timeout_times));
    let timeout = match (current_status, lease_remaining(current_status, now)) {
        (Ipv6PdState::Bound { .. }, Some(lease)) => lease.t1,
        (Ipv6PdState::WaitToRebind { .. }, Some(lease)) => lease.t2,
        (Ipv6PdState::Request { origin: RequestOrigin::Renew(_), send_times, .. }, Some(lease))
            if *send_times >= MAX_REQUEST_ATTEMPTS =>
        {
            lease.t2
        }
        (_, Some(lease)) => retry.min(lease.exchange_remaining(current_status)),
        _ => retry,
    };
    // RFC 8415 §7.7: an infinite T1 leaves the lease bound without a timer.
    *deadline = now.checked_add(timeout);
    (prev_timeout_times.saturating_add(1), timeout)
}

// A failed exchange must not immediately solicit again. An Advertise can
// trigger a Request, but only a successful binding resets the failure count.
fn reset_exchange_timer(
    status: &Ipv6PdState,
    failures: &mut u32,
    deadline: &mut Option<Instant>,
) -> (u64, Duration) {
    if matches!(status, Ipv6PdState::Solicit { .. }) {
        *failures = failures.saturating_add(1);
        let delay = Duration::from_secs(calc_connect_retry_backoff_secs(*failures));
        *deadline = Some(Instant::now() + delay);
        return (1, delay);
    }
    if matches!(status, Ipv6PdState::Bound { .. }) {
        *failures = 0;
    }
    get_status_timeout_config(status, 0, deadline)
}

#[derive(Debug, PartialEq, Eq)]
enum PrefixRetirement {
    Remove,
    Deprecate(Duration),
}

// Only a matching IA Prefix updates the old lifetime. An omitted
// prefix retains its original expiry (RFC 9915 §18.2.10.1).
fn plan_prefix_retirement(
    status: &Ipv6PdState,
    reply: &v6::IAPD,
    remaining: Duration,
) -> Option<PrefixRetirement> {
    let (pd, _) = active_prefix_lease(status)?;
    let old = active_prefix(pd)?;
    let updated_valid = checked_prefixes(reply)
        .filter(|p| p.prefix_ip == old.prefix_ip && p.prefix_len == old.prefix_len)
        .map(|p| p.valid_lifetime)
        .min();
    Some(match updated_valid {
        Some(0) => PrefixRetirement::Remove,
        Some(secs) => PrefixRetirement::Deprecate(Duration::from_secs(secs.into())),
        None => PrefixRetirement::Deprecate(remaining),
    })
}

enum PdUpdate {
    Request,
    Bound { prefix: LDIAPrefix, retirement: Option<PrefixRetirement> },
    Expired,
    Retry,
}

fn status_code(opts: &DhcpOptions) -> Option<v6::Status> {
    match opts.get_all(OptionCode::StatusCode) {
        None => Some(v6::Status::Success),
        Some([DhcpOption::StatusCode(code)]) => Some(code.status),
        _ => None,
    }
}

// Validate the whole exchange before changing either the lease or its server.
// None leaves both the state and the running retransmission timer untouched.
fn apply_pd_message(
    status: &mut Ipv6PdState,
    my_client_id: &[u8],
    msg: &Message,
    msg_addr: SocketAddr,
) -> Option<PdUpdate> {
    if !status.can_handle_message(&msg.msg_type()) {
        tracing::debug!(
            state = state_label(status),
            message_type = ?msg.msg_type(),
            from = %msg_addr,
            "Ignoring DHCPv6 PD message not valid for current state"
        );
        return None;
    }
    if msg.xid_num() != status.get_xid() {
        tracing::debug!(
            state = state_label(status),
            expected_xid = status.get_xid(),
            received_xid = msg.xid_num(),
            from = %msg_addr,
            "Ignoring DHCPv6 PD message with unmatched xid"
        );
        return None;
    }
    let Some([DhcpOption::ClientId(client_id)]) = msg.opts().get_all(OptionCode::ClientId) else {
        tracing::debug!(
            state = state_label(status),
            from = %msg_addr,
            "Ignoring DHCPv6 PD message without a single ClientId"
        );
        return None;
    };
    if my_client_id != client_id {
        tracing::debug!(
            state = state_label(status),
            from = %msg_addr,
            "Ignoring DHCPv6 PD message for another client"
        );
        return None;
    }
    let Some([DhcpOption::ServerId(service_id)]) = msg.opts().get_all(OptionCode::ServerId) else {
        tracing::warn!(
            state = state_label(status),
            from = %msg_addr,
            "Ignoring DHCPv6 PD message without a single ServerId"
        );
        return None;
    };
    if !status.check_service_id(msg) {
        tracing::warn!(
            state = state_label(status),
            from = %msg_addr,
            server_id = ?service_id,
            "Ignoring DHCPv6 PD message with empty or unexpected ServerId"
        );
        return None;
    }
    match status_code(msg.opts()) {
        Some(v6::Status::Success) => {}
        other => {
            tracing::warn!(
                state = state_label(status),
                from = %msg_addr,
                status_code = ?other,
                "Ignoring DHCPv6 PD message with non-success top-level StatusCode"
            );
            return None;
        }
    }
    // The socket and timer can become ready in the same select! iteration.
    // A late Reply cannot extend an exchange whose deadline has passed.
    let now = Instant::now();
    let remaining = lease_remaining(status, now);
    if remaining.is_some_and(|lease| lease.exchange_remaining(status).is_zero()) {
        tracing::debug!(
            state = state_label(status),
            from = %msg_addr,
            "Ignoring late DHCPv6 PD message after exchange deadline"
        );
        return None;
    }
    let expected_id = match status {
        Ipv6PdState::Solicit { .. } => None,
        Ipv6PdState::Request { iapd, .. }
        | Ipv6PdState::Renew { iapd, .. }
        | Ipv6PdState::WaitToRebind { iapd, .. }
        | Ipv6PdState::Rebind { iapd, .. } => Some(iapd.id),
        _ => return None,
    };
    // Discard reversed timers. During Solicit, skip offers without a usable
    // prefix and leave the retransmission timer running (RFC 9915 §18.2.9).
    let Some(iapd) = msg.opts().iter().find_map(|opt| match opt {
        DhcpOption::IAPD(pd)
            if (pd.t2 == 0 || pd.t1 <= pd.t2)
                && expected_id.map_or_else(|| active_prefix(pd).is_some(), |id| id == pd.id) =>
        {
            Some(pd)
        }
        _ => None,
    }) else {
        tracing::warn!(
            state = state_label(status),
            from = %msg_addr,
            ?expected_id,
            "Ignoring DHCPv6 PD message without a matching valid IA_PD"
        );
        return None;
    };
    let server_unicast = extract_server_unicast(msg);
    let ia_status = status_code(&iapd.opts);
    let request = match (ia_status, &*status) {
        (Some(v6::Status::Success), Ipv6PdState::Solicit { .. }) => {
            Some((iapd, RequestOrigin::Advertise))
        }
        (Some(v6::Status::Success), _) => None,
        (
            Some(v6::Status::NoPrefixAvail),
            Ipv6PdState::Request { origin: RequestOrigin::Advertise, .. },
        ) => {
            tracing::warn!(
                state = state_label(status),
                from = %msg_addr,
                ia_id = iapd.id,
                "DHCPv6 PD Request rejected with NoPrefixAvail; backing off to Solicit"
            );
            *status = Ipv6PdState::init_status();
            return Some(PdUpdate::Retry);
        }
        // NoBinding can arrive with an empty IA_PD. Request our existing
        // prefix from the responding server, including after a Rebind.
        (
            Some(v6::Status::NoBinding),
            Ipv6PdState::Renew { iapd, bound_time, .. }
            | Ipv6PdState::WaitToRebind { iapd, bound_time, .. },
        ) => {
            tracing::warn!(
                state = state_label(status),
                from = %msg_addr,
                ia_id = iapd.id,
                "DHCPv6 PD server returned NoBinding during Renew; sending recovery Request"
            );
            Some((iapd, RequestOrigin::Renew(*bound_time)))
        }
        (Some(v6::Status::NoBinding), Ipv6PdState::Rebind { iapd, bound_time, .. }) => {
            tracing::warn!(
                state = state_label(status),
                from = %msg_addr,
                ia_id = iapd.id,
                "DHCPv6 PD server returned NoBinding during Rebind; sending recovery Request"
            );
            Some((iapd, RequestOrigin::Rebind(*bound_time)))
        }
        _ => {
            tracing::warn!(
                state = state_label(status),
                from = %msg_addr,
                ia_id = iapd.id,
                status_code = ?ia_status,
                "Ignoring DHCPv6 PD IA_PD with error StatusCode"
            );
            return None;
        }
    };
    if let Some((iapd, origin)) = request {
        *status = Ipv6PdState::Request {
            xid: get_new_ipv6_xid(),
            service_id: service_id.clone(),
            iapd: iapd.clone(),
            service_sock: msg_addr,
            server_unicast,
            send_times: 0,
            origin,
        };
        return Some(PdUpdate::Request);
    }

    let retirement = remaining.and_then(|lease| plan_prefix_retirement(status, iapd, lease.valid));
    let Some(prefix) = active_prefix(iapd) else {
        let update = match retirement {
            Some(PrefixRetirement::Remove) => {
                tracing::warn!(
                    state = state_label(status),
                    from = %msg_addr,
                    ia_id = iapd.id,
                    "DHCPv6 PD server withdrew active prefix (valid_lifetime=0)"
                );
                PdUpdate::Expired
            }
            Some(PrefixRetirement::Deprecate(_)) => {
                tracing::warn!(
                    state = state_label(status),
                    from = %msg_addr,
                    ia_id = iapd.id,
                    "Ignoring DHCPv6 PD Reply without active prefix or matching withdrawal"
                );
                return None;
            }
            None => {
                tracing::warn!(
                    state = state_label(status),
                    from = %msg_addr,
                    ia_id = iapd.id,
                    "DHCPv6 PD Request Reply contained no usable prefix; backing off to Solicit"
                );
                PdUpdate::Retry
            }
        };
        *status = Ipv6PdState::init_status();
        return Some(update);
    };

    // A Rebind Reply can transfer the lease to another server (§18.2.5).
    // Take both its DUID and its own unicast authorization from this Reply.
    *status = Ipv6PdState::Bound {
        xid: get_new_ipv6_xid(),
        service_id: service_id.clone(),
        iapd: iapd.clone(),
        server_unicast,
        bound_time: now,
    };
    Some(PdUpdate::Bound {
        prefix: LDIAPrefix {
            preferred_lifetime: prefix.preferred_lifetime,
            valid_lifetime: prefix.valid_lifetime,
            prefix_len: prefix.prefix_len,
            prefix_ip: prefix.prefix_ip,
            last_update_time: get_f64_timestamp(),
        },
        retirement,
    })
}

/// 处理接收到的报文，根据当前状态决定如何处理
/// 返回值为是否要进行检查刷新超时时间
#[allow(clippy::too_many_arguments)]
async fn handle_packet(
    link_id: Uuid,
    chain_id: u16,
    iface_name: &str,
    ifindex: u32,
    my_client_id: &[u8],
    current_status: &mut Ipv6PdState,
    (msg, msg_addr): (Vec<u8>, SocketAddr),
    wan_route_info: &RouteTargetInfo,
    route_service: &IpRouteService,
    chain_dataplane: &WanLinkDataplane,
    prefix_map: &IAPrefixMap,
    mac_addr: &Option<MacAddr>,
    shared_wan_iid: &u64,
    current_wan_addr: &mut Option<Ipv6Addr>,
    host_routes: &mut WanHostRoutes<'_>,
    prefix_sender: &IAPrefixEventSender,
    expected_pd_len: u8,
    is_pppoe_session: bool,
    link_state: &WanLinkStateHandle,
) -> bool {
    let IpAddr::V6(ipv6addr) = msg_addr.ip() else {
        tracing::error!("unexpected IPV4 packet");
        return false;
    };
    let new_v6_msg = Message::decode(&mut Decoder::new(&msg));
    let new_v6_msg = match new_v6_msg {
        Ok(msg) => msg,
        Err(e) => {
            tracing::error!("decode msg error: {e:?}");
            return false;
        }
    };
    tracing::debug!(
        iface = iface_name,
        %link_id,
        state = state_label(current_status),
        message_type = ?new_v6_msg.msg_type(),
        xid = new_v6_msg.xid_num(),
        from = %msg_addr,
        "DHCPv6 PD message received"
    );

    let previous_state = state_label(current_status);
    let (ia_prefix, retirement) =
        match apply_pd_message(current_status, my_client_id, &new_v6_msg, msg_addr) {
            None => return false,
            Some(PdUpdate::Request | PdUpdate::Retry) => return true,
            Some(PdUpdate::Expired) => {
                clear_active_pd_prefix(
                    link_id,
                    iface_name,
                    route_service,
                    chain_dataplane,
                    prefix_map,
                    prefix_sender,
                    current_wan_addr,
                    host_routes,
                    link_state,
                )
                .await;
                return true;
            }
            Some(PdUpdate::Bound { prefix, retirement }) => (prefix, retirement),
        };
    let previous_prefix = prefix_map.load_actual(&link_id);
    let previous_wan_addr = *current_wan_addr;
    let retirement = retirement.or_else(|| {
        previous_prefix
            .as_ref()
            .map(|old| PrefixRetirement::Deprecate(prefix_remaining_by_wall_clock(old)))
    });
    let remaining = lease_remaining(current_status, Instant::now());
    let wan_addr = derive_wan_pd_addr(&ia_prefix, *shared_wan_iid);
    let same_prefix = previous_prefix.as_ref().is_some_and(|old| {
        old.prefix_ip == ia_prefix.prefix_ip && old.prefix_len == ia_prefix.prefix_len
    });
    let same_addr = previous_wan_addr == wan_addr;
    let action = if previous_prefix.is_none() && previous_wan_addr.is_none() {
        "acquire"
    } else if same_prefix && same_addr {
        "refresh"
    } else {
        "replace"
    };
    tracing::info!(
        iface = iface_name,
        %link_id,
        from = previous_state,
        action,
        old_prefix = ?previous_prefix
            .as_ref()
            .map(|p| (p.prefix_ip, p.prefix_len)),
        new_prefix = %ia_prefix.prefix_ip,
        new_prefix_len = ia_prefix.prefix_len,
        old_wan_addr = ?previous_wan_addr,
        new_wan_addr = ?wan_addr,
        ?retirement,
        preferred_lifetime = ia_prefix.preferred_lifetime,
        valid_lifetime = ia_prefix.valid_lifetime,
        t1 = ?remaining.map(|lease| lease.t1),
        t2 = ?remaining.map(|lease| lease.t2),
        gateway = %ipv6addr,
        "Applying DHCPv6 PD lease"
    );

    // Install the new lease first, then retire the old
    // prefix. This avoids deleting the only usable address
    // before the replacement is ready.
    let mut info = wan_route_info.clone();
    if let Some(wan_addr) = wan_addr {
        host_routes.install(wan_addr, ia_prefix.valid_lifetime, ia_prefix.preferred_lifetime).await;
        info.iface_ip = IpAddr::V6(wan_addr);
    }
    info.gateway_ip = IpAddr::V6(ipv6addr);
    replace_ip_route(
        &ia_prefix,
        ipv6addr,
        iface_name,
        ifindex,
        mac_addr,
        is_pppoe_session,
        chain_dataplane,
    );
    route_service.insert_ipv6_link_route(link_id, WanRouteTarget::link(chain_id, info)).await;
    let wan_v6_prefix = WanIpv6Prefix {
        prefix_ip: ia_prefix.prefix_ip,
        prefix_len: ia_prefix.prefix_len,
    };
    prefix_map.store(link_id, ia_prefix, expected_pd_len);
    // Publish the bound prefix and derived WAN /128 so
    // the nat6 section can start; unchanged renewals
    // deduplicate.
    link_state.set_v6_prefix(wan_v6_prefix, wan_addr);
    *current_wan_addr = wan_addr;
    match retirement {
        Some(PrefixRetirement::Remove) => {
            // Different prefix lengths can still produce the same WAN /128,
            // which the replacement now owns.
            if !same_prefix && let Some(old) = previous_prefix {
                remove_ip_route(&old, iface_name);
            }
            if !same_addr && let Some(old) = previous_wan_addr {
                remove_wan_address(host_routes, old, iface_name).await;
            }
        }
        Some(PrefixRetirement::Deprecate(remaining)) => deprecate_previous_pd_address(
            host_routes,
            previous_wan_addr,
            wan_addr,
            remaining,
            iface_name,
        ),
        None => {}
    }
    let _ = prefix_sender.send(IAPrefixEvent::Updated { link_id }).await;
    tracing::info!(
        iface = iface_name,
        %link_id,
        wan_addr = ?wan_addr,
        action,
        "DHCPv6 PD address and route update sequence completed"
    );
    tracing::debug!("current status move to: {:#?}", current_status);
    true
}

fn replace_ip_route(
    iapd: &landscape_common::domain::wan::ipv6_pd::LDIAPrefix,
    route_ip: Ipv6Addr,
    iface_name: &str,
    ifindex: u32,
    mac: &Option<MacAddr>,
    is_pppoe: bool,
    chain_dataplane: &WanLinkDataplane,
) {
    let result = std::process::Command::new("ip")
        .args([
            "-6",
            "route",
            "replace",
            "default",
            "from",
            &format!("{}/{}", iapd.prefix_ip, iapd.prefix_len),
            "via",
            &format!("{}", route_ip),
            "dev",
            iface_name,
            "expires",
            &format!("{}", iapd.valid_lifetime),
        ])
        .output();

    if is_pppoe {
        chain_dataplane.bind_pppoe_ipv6(
            ifindex,
            iapd.prefix_ip,
            Some(route_ip),
            iapd.prefix_len,
            *mac,
        );
    } else {
        chain_dataplane.bind_wan_ipv6(
            ifindex,
            iapd.prefix_ip,
            Some(route_ip),
            iapd.prefix_len,
            *mac,
        );
    }
    match result {
        Ok(output) if output.status.success() => {
            tracing::info!(
                iface = iface_name,
                prefix = %format!("{}/{}", iapd.prefix_ip, iapd.prefix_len),
                gateway = %route_ip,
                expires = iapd.valid_lifetime,
                "Replaced DHCPv6 PD source route"
            );
        }
        Ok(output) => {
            tracing::error!(
                iface = iface_name,
                prefix = %format!("{}/{}", iapd.prefix_ip, iapd.prefix_len),
                gateway = %route_ip,
                status = ?output.status,
                stderr = %String::from_utf8_lossy(&output.stderr),
                "failed to replace DHCPv6 PD source route"
            );
        }
        Err(e) => tracing::error!(iface = iface_name, "{e:?}"),
    }
}

fn remove_ip_route(iapd: &LDIAPrefix, iface_name: &str) {
    let result = std::process::Command::new("ip")
        .args([
            "-6",
            "route",
            "del",
            "default",
            "from",
            &format!("{}/{}", iapd.prefix_ip, iapd.prefix_len),
            "dev",
            iface_name,
        ])
        .output();

    match result {
        Ok(output) if output.status.success() => {
            tracing::info!(
                iface = iface_name,
                prefix = %format!("{}/{}", iapd.prefix_ip, iapd.prefix_len),
                "Removed DHCPv6 PD source route"
            );
        }
        Ok(output) => {
            tracing::warn!(
                iface = iface_name,
                prefix = %format!("{}/{}", iapd.prefix_ip, iapd.prefix_len),
                status = ?output.status,
                stderr = %String::from_utf8_lossy(&output.stderr),
                "failed to remove DHCPv6 PD source route"
            );
        }
        Err(err) => {
            tracing::error!(?err, "failed to remove expired IPv6 PD source route");
        }
    }
}

fn derive_wan_pd_addr(
    ia_prefix: &landscape_common::domain::wan::ipv6_pd::LDIAPrefix,
    shared_wan_iid: u64,
) -> Option<Ipv6Addr> {
    let wan_prefix = match ia_prefix.prefix_len {
        0..=63 => checked_allocate_subnet(ia_prefix.prefix_ip, ia_prefix.prefix_len, 64, 0)?.0,
        64 => ia_prefix.prefix_ip,
        _ => return None,
    };

    let prefix_bits = u128::from(wan_prefix) & (!0u128 << 64);
    Some(Ipv6Addr::from(prefix_bits | shared_wan_iid as u128))
}

/// Decode a raw Ethernet frame (with 0, 1, or 2 inline VLAN tags) received via
/// `WanCtrlHub` into a DHCPv6 UDP payload and source `SocketAddrV6`.
fn decode_dhcpv6_ctrl_frame(
    frame: &[u8],
    client_port: u16,
    ifindex: u32,
) -> Option<(Vec<u8>, SocketAddr)> {
    let headers = etherparse::PacketHeaders::from_ethernet_slice(frame).ok()?;
    let etherparse::NetHeaders::Ipv6(ip6, _) = headers.net? else {
        return None;
    };
    let etherparse::TransportHeader::Udp(udp) = headers.transport? else {
        return None;
    };
    if udp.destination_port != client_port {
        return None;
    }
    let src_ip = Ipv6Addr::from(ip6.source);
    let scope_id = if src_ip.is_unicast_link_local() { ifindex } else { 0 };
    let src_addr =
        SocketAddr::V6(std::net::SocketAddrV6::new(src_ip, udp.source_port, 0, scope_id));
    Some((headers.payload.slice().to_vec(), src_addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(address: &str, prefix_len: u8) -> LDIAPrefix {
        LDIAPrefix {
            preferred_lifetime: 3600,
            valid_lifetime: 7200,
            prefix_len,
            prefix_ip: address.parse().unwrap(),
            last_update_time: 0.0,
        }
    }

    fn ia_prefix(ip: &str, preferred_lifetime: u32, valid_lifetime: u32) -> DhcpOption {
        DhcpOption::IAPrefix(v6::IAPrefix {
            preferred_lifetime,
            valid_lifetime,
            prefix_len: 56,
            prefix_ip: ip.parse().unwrap(),
            opts: DhcpOptions::new(),
        })
    }

    fn iapd(t1: u32, t2: u32, valid_lifetime: u32) -> v6::IAPD {
        let mut opts = DhcpOptions::new();
        opts.insert(ia_prefix("2001:db8:1200::", valid_lifetime, valid_lifetime));
        v6::IAPD { id: 1, t1, t2, opts }
    }

    fn ia_status(status: v6::Status) -> DhcpOption {
        DhcpOption::StatusCode(v6::StatusCode { status, msg: String::new() })
    }

    fn status_iapd(status: v6::Status) -> v6::IAPD {
        let opts = [ia_status(status)].into_iter().collect();
        v6::IAPD { id: 1, t1: 0, t2: 0, opts }
    }

    const CLIENT: &[u8] = &[0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
    const SERVER: &[u8] = &[0, 3, 0, 1, 2, 0, 0, 0, 0, 2];
    const FAILOVER: &[u8] = &[0, 3, 0, 1, 2, 0, 0, 0, 0, 3];

    fn bound(iapd: v6::IAPD) -> Ipv6PdState {
        Ipv6PdState::Bound {
            xid: 123,
            service_id: SERVER.to_vec(),
            iapd,
            server_unicast: Some(Ipv6Addr::LOCALHOST),
            bound_time: Instant::now(),
        }
    }

    fn reply(status: &Ipv6PdState, server: &[u8], pd: v6::IAPD) -> Message {
        let mut msg = Message::new(Dhcpv6MessageType::Reply);
        msg.set_xid_num(status.get_xid());
        msg.opts_mut().insert(DhcpOption::ServerId(server.to_vec()));
        msg.opts_mut().insert(DhcpOption::ClientId(CLIENT.to_vec()));
        msg.opts_mut().insert(DhcpOption::IAPD(pd));
        msg
    }

    fn receive(status: &mut Ipv6PdState, msg: &Message) -> Option<PdUpdate> {
        let mut wire = Vec::new();
        msg.encode(&mut Encoder::new(&mut wire)).unwrap();
        let decoded = Message::decode(&mut Decoder::new(&wire)).unwrap();
        apply_pd_message(status, CLIENT, &decoded, "[fe80::2]:547".parse().unwrap())
    }

    fn deadline(status: &Ipv6PdState, retries: u64) -> Option<Instant> {
        let mut deadline = None;
        get_status_timeout_config(status, retries, &mut deadline);
        deadline
    }

    async fn exhaust_request_attempts(state: &mut Ipv6PdState) {
        for retry in 1..=MAX_REQUEST_ATTEMPTS {
            let request = prepare_status_packet(CLIENT, state).0.unwrap();
            assert_eq!(request.msg_type(), Dhcpv6MessageType::Request);
            let next = deadline(state, retry.into()).unwrap();
            tokio::time::advance(next - Instant::now()).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn client_chosen_timers_use_preferred_lifetime_and_respect_server_limits() {
        for (t1, t2, preferred, valid, expected_t1, expected_t2) in [
            (0, 0, 100, 200, 50, 80),
            (0, 95, 100, 200, 50, 95),
            (75, 0, 100, 200, 75, 80),
            (0, 40, 100, 200, 40, 40),
            (80, 0, 100, 200, 80, 90),
            (90, 0, 100, 200, 90, 95),
            (100, 0, 100, 200, 100, 150),
            (300, 400, 100, 200, 200, 200),
            (0, 0, 1, 1, 1, 1),
            (0, 0, 0, 30, 15, 24),
            (0, 0, u32::MAX - 1, u32::MAX, 2_147_483_647, 3_435_973_835),
        ] {
            let opts = [ia_prefix("2001:db8::", preferred, valid)].into_iter().collect();
            let state = bound(v6::IAPD { id: 1, t1, t2, opts });
            let now = Instant::now();
            let remaining = lease_remaining(&state, now).unwrap();
            assert_eq!(remaining.t1, Duration::from_secs(expected_t1));
            assert_eq!(remaining.t2, Duration::from_secs(expected_t2));
            assert!(remaining.t1 <= remaining.t2 && remaining.t2 <= remaining.valid);
            assert_eq!(deadline(&state, 0), Some(now + remaining.t1));
        }
        let permanent = bound(iapd(0, 0, u32::MAX));
        assert_eq!(deadline(&permanent, 0), None);
        let remaining = lease_remaining(&permanent, Instant::now()).unwrap();
        assert_eq!(remaining.t1, Duration::MAX);
        assert_eq!(remaining.t2, Duration::MAX);
        assert_eq!(remaining.valid, Duration::MAX);
    }

    #[tokio::test(start_paused = true)]
    async fn reversed_timers_are_discarded_before_request_and_binding() {
        let mut state = Ipv6PdState::init_status();
        let mut advertise = reply(&state, SERVER, iapd(30, 20, 60));
        advertise.set_msg_type(Dhcpv6MessageType::Advertise);
        assert!(receive(&mut state, &advertise).is_none());
        assert!(matches!(state, Ipv6PdState::Solicit { .. }));

        advertise.opts_mut().insert(DhcpOption::IAPD(iapd(0, 0, 120)));
        assert!(matches!(receive(&mut state, &advertise), Some(PdUpdate::Request)));
        let request = prepare_status_packet(CLIENT, &mut state).0.unwrap();
        assert_eq!(request.msg_type(), Dhcpv6MessageType::Request);
        assert_eq!(
            request.opts().get(OptionCode::ServerId),
            Some(&DhcpOption::ServerId(SERVER.to_vec()))
        );
        let other = reply(&state, FAILOVER, iapd(0, 0, 120));
        assert!(receive(&mut state, &other).is_none());
        let mut msg = reply(&state, SERVER, iapd(30, 20, 60));
        assert!(receive(&mut state, &msg).is_none());
        assert!(matches!(state, Ipv6PdState::Request { .. }));
        msg.opts_mut().insert(DhcpOption::IAPD(iapd(0, 0, 120)));
        assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Bound { .. })));
        assert_eq!(deadline(&state, 0), Some(Instant::now() + Duration::from_secs(60)));
    }

    #[tokio::test(start_paused = true)]
    async fn unusable_advertises_leave_solicit_untouched() {
        let mut state = Ipv6PdState::init_status();
        let xid = state.get_xid();
        for opts in [
            DhcpOptions::new(),
            iapd(0, 0, 0).opts,
            [ia_prefix("2001:db8:1200::", 101, 100)].into_iter().collect(),
        ] {
            let mut msg = reply(&state, SERVER, v6::IAPD { id: 1, t1: 0, t2: 0, opts });
            msg.set_msg_type(Dhcpv6MessageType::Advertise);
            assert!(receive(&mut state, &msg).is_none());
            assert!(matches!(state, Ipv6PdState::Solicit { .. }));
            assert_eq!(state.get_xid(), xid);
        }
    }

    async fn assert_initial_request_backoff(rejection: v6::IAPD) {
        let mut state = Ipv6PdState::init_status();
        let mut failures = 0;
        let mut next = None;
        for seconds in [10, 20, 40, 80, 160, 320, 600, 600, 0] {
            let solicit = prepare_status_packet(CLIENT, &mut state).0.unwrap();
            assert_eq!(solicit.msg_type(), Dhcpv6MessageType::Solicit);
            let mut offer = reply(&state, SERVER, iapd(0, 0, 120));
            offer.set_msg_type(Dhcpv6MessageType::Advertise);
            assert!(matches!(receive(&mut state, &offer), Some(PdUpdate::Request)));
            reset_exchange_timer(&state, &mut failures, &mut next);
            assert_eq!(next, Some(Instant::now()));
            let request = prepare_status_packet(CLIENT, &mut state).0.unwrap();
            assert_eq!(request.msg_type(), Dhcpv6MessageType::Request);

            if seconds == 0 {
                let msg = reply(&state, SERVER, iapd(0, 0, 120));
                assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Bound { .. })));
                reset_exchange_timer(&state, &mut failures, &mut next);
                assert_eq!(failures, 0);
                assert_eq!(next, Some(Instant::now() + Duration::from_secs(60)));
                break;
            }
            let msg = reply(&state, SERVER, rejection.clone());
            assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Retry)));
            assert!(matches!(state, Ipv6PdState::Solicit { .. }));
            let (attempt, delay) = reset_exchange_timer(&state, &mut failures, &mut next);
            assert_eq!(attempt, 1);
            assert_eq!(delay, Duration::from_secs(seconds));
            assert_eq!(next, Some(Instant::now() + delay));
            tokio::time::advance(delay).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_unusable_request_replies_back_off_until_bound() {
        assert_initial_request_backoff(iapd(0, 0, 0)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn no_prefix_avail_backs_off_initial_requests_but_keeps_the_renew_lease() {
        let unavailable = status_iapd(v6::Status::NoPrefixAvail);
        assert_initial_request_backoff(unavailable.clone()).await;

        let mut state = bound(iapd(60, 96, 120));
        tokio::time::advance(Duration::from_secs(60)).await;
        prepare_status_packet(CLIENT, &mut state);
        let renew = prepare_status_packet(CLIENT, &mut state).0.unwrap();
        assert_eq!(renew.msg_type(), Dhcpv6MessageType::Renew);
        let msg = reply(&state, SERVER, unavailable);
        assert!(receive(&mut state, &msg).is_none());
        assert!(matches!(state, Ipv6PdState::Renew { .. }));
        assert_eq!(state.get_xid(), renew.xid_num());
        assert_eq!(active_prefix_remaining(&state), Some(Duration::from_secs(60)));
    }

    #[tokio::test(start_paused = true)]
    async fn exhausted_initial_request_sends_no_extra_packet() {
        let mut state = Ipv6PdState::init_status();
        let mut offer = reply(&state, SERVER, iapd(0, 0, 120));
        offer.set_msg_type(Dhcpv6MessageType::Advertise);
        assert!(matches!(receive(&mut state, &offer), Some(PdUpdate::Request)));
        exhaust_request_attempts(&mut state).await;
        assert_eq!(
            prepare_status_packet(CLIENT, &mut state),
            (None, SendStatusOutcome::RESET_TIMEOUT)
        );
        assert!(matches!(state, Ipv6PdState::Solicit { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn successive_zero_timer_replies_do_not_trigger_immediate_renew() {
        let mut state = bound(iapd(0, 0, 100));
        for _ in 0..3 {
            assert_eq!(
                prepare_status_packet(CLIENT, &mut state),
                (None, SendStatusOutcome::NO_CHANGE)
            );
            assert!(matches!(state, Ipv6PdState::Bound { .. }));
            let next = deadline(&state, 0).unwrap();
            assert_eq!(next, Instant::now() + Duration::from_secs(50));
            tokio::time::advance(Duration::from_secs(50)).await;
            assert_eq!(
                prepare_status_packet(CLIENT, &mut state).1,
                SendStatusOutcome::RESET_TIMEOUT
            );
            let renew = prepare_status_packet(CLIENT, &mut state).0.unwrap();
            assert_eq!(renew.msg_type(), Dhcpv6MessageType::Renew);
            let msg = reply(&state, SERVER, iapd(0, 0, 100));
            assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Bound { .. })));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retries_stop_at_absolute_t2_and_expiry() {
        let start = Instant::now();
        let mut state = bound(iapd(10, 36, 38));
        tokio::time::advance(Duration::from_millis(3500)).await;
        assert_eq!(deadline(&state, 0), Some(start + Duration::from_secs(10)));
        tokio::time::advance(Duration::from_millis(6500)).await;
        prepare_status_packet(CLIENT, &mut state);
        for retries in 1..=2 {
            let (msg, outcome) = prepare_status_packet(CLIENT, &mut state);
            assert_eq!(msg.unwrap().msg_type(), Dhcpv6MessageType::Renew);
            assert_eq!(outcome, SendStatusOutcome::NO_CHANGE);
            let next = deadline(&state, retries).unwrap();
            // The second retry would land at 40s, beyond both T2 and expiry.
            let expected = if retries == 1 { 20 } else { 36 };
            assert_eq!(next, start + Duration::from_secs(expected));
            tokio::time::advance(next - Instant::now()).await;
        }
        let late_renew = reply(&state, SERVER, iapd(10, 36, 38));
        assert!(receive(&mut state, &late_renew).is_none());
        let (msg, outcome) = prepare_status_packet(CLIENT, &mut state);
        assert!(msg.is_none());
        assert_eq!(outcome, SendStatusOutcome::RESET_TIMEOUT);
        assert!(matches!(state, Ipv6PdState::Rebind { .. }));
        assert_eq!(deadline(&state, 0), Some(Instant::now()));
        let rebind = prepare_status_packet(CLIENT, &mut state).0.unwrap();
        assert_eq!(rebind.msg_type(), Dhcpv6MessageType::Rebind);
        assert!(rebind.opts().get(OptionCode::ServerId).is_none());
        assert_eq!(deadline(&state, 1), Some(start + Duration::from_secs(38)));
        tokio::time::advance(Duration::from_secs(2)).await;
        let late_rebind = reply(&state, FAILOVER, iapd(10, 36, 38));
        assert!(receive(&mut state, &late_rebind).is_none());
        assert_eq!(prepare_status_packet(CLIENT, &mut state).1, SendStatusOutcome::PREFIX_EXPIRED);
        assert!(matches!(state, Ipv6PdState::Solicit { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn rebind_adopts_reply_server_for_renew_and_release() {
        let mut state = bound(iapd(5, 8, 30));
        tokio::time::advance(Duration::from_secs(5)).await;
        prepare_status_packet(CLIENT, &mut state);
        let other = reply(&state, FAILOVER, iapd(10, 25, 60));
        assert!(receive(&mut state, &other).is_none());
        assert!(matches!(state, Ipv6PdState::Renew { .. }));
        let last_renew = prepare_status_packet(CLIENT, &mut state).0.unwrap();
        assert_eq!(last_renew.xid_num(), state.get_xid());
        assert!(matches!(state, Ipv6PdState::WaitToRebind { .. }));
        assert!(receive(&mut state, &other).is_none());
        assert_eq!(deadline(&state, 0), Some(Instant::now() + Duration::from_secs(3)));
        tokio::time::advance(Duration::from_secs(3)).await;
        prepare_status_packet(CLIENT, &mut state);
        assert!(matches!(state, Ipv6PdState::Rebind { .. }));
        let msg = reply(&state, FAILOVER, iapd(10, 25, 60));
        assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Bound { .. })));
        tokio::time::advance(Duration::from_secs(10)).await;
        prepare_status_packet(CLIENT, &mut state);
        let renew = prepare_status_packet(CLIENT, &mut state).0.unwrap();
        assert_eq!(renew.msg_type(), Dhcpv6MessageType::Renew);
        let old = reply(&state, SERVER, iapd(10, 25, 60));
        assert!(receive(&mut state, &old).is_none());
        let (server, pd, unicast) = state.into_release().unwrap();
        assert_eq!(unicast, None, "old server's unicast grant must not transfer");
        let release = gen_release(CLIENT, server, pd).unwrap();
        for msg in [renew, release] {
            assert_eq!(
                msg.opts().get(OptionCode::ServerId),
                Some(&DhcpOption::ServerId(FAILOVER.to_vec()))
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_binding_requests_the_existing_ia_from_the_reply_server() {
        for (elapsed, server, limit) in [(1, SERVER, 19), (20, FAILOVER, 5)] {
            let mut state = bound(iapd(1, 20, 25));
            tokio::time::advance(Duration::from_secs(elapsed)).await;
            prepare_status_packet(CLIENT, &mut state);
            let sent = prepare_status_packet(CLIENT, &mut state).0.unwrap();
            let kind =
                if elapsed == 1 { Dhcpv6MessageType::Renew } else { Dhcpv6MessageType::Rebind };
            assert_eq!(sent.msg_type(), kind);
            let remaining = active_prefix_remaining(&state);

            for code in [v6::Status::NoPrefixAvail, v6::Status::NotOnLink] {
                let mut pd = iapd(0, 0, 0);
                pd.opts.insert(ia_status(code));
                let msg = reply(&state, server, pd);
                assert!(receive(&mut state, &msg).is_none());
                assert_eq!(state.get_xid(), sent.xid_num());
                assert_eq!(active_prefix_remaining(&state), remaining);
            }

            let pd = status_iapd(v6::Status::NoBinding);
            let other = reply(&state, server, v6::IAPD { id: 2, ..pd.clone() });
            assert!(receive(&mut state, &other).is_none());
            let msg = reply(&state, server, pd);
            assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Request)));
            assert_eq!(deadline(&state, 0), Some(Instant::now()));
            let request = prepare_status_packet(CLIENT, &mut state).0.unwrap();
            assert_eq!(request.msg_type(), Dhcpv6MessageType::Request);
            assert_eq!(
                request.opts().get(OptionCode::ServerId),
                Some(&DhcpOption::ServerId(server.to_vec()))
            );
            assert_eq!(request.opts().get(OptionCode::IAPD), sent.opts().get(OptionCode::IAPD));
            assert_eq!(active_prefix_remaining(&state), remaining);
            let unavailable = reply(&state, server, status_iapd(v6::Status::NoPrefixAvail));
            assert!(receive(&mut state, &unavailable).is_none());
            assert_eq!(state.get_xid(), request.xid_num());
            assert_eq!(active_prefix_remaining(&state), remaining);
            assert_eq!(deadline(&state, 2), Some(Instant::now() + Duration::from_secs(limit)));
            let msg = reply(&state, server, iapd(10, 20, 120));
            assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Bound { .. })));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_renew_no_binding_request_fails_over_at_t2() {
        let start = Instant::now();
        let mut state = bound(iapd(60, 96, 120));
        tokio::time::advance(Duration::from_secs(60)).await;
        prepare_status_packet(CLIENT, &mut state);
        let renew = prepare_status_packet(CLIENT, &mut state).0.unwrap();
        assert_eq!(renew.msg_type(), Dhcpv6MessageType::Renew);
        let msg = reply(&state, SERVER, status_iapd(v6::Status::NoBinding));
        assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Request)));
        for (retry, seconds) in [(1, 70), (2, 90), (3, 96)] {
            let request = prepare_status_packet(CLIENT, &mut state).0.unwrap();
            assert_eq!(request.msg_type(), Dhcpv6MessageType::Request);
            let next = deadline(&state, retry).unwrap();
            assert_eq!(next, start + Duration::from_secs(seconds));
            tokio::time::advance(next - Instant::now()).await;
        }

        // A Reply racing the T2 timer must not revive the old exchange.
        let late = reply(&state, SERVER, iapd(60, 96, 120));
        assert!(receive(&mut state, &late).is_none());
        assert_eq!(
            prepare_status_packet(CLIENT, &mut state),
            (None, SendStatusOutcome::RESET_TIMEOUT)
        );
        assert_eq!(deadline(&state, 0), Some(Instant::now()));
        let rebind = prepare_status_packet(CLIENT, &mut state).0.unwrap();
        assert_eq!(rebind.msg_type(), Dhcpv6MessageType::Rebind);
        assert!(rebind.opts().get(OptionCode::ServerId).is_none());
        assert_eq!(active_prefix_remaining(&state), Some(Duration::from_secs(24)));
        let msg = reply(&state, FAILOVER, iapd(60, 96, 120));
        assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Bound { .. })));
        assert!(matches!(state, Ipv6PdState::Bound { service_id, .. } if service_id == FAILOVER));
    }

    #[tokio::test(start_paused = true)]
    async fn no_binding_request_cannot_extend_the_old_lease() {
        let mut state = bound(iapd(1, 3, 5));
        tokio::time::advance(Duration::from_secs(1)).await;
        prepare_status_packet(CLIENT, &mut state);
        prepare_status_packet(CLIENT, &mut state);
        assert!(matches!(state, Ipv6PdState::WaitToRebind { .. }));
        let msg = reply(&state, SERVER, status_iapd(v6::Status::NoBinding));
        assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Request)));
        let request = prepare_status_packet(CLIENT, &mut state).0.unwrap();
        assert_eq!(request.msg_type(), Dhcpv6MessageType::Request);
        assert_eq!(deadline(&state, 1), Some(Instant::now() + Duration::from_secs(2)));
        tokio::time::advance(Duration::from_secs(4)).await;
        let late = reply(&state, SERVER, iapd(10, 20, 120));
        assert!(receive(&mut state, &late).is_none());
        assert_eq!(prepare_status_packet(CLIENT, &mut state).1, SendStatusOutcome::PREFIX_EXPIRED);
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_no_binding_request_resumes_rebind_before_expiry() {
        // After five attempts, Renew recovery waits for T2. Rebind recovery
        // resumes as soon as the last Request times out (10+20+30+40+50s).
        for (t2, elapsed, server, resume) in [(300, 1, SERVER, 300), (2, 2, FAILOVER, 152)] {
            let start = Instant::now();
            let mut state = bound(iapd(1, t2, 600));
            tokio::time::advance(Duration::from_secs(elapsed)).await;
            prepare_status_packet(CLIENT, &mut state);
            let msg = reply(&state, server, status_iapd(v6::Status::NoBinding));
            assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Request)));
            exhaust_request_attempts(&mut state).await;
            assert_eq!(Instant::now(), start + Duration::from_secs(resume));
            assert_eq!(
                prepare_status_packet(CLIENT, &mut state),
                (None, SendStatusOutcome::RESET_TIMEOUT)
            );
            let rebind = prepare_status_packet(CLIENT, &mut state).0.unwrap();
            assert_eq!(rebind.msg_type(), Dhcpv6MessageType::Rebind);
            assert!(rebind.opts().get(OptionCode::ServerId).is_none());
            assert_eq!(active_prefix_remaining(&state), Some(Duration::from_secs(600 - resume)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn invalid_rebind_replies_leave_lease_and_timers_unchanged() {
        let mut state = bound(iapd(2, 3, 20));
        // A delayed T1 wakeup must skip Renew altogether.
        tokio::time::advance(Duration::from_secs(3)).await;
        prepare_status_packet(CLIENT, &mut state);
        assert!(matches!(state, Ipv6PdState::Rebind { .. }));
        let good = reply(&state, FAILOVER, iapd(10, 20, 30));
        let mut invalid = Vec::new();
        for code in [OptionCode::ServerId, OptionCode::ClientId, OptionCode::IAPD] {
            let mut missing = good.clone();
            missing.opts_mut().remove(code);
            invalid.push(missing);
        }
        let mut wrong_client = good.clone();
        wrong_client.opts_mut().remove(OptionCode::ClientId);
        wrong_client.opts_mut().insert(DhcpOption::ClientId(SERVER.to_vec()));
        invalid.push(wrong_client);
        let mut wrong_xid = good.clone();
        wrong_xid.set_xid_num(state.get_xid() ^ 1);
        invalid.push(wrong_xid);
        invalid.push(reply(&state, &[], iapd(10, 20, 30)));
        invalid.push(reply(&state, FAILOVER, iapd(21, 20, 30)));
        invalid.push(reply(&state, FAILOVER, v6::IAPD { id: 7, ..iapd(10, 20, 30) }));
        let mut failed = iapd(10, 20, 30);
        failed.opts.insert(ia_status(v6::Status::NoPrefixAvail));
        invalid.push(reply(&state, FAILOVER, failed));
        let empty = v6::IAPD { id: 1, t1: 0, t2: 0, opts: DhcpOptions::new() };
        invalid.push(reply(&state, FAILOVER, empty));
        for msg in invalid {
            assert!(receive(&mut state, &msg).is_none(), "{msg:?}");
            assert!(
                matches!(&state, Ipv6PdState::Rebind { service_id, .. } if service_id == SERVER)
            );
            assert_eq!(state.get_xid(), good.xid_num());
            assert_eq!(active_prefix_remaining(&state), Some(Duration::from_secs(17)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_well_formed_withdrawal_of_the_bound_prefix_expires_it() {
        let mut state = bound(iapd(1, 20, 60));
        tokio::time::advance(Duration::from_secs(1)).await;
        prepare_status_packet(CLIENT, &mut state);
        let xid = state.get_xid();
        let mut wrong_len = ia_prefix("2001:db8:1200::", 0, 0);
        if let DhcpOption::IAPrefix(p) = &mut wrong_len {
            p.prefix_len = 64;
        }
        for opt in
            [ia_prefix("2001:db8:1200::", 100, 0), ia_prefix("2001:db8:3400::", 0, 0), wrong_len]
        {
            let opts = [opt].into_iter().collect();
            let msg = reply(&state, SERVER, v6::IAPD { id: 1, t1: 0, t2: 0, opts });
            assert!(receive(&mut state, &msg).is_none());
            assert_eq!(state.get_xid(), xid);
            assert_eq!(active_prefix_remaining(&state), Some(Duration::from_secs(59)));
        }
        let mut withdrawn = iapd(0, 0, 0);
        withdrawn.opts.insert(ia_prefix("2001:db8:3400::", 100, 1));
        let msg = reply(&state, SERVER, withdrawn);
        assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Expired)));
        assert!(active_prefix_remaining(&state).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn renumbering_grants_grace_only_to_unrevoked_prefixes() {
        for (old, expected_secs) in [(Some(0), 0), (Some(45), 45), (None, 300)] {
            let mut state = bound(iapd(1, 20, 900));
            tokio::time::advance(Duration::from_secs(20)).await;
            prepare_status_packet(CLIENT, &mut state);
            let mut opts = DhcpOptions::new();
            if let Some(valid) = old {
                opts.insert(ia_prefix("2001:db8:1200::", 0, valid));
            }
            opts.insert(ia_prefix("2001:db8:3400::", 1800, 3600));
            let msg = reply(&state, FAILOVER, v6::IAPD { id: 1, t1: 0, t2: 0, opts });
            let Some(PdUpdate::Bound { retirement: Some(retirement), .. }) =
                receive(&mut state, &msg)
            else {
                panic!("missing retirement plan");
            };
            match retirement {
                PrefixRetirement::Remove => assert_eq!(old, Some(0)),
                PrefixRetirement::Deprecate(remaining) => {
                    assert_ne!(old, Some(0));
                    assert_eq!(retirement_grace(remaining), Duration::from_secs(expected_secs));
                }
            }
        }
    }

    #[test]
    fn equal_lifetime_prefix_selection_is_order_independent() {
        let a = ia_prefix("2001:db8:1200::", 1800, 3600);
        let b = ia_prefix("2001:db8:3400::", 1800, 3600);
        for order in [[a.clone(), b.clone()], [b, a]] {
            let opts = order.into_iter().collect();
            let pd = v6::IAPD { id: 1, t1: 0, t2: 0, opts };
            assert_eq!(
                active_prefix(&pd).unwrap().prefix_ip,
                "2001:db8:1200::".parse::<Ipv6Addr>().unwrap()
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn both_prefix_orders_publish_and_renew_the_same_active_prefix() {
        let old = ia_prefix("2001:db8:1200::", 0, 0);
        let new = ia_prefix("2001:db8:3400::", 1800, 3600);
        let new_ip = "2001:db8:3400::".parse::<Ipv6Addr>().unwrap();
        for order in [[old.clone(), new.clone()], [new.clone(), old.clone()]] {
            let mut state = bound(iapd(1, 5, 10));
            tokio::time::advance(Duration::from_secs(1)).await;
            prepare_status_packet(CLIENT, &mut state);
            let opts = order.iter().cloned().collect();
            let msg = reply(&state, SERVER, v6::IAPD { id: 1, t1: 0, t2: 0, opts });
            let Some(PdUpdate::Bound { prefix: published, retirement }) = receive(&mut state, &msg)
            else {
                panic!("the valid prefix must be published");
            };
            assert_eq!(retirement, Some(PrefixRetirement::Remove));
            let (received, _) = active_prefix_lease(&state).unwrap();
            assert_eq!(received.opts.get_all(OptionCode::IAPrefix).unwrap(), order);
            assert_eq!(published.prefix_ip, new_ip);
            assert_eq!((published.preferred_lifetime, published.valid_lifetime), (1800, 3600));
            assert!(matches!(pd_runtime_projection(&state, None), WanPdPhase::Bound(lease)
                if lease.prefix_ip == new_ip && lease.valid_secs == 3600));
            let start = Instant::now();
            assert_eq!(deadline(&state, 0), Some(start + Duration::from_secs(900)));
            tokio::time::advance(Duration::from_secs(900)).await;
            prepare_status_packet(CLIENT, &mut state);
            let renew = prepare_status_packet(CLIENT, &mut state).0.unwrap();
            assert_eq!(renew.msg_type(), Dhcpv6MessageType::Renew);
            assert_eq!(deadline(&state, 100), Some(start + Duration::from_secs(1440)));
            tokio::time::advance(Duration::from_secs(540)).await;
            prepare_status_packet(CLIENT, &mut state);
            let rebind = prepare_status_packet(CLIENT, &mut state).0.unwrap();
            assert_eq!(rebind.msg_type(), Dhcpv6MessageType::Rebind);
            assert_eq!(deadline(&state, 300), Some(start + Duration::from_secs(3600)));
            for msg in [renew, rebind] {
                let Some(DhcpOption::IAPD(pd)) = msg.opts().get(OptionCode::IAPD) else {
                    panic!("missing IA_PD");
                };
                assert_eq!(
                    pd.opts.get_all(OptionCode::IAPrefix).unwrap(),
                    std::slice::from_ref(&new)
                );
            }
            let (server, pd, _) = state.into_release().unwrap();
            let release = gen_release(CLIENT, server, pd).unwrap();
            let Some(DhcpOption::IAPD(pd)) = release.opts().get(OptionCode::IAPD) else {
                panic!("missing Release IA_PD");
            };
            assert_eq!(
                pd.opts.get_all(OptionCode::IAPrefix).unwrap(),
                [ia_prefix("2001:db8:3400::", 0, 0)]
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn all_withdrawn_reply_expires_without_publishing_and_restarts_solicit() {
        let mut state = bound(iapd(1, 5, 10));
        tokio::time::advance(Duration::from_secs(1)).await;
        prepare_status_packet(CLIENT, &mut state);
        let mut pd = iapd(0, 0, 0);
        pd.opts.insert(ia_prefix("2001:db8:3400::", 0, 0));
        let msg = reply(&state, SERVER, pd);
        assert!(matches!(receive(&mut state, &msg), Some(PdUpdate::Expired)));
        assert!(matches!(pd_runtime_projection(&state, None), WanPdPhase::Soliciting));
        assert!(active_prefix_remaining(&state).is_none());
        let mut next = None;
        let mut failures = 0;
        reset_exchange_timer(&state, &mut failures, &mut next);
        let delay = Duration::from_secs(IPV6_TIMEOUT_DEFAULT_DURACTION);
        assert_eq!(next, Some(Instant::now() + delay));
        tokio::time::advance(delay).await;
        let solicit = prepare_status_packet(CLIENT, &mut state).0.unwrap();
        assert_eq!(solicit.msg_type(), Dhcpv6MessageType::Solicit);
        assert!(deadline(&state, 1).unwrap() > Instant::now());
        assert!(state.into_release().is_none());
    }

    #[tokio::test]
    async fn expired_rebind_reports_prefix_expiration() {
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let mut status = Ipv6PdState::Rebind {
            xid: get_new_ipv6_xid(),
            service_id: Vec::new(),
            iapd: iapd(4, 8, 10),
            server_unicast: None,
            rebind_time: Instant::now(),
            bound_time: Instant::now() - Duration::from_secs(11),
        };

        let outcome = send_current_status_packet(&[], &socket, &mut status).await;

        assert_eq!(outcome, SendStatusOutcome::PREFIX_EXPIRED);
        assert!(matches!(status, Ipv6PdState::Solicit { .. }));
    }

    #[tokio::test]
    async fn rebind_keeps_prefix_until_valid_lifetime_expires() {
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let mut status = Ipv6PdState::Rebind {
            xid: get_new_ipv6_xid(),
            service_id: Vec::new(),
            iapd: iapd(4, 8, 30),
            server_unicast: None,
            rebind_time: Instant::now(),
            bound_time: Instant::now() - Duration::from_secs(11),
        };

        let outcome = send_current_status_packet(&[], &socket, &mut status).await;

        assert_eq!(outcome, SendStatusOutcome::NO_CHANGE);
        assert!(matches!(status, Ipv6PdState::Rebind { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn active_timeout_is_capped_by_prefix_valid_lifetime() {
        let status = Ipv6PdState::Bound {
            xid: get_new_ipv6_xid(),
            service_id: Vec::new(),
            iapd: iapd(120, 180, 20),
            server_unicast: None,
            bound_time: Instant::now() - Duration::from_secs(5),
        };

        assert_eq!(deadline(&status, 1), Some(Instant::now() + Duration::from_secs(15)));
    }

    #[tokio::test]
    async fn active_state_without_prefix_option_expires_immediately() {
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let mut status = Ipv6PdState::Bound {
            xid: get_new_ipv6_xid(),
            service_id: Vec::new(),
            iapd: v6::IAPD { id: 1, t1: 4, t2: 8, opts: DhcpOptions::new() },
            server_unicast: None,
            bound_time: Instant::now(),
        };

        let outcome = send_current_status_packet(&[], &socket, &mut status).await;

        assert_eq!(outcome, SendStatusOutcome::PREFIX_EXPIRED);
        assert!(matches!(status, Ipv6PdState::Solicit { .. }));
    }

    #[tokio::test]
    async fn zero_valid_lifetime_expires_immediately() {
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let mut status = Ipv6PdState::Bound {
            xid: get_new_ipv6_xid(),
            service_id: Vec::new(),
            iapd: iapd(4, 8, 0),
            server_unicast: None,
            bound_time: Instant::now(),
        };

        let outcome = send_current_status_packet(&[], &socket, &mut status).await;

        assert_eq!(outcome, SendStatusOutcome::PREFIX_EXPIRED);
        assert!(matches!(status, Ipv6PdState::Solicit { .. }));
    }

    #[test]
    fn pd_runtime_projection_maps_fsm_phases() {
        let wan_ip: Ipv6Addr = "2001:db8:1200::8000:0:0:1234".parse().unwrap();
        assert!(matches!(
            pd_runtime_projection(&Ipv6PdState::init_status(), None),
            WanPdPhase::Soliciting
        ));

        let request = Ipv6PdState::Request {
            xid: 1,
            service_id: Vec::new(),
            iapd: iapd(4, 8, 30),
            service_sock: "[::1]:547".parse().unwrap(),
            server_unicast: None,
            send_times: 0,
            origin: RequestOrigin::Advertise,
        };
        assert!(matches!(pd_runtime_projection(&request, None), WanPdPhase::Requesting));

        let renew_recovery = Ipv6PdState::Request {
            xid: 1,
            service_id: Vec::new(),
            iapd: iapd(4, 8, 30),
            service_sock: "[::1]:547".parse().unwrap(),
            server_unicast: None,
            send_times: 0,
            origin: RequestOrigin::Renew(Instant::now()),
        };
        assert_eq!(
            pd_runtime_projection(&renew_recovery, Some(wan_ip)),
            WanPdPhase::Renewing(PdLease {
                prefix_ip: "2001:db8:1200::".parse().unwrap(),
                prefix_len: 56,
                valid_secs: 30,
                preferred_secs: 30,
                wan_ip: Some(wan_ip),
            })
        );

        let rebind_recovery = Ipv6PdState::Request {
            xid: 1,
            service_id: Vec::new(),
            iapd: iapd(4, 8, 30),
            service_sock: "[::1]:547".parse().unwrap(),
            server_unicast: None,
            send_times: 0,
            origin: RequestOrigin::Rebind(Instant::now()),
        };
        assert_eq!(
            pd_runtime_projection(&rebind_recovery, Some(wan_ip)),
            WanPdPhase::Rebinding(PdLease {
                prefix_ip: "2001:db8:1200::".parse().unwrap(),
                prefix_len: 56,
                valid_secs: 30,
                preferred_secs: 30,
                wan_ip: Some(wan_ip),
            })
        );

        let bound = Ipv6PdState::Bound {
            xid: 1,
            service_id: Vec::new(),
            iapd: iapd(4, 8, 30),
            server_unicast: None,
            bound_time: Instant::now(),
        };
        assert_eq!(
            pd_runtime_projection(&bound, Some(wan_ip)),
            WanPdPhase::Bound(PdLease {
                prefix_ip: "2001:db8:1200::".parse().unwrap(),
                prefix_len: 56,
                valid_secs: 30,
                preferred_secs: 30,
                wan_ip: Some(wan_ip),
            })
        );

        let renew = Ipv6PdState::Renew {
            xid: 1,
            service_id: Vec::new(),
            iapd: iapd(4, 8, 30),
            server_unicast: None,
            renew_time: Instant::now(),
            bound_time: Instant::now(),
        };
        assert!(matches!(pd_runtime_projection(&renew, Some(wan_ip)), WanPdPhase::Renewing(_)));

        let wait_to_rebind = Ipv6PdState::WaitToRebind {
            xid: 1,
            service_id: Vec::new(),
            iapd: iapd(4, 8, 30),
            server_unicast: None,
            bound_time: Instant::now(),
        };
        assert!(matches!(
            pd_runtime_projection(&wait_to_rebind, Some(wan_ip)),
            WanPdPhase::Renewing(_)
        ));

        let rebind = Ipv6PdState::Rebind {
            xid: 1,
            service_id: Vec::new(),
            iapd: iapd(4, 8, 30),
            server_unicast: None,
            rebind_time: Instant::now(),
            bound_time: Instant::now(),
        };
        assert!(matches!(pd_runtime_projection(&rebind, Some(wan_ip)), WanPdPhase::Rebinding(_)));

        assert!(matches!(pd_runtime_projection(&Ipv6PdState::Stop, None), WanPdPhase::Stopped));
    }

    #[test]
    fn pd_longer_than_a_64_has_no_wan_host_address() {
        assert!(derive_wan_pd_addr(&prefix("2001:db8:1000::", 80), 0x42).is_none());
    }

    #[test]
    fn wan_pd_addresses_share_the_startup_iid() {
        let iid = 0x9234_5678_9abc_def0;
        let first = derive_wan_pd_addr(&prefix("2001:db8:1000::", 56), iid).unwrap();
        let second = derive_wan_pd_addr(&prefix("2001:db8:2000::", 60), iid).unwrap();

        assert_ne!(&first.octets()[..8], &second.octets()[..8]);
        assert_eq!(&first.octets()[8..], &iid.to_be_bytes());
        assert_eq!(&second.octets()[8..], &iid.to_be_bytes());
    }

    #[test]
    fn release_echoes_server_and_client_id_and_zeroes_iapd() {
        let server_unicast_addr: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let status = Ipv6PdState::Bound {
            xid: get_new_ipv6_xid(),
            service_id: vec![0x00, 0x01],
            iapd: iapd(120, 180, 7200),
            server_unicast: Some(server_unicast_addr),
            bound_time: Instant::now(),
        };
        let client_id = [0x00, 0x03, 0x00, 0x01, 0xaa];

        let (service_id, iapd, server_unicast) =
            status.into_release().expect("bound state holds a lease");
        assert_eq!(
            release_target(server_unicast),
            Some(SocketAddr::new(
                IpAddr::V6(server_unicast_addr),
                LANDSCAPE_DEFAULE_DHCP_V6_SERVER_PORT
            )),
            "Release must unicast to the authorized Server Unicast address"
        );
        let msg = gen_release(&client_id, service_id, iapd).expect("lease holds a prefix");

        assert_eq!(msg.msg_type(), Dhcpv6MessageType::Release);
        let Some(DhcpOption::ServerId(id)) = msg.opts().get(OptionCode::ServerId) else {
            panic!("Release must echo the server id");
        };
        assert_eq!(id, &[0x00, 0x01]);
        let Some(DhcpOption::ClientId(id)) = msg.opts().get(OptionCode::ClientId) else {
            panic!("Release must carry the client id");
        };
        assert_eq!(id, &client_id);

        let Some(DhcpOption::IAPD(release_iapd)) = msg.opts().get(OptionCode::IAPD) else {
            panic!("Release must carry the IA_PD being released (RFC 8415 §18.2.7)");
        };
        assert_eq!(release_iapd.id, 1);
        assert_eq!(release_iapd.t1, 0);
        assert_eq!(release_iapd.t2, 0);
        let Some(DhcpOption::IAPrefix(prefix)) = release_iapd.opts.get(OptionCode::IAPrefix) else {
            panic!("Release IA_PD must carry the released IAPrefix");
        };
        assert_eq!(prefix.preferred_lifetime, 0);
        assert_eq!(prefix.valid_lifetime, 0);
    }

    #[test]
    fn states_without_a_lease_have_no_release_target() {
        assert!(Ipv6PdState::init_status().into_release().is_none());
        assert!(Ipv6PdState::Confirm.into_release().is_none());
        assert!(Ipv6PdState::Stop.into_release().is_none());
    }

    #[test]
    fn request_state_into_release_returns_lease() {
        let status = Ipv6PdState::Request {
            xid: get_new_ipv6_xid(),
            service_id: vec![0x00, 0x01],
            iapd: iapd(120, 180, 7200),
            service_sock: "[::1]:547".parse().unwrap(),
            server_unicast: None,
            send_times: 1,
            origin: RequestOrigin::Advertise,
        };

        let (service_id, iapd, server_unicast) =
            status.into_release().expect("request state holds a pending lease");

        assert_eq!(service_id, vec![0x00, 0x01]);
        assert_eq!(iapd.id, 1);
        assert_eq!(server_unicast, None);
    }

    #[test]
    fn release_zeroes_all_iaprefixes() {
        let mut opts = DhcpOptions::new();
        for i in 0u32..2 {
            opts.insert(DhcpOption::IAPrefix(v6::IAPrefix {
                preferred_lifetime: 3600 + i,
                valid_lifetime: 7200 + i,
                prefix_len: 56,
                prefix_ip: format!("2001:db8:{}00::", i + 1).parse().unwrap(),
                opts: DhcpOptions::new(),
            }));
        }
        let status = Ipv6PdState::Bound {
            xid: get_new_ipv6_xid(),
            service_id: vec![0x00, 0x02],
            iapd: v6::IAPD { id: 7, t1: 120, t2: 180, opts },
            server_unicast: None,
            bound_time: Instant::now(),
        };

        let (service_id, iapd, _) = status.into_release().expect("bound state holds a lease");
        let msg = gen_release(&[0x00, 0x03, 0x00, 0x01, 0xbb], service_id, iapd)
            .expect("lease holds prefixes");

        let Some(DhcpOption::IAPD(release_iapd)) = msg.opts().get(OptionCode::IAPD) else {
            panic!("Release must carry the IA_PD being released (RFC 8415 §18.2.7)");
        };
        assert_eq!(release_iapd.id, 7);
        let prefixes = release_iapd
            .opts
            .get_all(OptionCode::IAPrefix)
            .expect("release IA_PD must carry every released prefix");
        assert_eq!(prefixes.len(), 2);
        for prefix in prefixes {
            let DhcpOption::IAPrefix(prefix) = prefix else {
                panic!("expected IAPrefix options");
            };
            assert_eq!(prefix.preferred_lifetime, 0);
            assert_eq!(prefix.valid_lifetime, 0);
        }
    }

    #[test]
    fn gen_release_skips_when_iapd_has_no_prefix() {
        let status = Ipv6PdState::Bound {
            xid: get_new_ipv6_xid(),
            service_id: vec![0x00, 0x01],
            iapd: v6::IAPD { id: 1, t1: 4, t2: 8, opts: DhcpOptions::new() },
            server_unicast: None,
            bound_time: Instant::now(),
        };

        let (service_id, iapd, _) = status.into_release().expect("bound state holds a lease");
        assert!(
            gen_release(&[0x00, 0x03, 0x00, 0x01, 0xcc], service_id, iapd).is_none(),
            "a prefix-less IA_PD has no binding to release"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn bound_forwards_server_unicast_to_renew() {
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let server_unicast_addr: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut status = Ipv6PdState::Bound {
            xid: get_new_ipv6_xid(),
            service_id: vec![0x00, 0x01],
            iapd: iapd(120, 180, 7200),
            server_unicast: Some(server_unicast_addr),
            bound_time: Instant::now(),
        };

        tokio::time::advance(Duration::from_secs(120)).await;
        let outcome = send_current_status_packet(&[], &socket, &mut status).await;

        assert_eq!(outcome, SendStatusOutcome::RESET_TIMEOUT);
        let Ipv6PdState::Renew { server_unicast, .. } = status else {
            panic!("bound state should transition to renew");
        };
        assert_eq!(server_unicast, Some(server_unicast_addr));
    }

    #[test]
    fn release_target_follows_server_unicast_option() {
        // RFC 8415 §18.2/§21.12: 未授权 Server Unicast option 时,Release 走组播默认路径
        assert_eq!(release_target(None), None);
        // 授权后单播到 option 中的服务器地址
        let addr: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            release_target(Some(addr)),
            Some(SocketAddr::new(IpAddr::V6(addr), LANDSCAPE_DEFAULE_DHCP_V6_SERVER_PORT))
        );
    }

    #[test]
    fn extract_server_unicast_reads_option_from_message() {
        let mut msg = v6::Message::new(Dhcpv6MessageType::Reply);
        assert_eq!(extract_server_unicast(&msg), None);

        let addr: Ipv6Addr = "2001:db8::2".parse().unwrap();
        msg.opts_mut().insert(DhcpOption::ServerUnicast(addr));
        assert_eq!(extract_server_unicast(&msg), Some(addr));
    }

    #[test]
    fn state_labels_are_distinct_for_every_phase() {
        let labels = [
            state_label(&Ipv6PdState::init_status()),
            state_label(&Ipv6PdState::Bound {
                xid: 1,
                service_id: Vec::new(),
                iapd: iapd(4, 8, 30),
                server_unicast: None,
                bound_time: Instant::now(),
            }),
            state_label(&Ipv6PdState::Renew {
                xid: 1,
                service_id: Vec::new(),
                iapd: iapd(4, 8, 30),
                server_unicast: None,
                renew_time: Instant::now(),
                bound_time: Instant::now(),
            }),
            state_label(&Ipv6PdState::WaitToRebind {
                xid: 1,
                service_id: Vec::new(),
                iapd: iapd(4, 8, 30),
                server_unicast: None,
                bound_time: Instant::now(),
            }),
            state_label(&Ipv6PdState::Rebind {
                xid: 1,
                service_id: Vec::new(),
                iapd: iapd(4, 8, 30),
                server_unicast: None,
                rebind_time: Instant::now(),
                bound_time: Instant::now(),
            }),
        ];

        assert_eq!(labels, ["Solicit", "Bound", "Renew", "WaitToRebind", "Rebind"]);
    }

    #[test]
    fn address_change_deprecates_old_address_for_bounded_grace() {
        let old_wan: Ipv6Addr = "2001:db8:1000::1".parse().unwrap();
        let new_wan: Ipv6Addr = "2001:db8:2000::1".parse().unwrap();

        let (addr, grace) =
            plan_wan_addr_deprecation(Some(old_wan), Some(new_wan), Duration::from_secs(900))
                .expect("address change must deprecate the old address");

        assert_eq!(addr, old_wan);
        assert_eq!(grace, PD_PREFIX_RETIRE_GRACE);
    }

    #[test]
    fn deprecation_grace_never_exceeds_old_valid_lifetime() {
        let old_wan: Ipv6Addr = "2001:db8:1000::1".parse().unwrap();
        let new_wan: Ipv6Addr = "2001:db8:2000::1".parse().unwrap();

        let (_, grace) =
            plan_wan_addr_deprecation(Some(old_wan), Some(new_wan), Duration::from_secs(45))
                .expect("address change must deprecate the old address");

        assert_eq!(grace, Duration::from_secs(45));
    }

    #[test]
    fn unchanged_address_is_not_deprecated() {
        let wan_addr: Ipv6Addr = "2001:db8:1000::1".parse().unwrap();

        assert!(
            plan_wan_addr_deprecation(Some(wan_addr), Some(wan_addr), Duration::from_secs(300))
                .is_none()
        );
    }

    #[test]
    fn address_without_remaining_lifetime_is_not_deprecated() {
        let old_wan: Ipv6Addr = "2001:db8:1000::1".parse().unwrap();
        let new_wan: Ipv6Addr = "2001:db8:2000::1".parse().unwrap();

        assert!(plan_wan_addr_deprecation(Some(old_wan), Some(new_wan), Duration::ZERO).is_none());
    }

    #[test]
    fn decode_dhcpv6_ctrl_frame_handles_single_vlan_and_qinq() {
        use landscape_ebpf::chain::wan_ctrl::VlanEncap;

        let src_ip: Ipv6Addr = "fe80::1".parse().unwrap();
        let dst_ip: Ipv6Addr = "fe80::2".parse().unwrap();
        let payload = b"\x02\xaa\xbb\xcc";
        let builder =
            etherparse::PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2])
                .ipv6(src_ip.octets(), dst_ip.octets(), 64)
                .udp(LANDSCAPE_DEFAULE_DHCP_V6_SERVER_PORT, 546);
        let mut untagged = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut untagged, payload).unwrap();

        for encap in [
            VlanEncap::None,
            VlanEncap::Single { vid: 41, pcp: 0 },
            VlanEncap::QinQ {
                outer_tpid: 0x88a8,
                s_vid: 100,
                s_pcp: 0,
                c_vid: 41,
                c_pcp: 0,
            },
        ] {
            let wire = encap.wrap_eth_frame(&untagged);
            let (decoded, addr) = decode_dhcpv6_ctrl_frame(&wire, 546, 7).expect("decode dhcpv6");
            assert_eq!(decoded, payload);
            assert_eq!(addr, SocketAddr::V6(std::net::SocketAddrV6::new(src_ip, 547, 0, 7)));
        }

        // Wrong destination port is ignored.
        assert!(decode_dhcpv6_ctrl_frame(&untagged, 548, 7).is_none());
    }
}
