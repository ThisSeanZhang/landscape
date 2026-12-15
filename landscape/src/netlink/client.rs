//! Application-level `rtnetlink` client service.
//!
//! Each operation opens a short-lived `rtnetlink::Handle` via
//! [`crate::netlink::handle::create_handle`] so concurrent `NLM_F_DUMP` calls
//! never collide with `-EBUSY` and a broken socket cannot poison subsequent
//! operations. Long-lived netlink multicast observers remain in
//! [`crate::netlink::observer`].

use std::fmt;
use std::time::Duration;

use futures::stream::{StreamExt, TryStreamExt};
use landscape_common::domain::iface::SysIface;
use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::tc::{TcHandle, TcMessage};

use super::convert::parse_link_message;
use super::handle::create_handle;

/// Default timeout for a single netlink request/dump exchange.
const DEFAULT_NETLINK_TIMEOUT: Duration = Duration::from_secs(5);

/// Classified error from a TC netlink request or dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetlinkTcError {
    /// Opening a netlink socket/handle failed before any message was sent.
    ConnectFailed(String),
    /// Kernel explicitly reported `-ENODEV`.
    DeviceGone(String),
    /// Kernel explicitly rejected the request with a non-zero `NLMSG_ERROR`
    /// code (other than `-ENODEV`). Guaranteed not to have committed.
    Rejected { code: i32, message: String },
    /// Netlink transport or packet decoding failure.
    Transport(String),
    /// Request timed out; kernel commit state is genuinely unknown.
    TimedOut(String),
}

impl fmt::Display for NetlinkTcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectFailed(m)
            | Self::DeviceGone(m)
            | Self::Transport(m)
            | Self::TimedOut(m) => f.write_str(m),
            Self::Rejected { code, message } => write!(f, "{message} (errno {code})"),
        }
    }
}

impl std::error::Error for NetlinkTcError {}

/// Shared, cheaply cloneable `rtnetlink` client injected into subsystems.
#[derive(Clone, Debug)]
pub struct NetlinkClient {
    timeout: Duration,
}

impl Default for NetlinkClient {
    fn default() -> Self {
        Self { timeout: DEFAULT_NETLINK_TIMEOUT }
    }
}

impl NetlinkClient {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// Verify that `NETLINK_ROUTE` TC qdisc queries succeed in the current netns.
    pub async fn check_netlink_support(&self) -> Result<(), String> {
        self.dump_all_qdiscs()
            .await
            .map(|_| ())
            .map_err(|e| format!("netlink TC preflight failed: {e}"))
    }

    /// Authoritative netlink interface lookup by name, distinguishing confirmed
    /// absence (`Ok(None)` on `ENODEV` or empty dump) from errors (`Err`).
    pub async fn probe_iface_by_name(&self, name: &str) -> Result<Option<SysIface>, String> {
        let handle = create_handle().map_err(|e| format!("create netlink handle failed: {e}"))?;
        let mut links = handle.link().get().match_name(name.to_string()).execute();
        let res = tokio::time::timeout(self.timeout, links.try_next())
            .await
            .map_err(|_| format!("netlink lookup by name '{name}' timed out"))?;
        match res {
            Ok(Some(msg)) => parse_link_message(msg)
                .map(Some)
                .ok_or_else(|| format!("failed to parse netlink link message for '{name}'")),
            Ok(None) => Ok(None),
            Err(rtnetlink::Error::NetlinkError(err)) if err.raw_code() == -libc::ENODEV => Ok(None),
            Err(err) => Err(format!("netlink lookup by name '{name}' failed: {err}")),
        }
    }

    /// Authoritative netlink interface lookup by kernel `ifindex`, distinguishing
    /// confirmed absence (`Ok(None)` on `ENODEV`) from errors (`Err`).
    pub async fn probe_iface_by_index(&self, index: u32) -> Result<Option<SysIface>, String> {
        let handle = create_handle().map_err(|e| format!("create netlink handle failed: {e}"))?;
        let mut links = handle.link().get().match_index(index).execute();
        let res = tokio::time::timeout(self.timeout, links.try_next())
            .await
            .map_err(|_| format!("netlink lookup by ifindex {index} timed out"))?;
        match res {
            Ok(Some(msg)) => parse_link_message(msg)
                .map(Some)
                .ok_or_else(|| format!("failed to parse netlink link message for ifindex {index}")),
            Ok(None) => Ok(None),
            Err(rtnetlink::Error::NetlinkError(err)) if err.raw_code() == -libc::ENODEV => Ok(None),
            Err(err) => Err(format!("netlink lookup by ifindex {index} failed: {err}")),
        }
    }

    /// Dump all qdiscs attached to `ifindex` (or across all interfaces in the
    /// current network namespace when `ifindex == 0`).
    pub async fn dump_qdiscs(&self, ifindex: i32) -> Result<Vec<TcMessage>, NetlinkTcError> {
        let mut msg = TcMessage::default();
        msg.header.index = ifindex;
        self.dump_tc(RouteNetlinkMessage::GetQueueDiscipline(msg), ifindex, "qdisc", |m| match m {
            RouteNetlinkMessage::NewQueueDiscipline(tc) => Some(tc),
            _ => None,
        })
        .await
    }

    /// Dump all qdiscs across every interface in the current network namespace.
    pub async fn dump_all_qdiscs(&self) -> Result<Vec<TcMessage>, NetlinkTcError> {
        self.dump_qdiscs(0).await
    }

    /// Dump traffic classes on `ifindex`, optionally scoped to `parent`.
    pub async fn dump_classes(
        &self,
        ifindex: i32,
        parent: Option<TcHandle>,
    ) -> Result<Vec<TcMessage>, NetlinkTcError> {
        let mut msg = TcMessage::default();
        msg.header.index = ifindex;
        if let Some(p) = parent {
            msg.header.parent = p;
        }
        self.dump_tc(RouteNetlinkMessage::GetTrafficClass(msg), ifindex, "tclass", |m| match m {
            RouteNetlinkMessage::NewTrafficClass(tc) => Some(tc),
            _ => None,
        })
        .await
    }

    /// Dump traffic filters on `ifindex` under `parent`.
    pub async fn dump_filters(
        &self,
        ifindex: i32,
        parent: TcHandle,
    ) -> Result<Vec<TcMessage>, NetlinkTcError> {
        let mut msg = TcMessage::default();
        msg.header.index = ifindex;
        msg.header.parent = parent;
        self.dump_tc(RouteNetlinkMessage::GetTrafficFilter(msg), ifindex, "tfilter", |m| match m {
            RouteNetlinkMessage::NewTrafficFilter(tc) => Some(tc),
            _ => None,
        })
        .await
    }

    /// Send a single TC mutation request (`RTM_{NEW,DEL}{QDISC,TCLASS,TFILTER}`)
    /// with `NLM_F_REQUEST | NLM_F_ACK | flags` and wait for kernel ACK/error.
    pub async fn send_tc_request(
        &self,
        payload: RouteNetlinkMessage,
        flags: u16,
        desc: &str,
    ) -> Result<(), NetlinkTcError> {
        let mut handle = create_handle().map_err(|e| {
            NetlinkTcError::ConnectFailed(format!("create netlink handle failed: {e}"))
        })?;

        let mut req = NetlinkMessage::from(payload);
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK | flags;

        let mut response = handle
            .request(req)
            .map_err(|e| NetlinkTcError::Transport(format!("netlink send {desc} failed: {e}")))?;

        let fut = async {
            while let Some(msg) = response.next().await {
                match msg.payload {
                    NetlinkPayload::Error(err) => {
                        let code = err.raw_code();
                        if code == 0 {
                            continue;
                        }
                        if code == -libc::ENODEV {
                            return Err(NetlinkTcError::DeviceGone(format!(
                                "{desc}: interface disappeared (ENODEV)"
                            )));
                        }
                        return Err(NetlinkTcError::Rejected {
                            code,
                            message: format!("{desc} rejected by kernel: {err}"),
                        });
                    }
                    NetlinkPayload::Done(_) => break,
                    NetlinkPayload::InnerMessage(_) | NetlinkPayload::Noop => {}
                    other => {
                        return Err(NetlinkTcError::Transport(format!(
                            "{desc}: unexpected netlink payload: {other:?}"
                        )));
                    }
                }
            }
            Ok(())
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| NetlinkTcError::TimedOut(format!("{desc} timed out")))?
    }

    async fn dump_tc<F>(
        &self,
        payload: RouteNetlinkMessage,
        ifindex: i32,
        label: &str,
        extract: F,
    ) -> Result<Vec<TcMessage>, NetlinkTcError>
    where
        F: Fn(RouteNetlinkMessage) -> Option<TcMessage>,
    {
        let mut handle = create_handle().map_err(|e| {
            NetlinkTcError::ConnectFailed(format!("create netlink handle failed: {e}"))
        })?;

        let mut req = NetlinkMessage::from(payload);
        req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;

        let mut response = handle.request(req).map_err(|e| {
            NetlinkTcError::Transport(format!(
                "netlink dump {label} (ifindex {ifindex}) failed: {e}"
            ))
        })?;

        let fut = async {
            let mut out = Vec::new();
            while let Some(msg) = response.next().await {
                match msg.payload {
                    NetlinkPayload::InnerMessage(inner) => {
                        if let Some(tc) = extract(inner)
                            && (ifindex == 0 || tc.header.index == ifindex)
                        {
                            out.push(tc);
                        }
                    }
                    NetlinkPayload::Error(err) => {
                        let code = err.raw_code();
                        if code == 0 {
                            continue;
                        }
                        if code == -libc::ENODEV {
                            return Err(NetlinkTcError::DeviceGone(format!(
                                "interface (ifindex {ifindex}) disappeared during netlink {label} dump"
                            )));
                        }
                        return Err(NetlinkTcError::Rejected {
                            code,
                            message: format!(
                                "netlink {label} dump (ifindex {ifindex}) failed: {err}"
                            ),
                        });
                    }
                    NetlinkPayload::Done(_) => break,
                    NetlinkPayload::Noop => {}
                    other => {
                        return Err(NetlinkTcError::Transport(format!(
                            "netlink {label} dump (ifindex {ifindex}) unexpected payload: {other:?}"
                        )));
                    }
                }
            }
            Ok(out)
        };

        tokio::time::timeout(self.timeout, fut).await.map_err(|_| {
            NetlinkTcError::TimedOut(format!("netlink {label} dump (ifindex {ifindex}) timed out"))
        })?
    }
}
