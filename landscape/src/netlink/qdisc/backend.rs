//! Native `rtnetlink` TC execution, typed live-state readback, and root
//! ownership checks.

use std::fmt;

use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::tc::TcHandle;

use super::model::Object;
use super::nla::{
    ETH_P_ALL, LiveClass, LiveFilter, LiveFwFilter, LiveHtbClass, LiveQdisc, ROOT_HTB_HANDLE,
    TC_LINKLAYER_ETHERNET, TC_LINKLAYER_UNAWARE, build_del_class_message, build_del_filter_message,
    build_del_qdisc_message, build_tc_message, class_handle, parse_class_message,
    parse_filter_message, parse_qdisc_message,
};
use super::reconcile::IfaceIdentity;
use crate::netlink::client::{NetlinkClient, NetlinkTcError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdentityStatus {
    Match,
    Gone,
    Changed(String),
    ProbeError(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VerifyError {
    Transient(String),
    DeviceGone(String),
    IdentityChanged(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transient(msg) => write!(f, "transient tc/netlink error: {msg}"),
            Self::DeviceGone(msg) => write!(f, "interface disappeared: {msg}"),
            Self::IdentityChanged(msg) => write!(f, "interface identity changed: {msg}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TcExecError {
    DeviceGone(String),
    Failed(String),
}

impl fmt::Display for TcExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceGone(msg) | Self::Failed(msg) => f.write_str(msg),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcAction {
    Add,
    Change,
    Del,
}

impl fmt::Display for TcAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Add => f.write_str("add"),
            Self::Change => f.write_str("change"),
            Self::Del => f.write_str("del"),
        }
    }
}

fn map_dump_err(err: NetlinkTcError) -> VerifyError {
    match err {
        NetlinkTcError::DeviceGone(m) => VerifyError::DeviceGone(m),
        NetlinkTcError::ConnectFailed(m)
        | NetlinkTcError::Transport(m)
        | NetlinkTcError::TimedOut(m) => VerifyError::Transient(m),
        NetlinkTcError::Rejected { code, message } => {
            VerifyError::Transient(format!("{message} (errno {code})"))
        }
    }
}

fn map_exec_err(err: NetlinkTcError) -> TcExecError {
    match err {
        NetlinkTcError::DeviceGone(m) => TcExecError::DeviceGone(m),
        NetlinkTcError::ConnectFailed(m)
        | NetlinkTcError::Transport(m)
        | NetlinkTcError::TimedOut(m) => TcExecError::Failed(m),
        NetlinkTcError::Rejected { code, message } => {
            TcExecError::Failed(format!("{message} (errno {code})"))
        }
    }
}

#[async_trait::async_trait]
pub(crate) trait TcBackend: Send + Sync {
    async fn check_tc_support(&self) -> Result<(), String>;
    async fn verify_identity(&self, id: &IfaceIdentity) -> IdentityStatus;
    async fn apply_object(
        &self,
        id: &IfaceIdentity,
        action: TcAction,
        obj: &Object,
    ) -> Result<(), TcExecError>;
    async fn delete_stale_qdisc(
        &self,
        id: &IfaceIdentity,
        parent: TcHandle,
        handle: TcHandle,
    ) -> Result<(), TcExecError>;
    async fn delete_stale_class(
        &self,
        id: &IfaceIdentity,
        parent: TcHandle,
        handle: TcHandle,
    ) -> Result<(), TcExecError>;
    #[allow(clippy::too_many_arguments)]
    async fn delete_stale_filter(
        &self,
        id: &IfaceIdentity,
        parent: TcHandle,
        pref: u16,
        protocol: u16,
        chain: u32,
        kind: &str,
        handle: TcHandle,
    ) -> Result<(), TcExecError>;
    async fn list_qdiscs(&self, id: &IfaceIdentity) -> Result<Vec<LiveQdisc>, VerifyError>;
    async fn list_classes(
        &self,
        id: &IfaceIdentity,
        parent: Option<TcHandle>,
    ) -> Result<Vec<LiveClass>, VerifyError>;
    async fn list_filters(
        &self,
        id: &IfaceIdentity,
        parent: TcHandle,
    ) -> Result<Vec<LiveFilter>, VerifyError>;
}

#[derive(Clone, Default)]
pub(crate) struct RealTcBackend {
    client: NetlinkClient,
}

impl RealTcBackend {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_client(client: NetlinkClient) -> Self {
        Self { client }
    }
}

#[async_trait::async_trait]
impl TcBackend for RealTcBackend {
    async fn check_tc_support(&self) -> Result<(), String> {
        self.client.check_netlink_support().await
    }

    async fn verify_identity(&self, id: &IfaceIdentity) -> IdentityStatus {
        match self.client.probe_iface_by_name(&id.name).await {
            Ok(Some(dev)) if dev.index == id.index => IdentityStatus::Match,
            Ok(Some(dev)) => IdentityStatus::Changed(format!(
                "interface '{}' ifindex changed from {} to {}",
                id.name, id.index, dev.index
            )),
            Ok(None) => match self.client.probe_iface_by_index(id.index).await {
                Ok(None) => IdentityStatus::Gone,
                Ok(Some(renamed)) => IdentityStatus::Changed(format!(
                    "interface '{}' (ifindex {}) was renamed to '{}'",
                    id.name, id.index, renamed.iface_name
                )),
                Err(err) => IdentityStatus::ProbeError(err),
            },
            Err(err) => IdentityStatus::ProbeError(err),
        }
    }

    async fn apply_object(
        &self,
        id: &IfaceIdentity,
        action: TcAction,
        obj: &Object,
    ) -> Result<(), TcExecError> {
        let (install, flags) = match action {
            TcAction::Add => (true, NLM_F_CREATE | NLM_F_EXCL),
            TcAction::Change => (true, 0),
            TcAction::Del => (false, 0),
        };
        let msg = build_tc_message(id.index as i32, install, obj);
        let desc = format!("tc {action} {:?} on '{}' (ifindex {})", obj.key(), id.name, id.index);
        self.client.send_tc_request(msg, flags, &desc).await.map_err(map_exec_err)
    }

    async fn delete_stale_qdisc(
        &self,
        id: &IfaceIdentity,
        parent: TcHandle,
        handle: TcHandle,
    ) -> Result<(), TcExecError> {
        let msg = build_del_qdisc_message(id.index as i32, parent, handle);
        let desc = format!(
            "tc del stale qdisc {handle} (parent {parent}) on '{}' (ifindex {})",
            id.name, id.index
        );
        self.client.send_tc_request(msg, 0, &desc).await.map_err(map_exec_err)
    }

    async fn delete_stale_class(
        &self,
        id: &IfaceIdentity,
        parent: TcHandle,
        handle: TcHandle,
    ) -> Result<(), TcExecError> {
        let msg = build_del_class_message(id.index as i32, parent, handle);
        let desc = format!(
            "tc del stale class {handle} (parent {parent}) on '{}' (ifindex {})",
            id.name, id.index
        );
        self.client.send_tc_request(msg, 0, &desc).await.map_err(map_exec_err)
    }

    #[allow(clippy::too_many_arguments)]
    async fn delete_stale_filter(
        &self,
        id: &IfaceIdentity,
        parent: TcHandle,
        pref: u16,
        protocol: u16,
        chain: u32,
        kind: &str,
        handle: TcHandle,
    ) -> Result<(), TcExecError> {
        let msg =
            build_del_filter_message(id.index as i32, parent, pref, protocol, chain, kind, handle);
        let desc = format!(
            "tc del stale filter pref {pref} chain {chain} on '{}' (ifindex {})",
            id.name, id.index
        );
        self.client.send_tc_request(msg, 0, &desc).await.map_err(map_exec_err)
    }

    async fn list_qdiscs(&self, id: &IfaceIdentity) -> Result<Vec<LiveQdisc>, VerifyError> {
        let msgs = self.client.dump_qdiscs(id.index as i32).await.map_err(map_dump_err)?;
        Ok(msgs.iter().map(parse_qdisc_message).collect())
    }

    async fn list_classes(
        &self,
        id: &IfaceIdentity,
        parent: Option<TcHandle>,
    ) -> Result<Vec<LiveClass>, VerifyError> {
        let msgs = self.client.dump_classes(id.index as i32, parent).await.map_err(map_dump_err)?;
        Ok(msgs.iter().map(parse_class_message).collect())
    }

    async fn list_filters(
        &self,
        id: &IfaceIdentity,
        parent: TcHandle,
    ) -> Result<Vec<LiveFilter>, VerifyError> {
        let msgs = self.client.dump_filters(id.index as i32, parent).await.map_err(map_dump_err)?;
        Ok(msgs.iter().map(parse_filter_message).collect())
    }
}

pub(crate) fn managed_qdiscs(mut rows: Vec<LiveQdisc>) -> Vec<LiveQdisc> {
    rows.retain(
        |r| !matches!(r, LiveQdisc::Other { kind, .. } if kind == "clsact" || kind == "ingress"),
    );
    rows
}

/// True iff the live qdisc list contains Landscape's magic root HTB
/// (`0x4c53:` + `default 0x4cff`) with expected baseline parameters.
pub(crate) fn has_managed_root_htb(rows: &[LiveQdisc]) -> bool {
    rows.iter().any(|r| matches!(r, LiveQdisc::RootHtb(root) if root.is_landscape_owned()))
}

/// True iff the live qdisc list contains any root qdisc carrying Landscape's
/// dedicated `0x4c53:` major handle (regardless of parameters), so degraded or
/// altered `4c53:` roots fail closed instead of falsely reporting `Removed`.
pub(crate) fn has_landscape_root_handle(rows: &[LiveQdisc]) -> bool {
    rows.iter().any(|r| match r {
        LiveQdisc::RootHtb(root) => root.handle.major == ROOT_HTB_HANDLE.major,
        LiveQdisc::Cake(c) => c.parent == TcHandle::ROOT && c.handle.major == ROOT_HTB_HANDLE.major,
        LiveQdisc::DefaultLeaf { parent, handle, .. } | LiveQdisc::Other { parent, handle, .. } => {
            *parent == TcHandle::ROOT && handle.major == ROOT_HTB_HANDLE.major
        }
        LiveQdisc::MqRoot { handle, .. } => handle.major == ROOT_HTB_HANDLE.major,
    })
}

pub(crate) fn unconfigured(rows: &[LiveQdisc], device_confirmed_present: bool) -> bool {
    if rows.is_empty() {
        return device_confirmed_present;
    }
    matches!(
        rows,
        [LiveQdisc::DefaultLeaf { handle, parent, .. }]
            if *parent == TcHandle::ROOT && *handle == TcHandle::UNSPEC
    )
}

/// Only the kernel-created `mq` layout whose implicit default leaves all keep
/// handle `0:`. Manual `mq` hierarchies or non-default children fail closed.
pub(crate) fn implicit_mq(rows: &[LiveQdisc], classes: &[LiveClass]) -> bool {
    if classes.is_empty() || rows.is_empty() || rows.len() > classes.len() + 1 {
        return false;
    }
    let root_ok = rows
        .iter()
        .filter(|r| {
            matches!(
                r,
                LiveQdisc::MqRoot { handle, has_options: false } if *handle == TcHandle::UNSPEC
            )
        })
        .count()
        == 1;
    if !root_ok {
        return false;
    }
    let active_queues = rows.len() - 1;
    let classes_ok = (1..=classes.len()).all(|i| {
        let Ok(minor) = u16::try_from(i) else {
            return false;
        };
        let expected_handle = TcHandle { major: 0, minor };
        classes.iter().any(|c| {
            matches!(
                c,
                LiveClass::Mq { handle, parent }
                    if *parent == TcHandle::ROOT && *handle == expected_handle
            )
        })
    });
    if !classes_ok {
        return false;
    }
    (1..=active_queues).all(|i| {
        let Ok(minor) = u16::try_from(i) else {
            return false;
        };
        let expected_parent = TcHandle { major: 0, minor };
        rows.iter().any(|r| {
            matches!(
                r,
                LiveQdisc::DefaultLeaf { handle, parent, .. }
                    if *parent == expected_parent && *handle == TcHandle::UNSPEC
            )
        })
    })
}

pub(crate) async fn available(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
    rows: &[LiveQdisc],
    device_confirmed_present: bool,
) -> Result<bool, VerifyError> {
    if rows.iter().any(|r| matches!(r, LiveQdisc::MqRoot { .. })) {
        return Ok(implicit_mq(rows, &backend.list_classes(id, None).await?));
    }
    Ok(unconfigured(rows, device_confirmed_present))
}

pub(crate) fn live_class_matches(parsed: &LiveHtbClass, id: u16, rate_kbps: u32) -> bool {
    let bytes = u64::from(rate_kbps) * 125;
    let top_level = parsed.parent == ROOT_HTB_HANDLE || parsed.parent == TcHandle::ROOT;
    let linklayer_ok =
        parsed.linklayer == TC_LINKLAYER_ETHERNET || parsed.linklayer == TC_LINKLAYER_UNAWARE;
    bytes > 0
        && top_level
        && !parsed.has_unknown_options
        && parsed.handle == class_handle(id)
        && parsed.rate == bytes
        && parsed.ceil == bytes
        && parsed.prio == 0
        && parsed.level == 0
        && parsed.mpu_rate == 0
        && parsed.mpu_ceil == 0
        && parsed.overhead_rate == 0
        && parsed.overhead_ceil == 0
        && parsed.cell_log_rate == 0
        && parsed.cell_log_ceil == 0
        && linklayer_ok
}

pub(crate) fn live_filter_matches(parsed: &LiveFwFilter, id: u16) -> bool {
    parsed.protocol == ETH_P_ALL
        && parsed.chain == 0
        && parsed.pref == id
        && parsed.mark == u32::from(id)
        && parsed.mask == 0xffff_ffff
        && parsed.classid == class_handle(id)
        && !parsed.has_indev
        && !parsed.has_actions
}

pub(crate) async fn verify_identity_or_err(
    backend: &dyn TcBackend,
    id: &IfaceIdentity,
) -> Result<(), VerifyError> {
    match backend.verify_identity(id).await {
        IdentityStatus::Match => Ok(()),
        IdentityStatus::Gone => Err(VerifyError::DeviceGone(format!(
            "interface '{}' (ifindex {}) does not exist",
            id.name, id.index
        ))),
        IdentityStatus::Changed(reason) => Err(VerifyError::IdentityChanged(reason)),
        IdentityStatus::ProbeError(err) => Err(VerifyError::Transient(err)),
    }
}
