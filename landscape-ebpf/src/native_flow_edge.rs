//! Host-side TC attachment for native container Flow egress.
//!
//! Native containers run unprivileged, so the container-side
//! `redirect_pkg_handler` binary cannot attach TC programs. Instead the
//! landscape daemon enters the container's named network namespace on a
//! dedicated short-lived OS thread (setns is per-thread), loads the embedded
//! `tproxy` skeleton, and attaches `tproxy_ingress` / `route_mode_ingress` to
//! the container's `eth0` ingress.
//!
//! The returned handle keeps the embedded skeleton alive and stores an open
//! file descriptor to the target netns. Detach must also run inside that
//! netns, because libbpf's TC query/detach netlink requests operate on the
//! current thread's network namespace.

use std::{
    fs::File,
    io,
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::{AsFd as _, BorrowedFd},
    path::PathBuf,
};

use landscape_common::system::container::{ContainerFlowEdgeConfig, ContainerFlowEdgeMode};
use libbpf_rs::{
    TC_INGRESS, TcHook, TcHookBuilder,
    skel::{OpenSkel, SkelBuilder},
};
use netlink_packet_route::{
    AddressFamily,
    route::{RouteMessage, RouteProtocol, RouteScope, RouteType},
    rule::{RuleAction, RuleAttribute, RuleHeader, RuleMessage},
};
use nix::sched::{CloneFlags, setns};
use rtnetlink::RouteMessageBuilder;

use crate::{
    bpf_ctx,
    bpf_error::{LandscapeEbpfError, LdEbpfResult},
    landscape::OwnedOpenObject,
    skel::tproxy::{TproxySkel, TproxySkelBuilder},
};

const NATIVE_EDGE_PRIORITY: u32 = 1;
const NATIVE_EDGE_HANDLE: u32 = 1;
const CONTAINER_IFNAME: &str = "eth0";

/// Transparent-proxy fwmark used by `tproxy_ingress` (`skb->mark = 1`).
const TPROXY_MARK: u32 = 1;
const TPROXY_RULE_PRIORITY: u32 = 32765;
const TPROXY_V4_TABLE: u32 = 100;
const TPROXY_V6_TABLE: u32 = 106;
const NETLINK_EEXIST: i32 = -libc::EEXIST;
const NETLINK_ENOENT: i32 = -libc::ENOENT;
const NETLINK_ESRCH: i32 = -libc::ESRCH;

pub struct NativeFlowEdgeHandle {
    netns: File,
    ifindex: u32,
    mode: ContainerFlowEdgeMode,
    program_id: u32,
    _skel: TproxySkel<'static>,
    _backing: OwnedOpenObject,
}

impl NativeFlowEdgeHandle {
    pub async fn detach(self) -> LdEbpfResult<()> {
        tokio::task::spawn_blocking(move || self.detach_sync())
            .await
            .map_err(|error| LandscapeEbpfError::Io(io::Error::other(error.to_string())))?
    }

    fn detach_sync(self) -> LdEbpfResult<()> {
        std::thread::Builder::new()
            .name("ld-ebpf-edge-detach".to_string())
            .spawn(move || self.detach_in_netns())
            .map_err(LandscapeEbpfError::Io)?
            .join()
            .map_err(|_| {
                LandscapeEbpfError::Io(io::Error::other("native flow edge detach thread panicked"))
            })?
    }

    fn detach_in_netns(self) -> LdEbpfResult<()> {
        setns(&self.netns, CloneFlags::CLONE_NEWNET)
            .map_err(|error| LandscapeEbpfError::Io(error.into()))?;

        let mut hook = match self.mode {
            ContainerFlowEdgeMode::Route => {
                native_edge_hook(self._skel.progs.route_mode_ingress.as_fd(), self.ifindex)
            }
            ContainerFlowEdgeMode::Tproxy | ContainerFlowEdgeMode::MultipleTproxy => {
                native_edge_hook(self._skel.progs.tproxy_ingress.as_fd(), self.ifindex)
            }
        };

        let owned_slot = match hook.query() {
            Ok(id) if id == self.program_id => {
                hook.detach()?;
                true
            }
            Ok(id) => {
                tracing::warn!(
                    ifindex = self.ifindex,
                    expected_program_id = self.program_id,
                    actual_program_id = id,
                    "skip native flow edge detach: TC slot belongs to another program"
                );
                false
            }
            Err(error) => {
                tracing::debug!(
                    ifindex = self.ifindex,
                    %error,
                    "native flow edge TC hook already absent"
                );
                true
            }
        };

        if owned_slot && self.mode != ContainerFlowEdgeMode::Route {
            remove_tproxy_policy_routing();
        }
        Ok(())
    }
}

fn native_edge_hook(prog_fd: BorrowedFd<'_>, ifindex: u32) -> TcHook {
    let mut builder = TcHookBuilder::new(prog_fd);
    builder
        .ifindex(ifindex as i32)
        .replace(true)
        .handle(NATIVE_EDGE_HANDLE)
        .priority(NATIVE_EDGE_PRIORITY);
    builder.hook(TC_INGRESS)
}

/// Attach the configured container edge program to `eth0` inside `netns_path`.
pub async fn attach_native_flow_edge(
    netns_path: PathBuf,
    config: ContainerFlowEdgeConfig,
) -> LdEbpfResult<NativeFlowEdgeHandle> {
    tokio::task::spawn_blocking(move || attach_sync(netns_path, config))
        .await
        .map_err(|error| LandscapeEbpfError::Io(io::Error::other(error.to_string())))?
}

fn attach_sync(
    netns_path: PathBuf,
    config: ContainerFlowEdgeConfig,
) -> LdEbpfResult<NativeFlowEdgeHandle> {
    std::thread::Builder::new()
        .name("ld-ebpf-edge-attach".to_string())
        .spawn(move || attach_in_netns(&netns_path, config))
        .map_err(LandscapeEbpfError::Io)?
        .join()
        .map_err(|_| {
            LandscapeEbpfError::Io(io::Error::other("native flow edge attach thread panicked"))
        })?
}

fn netlink_io_error(context: &str, error: impl std::fmt::Display) -> LandscapeEbpfError {
    LandscapeEbpfError::Io(io::Error::other(format!("{context}: {error}")))
}

fn is_netlink_exists(error: &rtnetlink::Error) -> bool {
    matches!(error, rtnetlink::Error::NetlinkError(msg) if msg.raw_code() == NETLINK_EEXIST)
}

fn is_netlink_missing(error: &rtnetlink::Error) -> bool {
    matches!(
        error,
        rtnetlink::Error::NetlinkError(msg)
            if msg.raw_code() == NETLINK_ENOENT || msg.raw_code() == NETLINK_ESRCH
    )
}

fn tproxy_rule_message(family: AddressFamily, table: u32) -> RuleMessage {
    let mut msg = RuleMessage::default();
    msg.header = RuleHeader {
        family,
        table: table as u8,
        action: RuleAction::ToTable,
        ..Default::default()
    };
    msg.attributes = vec![
        RuleAttribute::Priority(TPROXY_RULE_PRIORITY),
        RuleAttribute::FwMark(TPROXY_MARK),
        RuleAttribute::FwMask(TPROXY_MARK),
    ];
    msg
}

fn tproxy_route_v4(lo_ifindex: u32) -> RouteMessage {
    RouteMessageBuilder::<Ipv4Addr>::new()
        .table_id(TPROXY_V4_TABLE)
        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
        .output_interface(lo_ifindex)
        .kind(RouteType::Local)
        .scope(RouteScope::Host)
        .protocol(RouteProtocol::Static)
        .build()
}

fn tproxy_route_v6(lo_ifindex: u32) -> RouteMessage {
    RouteMessageBuilder::<Ipv6Addr>::new()
        .table_id(TPROXY_V6_TABLE)
        .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
        .output_interface(lo_ifindex)
        .kind(RouteType::Local)
        .scope(RouteScope::Host)
        .protocol(RouteProtocol::Static)
        .build()
}

async fn install_tproxy_rule_v4(handle: &rtnetlink::Handle) -> LdEbpfResult<()> {
    let mut req = handle.rule().add().v4();
    *req.message_mut() = tproxy_rule_message(AddressFamily::Inet, TPROXY_V4_TABLE);
    match req.execute().await {
        Ok(()) => Ok(()),
        Err(error) if is_netlink_exists(&error) => Ok(()),
        Err(error) => Err(netlink_io_error("install IPv4 tproxy rule", error)),
    }
}

async fn install_tproxy_rule_v6(handle: &rtnetlink::Handle) -> LdEbpfResult<()> {
    let mut req = handle.rule().add().v6();
    *req.message_mut() = tproxy_rule_message(AddressFamily::Inet6, TPROXY_V6_TABLE);
    match req.execute().await {
        Ok(()) => Ok(()),
        Err(error) if is_netlink_exists(&error) => Ok(()),
        Err(error) => Err(netlink_io_error("install IPv6 tproxy rule", error)),
    }
}

async fn install_tproxy_policy_routing_async(lo_ifindex: u32) -> LdEbpfResult<()> {
    let (connection, handle, _) =
        rtnetlink::new_connection().map_err(|e| netlink_io_error("open rtnetlink", e))?;
    let connection_task = tokio::spawn(connection);

    let result = async {
        handle
            .route()
            .add(tproxy_route_v4(lo_ifindex))
            .replace()
            .execute()
            .await
            .map_err(|e| netlink_io_error("install IPv4 tproxy local route", e))?;
        install_tproxy_rule_v4(&handle).await?;

        if let Err(error) =
            handle.route().add(tproxy_route_v6(lo_ifindex)).replace().execute().await
        {
            tracing::warn!("failed to install IPv6 tproxy local route: {error}");
        } else if let Err(error) = install_tproxy_rule_v6(&handle).await {
            tracing::warn!(%error, "failed to install IPv6 tproxy rule");
        }
        Ok::<(), LandscapeEbpfError>(())
    }
    .await;

    connection_task.abort();
    result
}

async fn remove_tproxy_policy_routing_async(lo_ifindex: u32) {
    let (connection, handle, _) = match rtnetlink::new_connection() {
        Ok(conn) => conn,
        Err(error) => {
            tracing::warn!(%error, "failed to open rtnetlink for tproxy policy cleanup");
            return;
        }
    };
    let connection_task = tokio::spawn(connection);

    for (label, rule) in [
        ("IPv4", tproxy_rule_message(AddressFamily::Inet, TPROXY_V4_TABLE)),
        ("IPv6", tproxy_rule_message(AddressFamily::Inet6, TPROXY_V6_TABLE)),
    ] {
        match handle.rule().del(rule).execute().await {
            Ok(()) => {}
            Err(error) if is_netlink_missing(&error) => {}
            Err(error) => {
                tracing::debug!(%error, "failed to delete {label} tproxy rule during detach");
            }
        }
    }

    for (label, route) in
        [("IPv4", tproxy_route_v4(lo_ifindex)), ("IPv6", tproxy_route_v6(lo_ifindex))]
    {
        match handle.route().del(route).execute().await {
            Ok(()) => {}
            Err(error) if is_netlink_missing(&error) => {}
            Err(error) => {
                tracing::debug!(
                    %error,
                    "failed to delete {label} tproxy local route during detach"
                );
            }
        }
    }

    connection_task.abort();
}

fn install_tproxy_policy_routing() -> LdEbpfResult<()> {
    let lo_ifindex = nix::net::if_::if_nametoindex("lo")
        .map_err(|error| LandscapeEbpfError::Io(error.into()))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .map_err(LandscapeEbpfError::Io)?;
    runtime.block_on(install_tproxy_policy_routing_async(lo_ifindex))
}

fn remove_tproxy_policy_routing() {
    let lo_ifindex = match nix::net::if_::if_nametoindex("lo") {
        Ok(ifindex) => ifindex,
        Err(error) => {
            tracing::debug!(%error, "skip tproxy policy cleanup: lo interface unavailable");
            return;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_io().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::warn!(%error, "failed to create runtime for tproxy policy cleanup");
            return;
        }
    };
    runtime.block_on(remove_tproxy_policy_routing_async(lo_ifindex));
}

fn attach_in_netns(
    netns_path: &std::path::Path,
    config: ContainerFlowEdgeConfig,
) -> LdEbpfResult<NativeFlowEdgeHandle> {
    let netns = File::open(netns_path)?;
    setns(&netns, CloneFlags::CLONE_NEWNET)
        .map_err(|error| LandscapeEbpfError::Io(error.into()))?;

    let ifindex = nix::net::if_::if_nametoindex(CONTAINER_IFNAME)
        .map_err(|error| LandscapeEbpfError::Io(error.into()))?;

    if config.mode != ContainerFlowEdgeMode::Route {
        install_tproxy_policy_routing()?;
    }

    let (backing, object) = OwnedOpenObject::new();
    let builder = TproxySkelBuilder::default();
    let mut open_skel = bpf_ctx!(builder.open(object), "open native container tproxy skeleton")?;

    {
        let rodata = open_skel.maps.rodata_data.as_deref_mut().expect("missing tproxy rodata");
        let proxy_addr: u32 = config.server_addr.into();
        rodata.proxy_addr = proxy_addr.to_be();
        let proxy_ipv6_addr: u128 = config.server_addr_v6.into();
        rodata.proxy_ipv6_addr = proxy_ipv6_addr.to_be_bytes();
        rodata.proxy_port = match config.mode {
            ContainerFlowEdgeMode::MultipleTproxy => 0,
            ContainerFlowEdgeMode::Tproxy | ContainerFlowEdgeMode::Route => {
                config.server_port.to_be()
            }
        };
        rodata.enable_icmp_passthrough = config.enable_icmp_passthrough;
        rodata.icmp_mark_value = config.icmp_mark_value;
    }

    let skel = bpf_ctx!(open_skel.load(), "load native container tproxy skeleton")?;
    let program_id = match config.mode {
        ContainerFlowEdgeMode::Route => {
            let program = &skel.progs.route_mode_ingress;
            let mut hook = native_edge_hook(program.as_fd(), ifindex);
            attach_hook(&mut hook)?;
            hook.query()?
        }
        ContainerFlowEdgeMode::Tproxy | ContainerFlowEdgeMode::MultipleTproxy => {
            let program = &skel.progs.tproxy_ingress;
            let mut hook = native_edge_hook(program.as_fd(), ifindex);
            attach_hook(&mut hook)?;
            hook.query()?
        }
    };

    tracing::info!(
        ifindex,
        mode = ?config.mode,
        program_id,
        "attached native container flow edge TC ingress"
    );

    Ok(NativeFlowEdgeHandle {
        netns,
        ifindex,
        mode: config.mode,
        program_id,
        _skel: skel,
        _backing: backing,
    })
}

fn attach_hook(hook: &mut TcHook) -> LdEbpfResult<()> {
    hook.create()?;
    if let Err(error) = hook.attach() {
        let _ = hook.detach();
        return Err(error.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    struct NetnsGuard(String);

    impl Drop for NetnsGuard {
        fn drop(&mut self) {
            let _ = Command::new("ip").args(["netns", "del", &self.0]).output();
        }
    }

    fn run_checked(args: &[&str]) {
        let output = Command::new(args[0]).args(&args[1..]).output().expect("run command");
        assert!(
            output.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[tokio::test]
    #[ignore = "requires root, iproute2 and bpffs"]
    async fn attaches_and_detaches_programs_on_eth0_ingress() {
        let name = format!("ldet{}", std::process::id());
        let _guard = NetnsGuard(name.clone());
        let _ = Command::new("ip").args(["netns", "del", &name]).output();
        run_checked(&["ip", "netns", "add", &name]);
        run_checked(&["ip", "-n", &name, "link", "set", "lo", "up"]);
        run_checked(&["ip", "-n", &name, "link", "add", "eth0", "type", "dummy"]);
        run_checked(&["ip", "-n", &name, "link", "set", "eth0", "up"]);

        let netns_path = PathBuf::from("/run/netns").join(&name);
        for (mode, expected_program) in [
            (ContainerFlowEdgeMode::Tproxy, "tproxy_ingress"),
            (ContainerFlowEdgeMode::Route, "route_mode_ingr"),
            (ContainerFlowEdgeMode::MultipleTproxy, "tproxy_ingress"),
        ] {
            let config = ContainerFlowEdgeConfig { enable: true, mode, ..Default::default() };
            let handle = attach_native_flow_edge(netns_path.clone(), config)
                .await
                .unwrap_or_else(|error| panic!("attach {mode:?} failed: {error}"));

            let shown = Command::new("tc")
                .args(["-n", &name, "filter", "show", "dev", "eth0", "ingress"])
                .output()
                .expect("tc filter show");
            assert!(
                String::from_utf8_lossy(&shown.stdout).contains(expected_program),
                "expected {expected_program} filter for {mode:?}, got: {}",
                String::from_utf8_lossy(&shown.stdout)
            );

            let rules = Command::new("ip")
                .args(["-n", &name, "-4", "rule", "show"])
                .output()
                .expect("ip rule show");
            let routes = Command::new("ip")
                .args(["-n", &name, "-4", "route", "show", "table", "100"])
                .output()
                .expect("ip route show table 100");
            if mode == ContainerFlowEdgeMode::Route {
                assert!(
                    !String::from_utf8_lossy(&rules.stdout).contains("lookup 100"),
                    "unexpected tproxy rule in Route mode: {}",
                    String::from_utf8_lossy(&rules.stdout)
                );
            } else {
                assert!(
                    String::from_utf8_lossy(&rules.stdout).contains("lookup 100"),
                    "missing tproxy rule for {mode:?}: {}",
                    String::from_utf8_lossy(&rules.stdout)
                );
                assert!(
                    String::from_utf8_lossy(&routes.stdout).contains("local default dev lo"),
                    "missing tproxy local route for {mode:?}: {}",
                    String::from_utf8_lossy(&routes.stdout)
                );
            }

            handle.detach().await.unwrap_or_else(|error| panic!("detach {mode:?} failed: {error}"));

            let shown = Command::new("tc")
                .args(["-n", &name, "filter", "show", "dev", "eth0", "ingress"])
                .output()
                .expect("tc filter show after detach");
            assert!(
                !String::from_utf8_lossy(&shown.stdout).contains(expected_program),
                "filter still attached for {mode:?}: {}",
                String::from_utf8_lossy(&shown.stdout)
            );
            let rules_after = Command::new("ip")
                .args(["-n", &name, "-4", "rule", "show"])
                .output()
                .expect("ip rule show after detach");
            let routes_after = Command::new("ip")
                .args(["-n", &name, "-4", "route", "show", "table", "100"])
                .output()
                .expect("ip route show table 100 after detach");
            assert!(
                !String::from_utf8_lossy(&rules_after.stdout).contains("lookup 100"),
                "tproxy rule still present after detach for {mode:?}: {}",
                String::from_utf8_lossy(&rules_after.stdout)
            );
            assert!(
                !String::from_utf8_lossy(&routes_after.stdout).contains("local default dev lo"),
                "tproxy local route still present after detach for {mode:?}: {}",
                String::from_utf8_lossy(&routes_after.stdout)
            );
        }
    }
}
