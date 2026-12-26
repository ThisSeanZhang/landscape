//! Bridge between [`EbpfRuntime`] and the narrow capability traits
//! defined in `landscape-common`.
//!
//! Each consumer-facing trait gets one `Ebpf*` implementation here that
//! captures the runtime (a cheap bundle of `Arc`s) and delegates to the
//! internal Phase-1 APIs.  Attached dataplane state crosses the
//! boundary as `Box<dyn DataplaneGuard>`: dropping it tears the state
//! down.

use landscape_common::domain::ddns::IpFamily;
use landscape_common::route::{RouteTargetInfo, WanRouteTarget};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::maps;
use crate::runtime::EbpfRuntime;
use landscape_common::domain::flow::dataplane::FlowRuleDataplane;
use landscape_common::domain::lan::ipv6::dataplane::Ip6DaoFilterDataplane;
use landscape_common::domain::lan::mac_binding::MacBindingDataplane;
use landscape_common::domain::lan::route::dataplane::LanRouteDataplane;
use landscape_common::domain::wan::firewall::dataplane::FirewallDataplane;
use landscape_common::domain::wan::nat::dataplane::NatDataplane;
use landscape_common::domain::wan::route::dataplane::WanRouteDataplane;
use landscape_common::ebpf::DataplaneGuard;
use landscape_common::net::MacAddr;
use landscape_common::route::dataplane::{
    PublishError, PublishOutcome, RouteTableDataplane, WanTargetBatch,
};

// ─────────────────────────────────────────────────────────────────────────
// Guard impls: every attach-style handle is a valid opaque guard.
// ─────────────────────────────────────────────────────────────────────────

impl DataplaneGuard for crate::stages::firewall::FirewallHandle {}
impl DataplaneGuard for crate::stages::nat4::Nat4Handle {}
impl DataplaneGuard for crate::stages::nat6::Nat6Handle {}
impl DataplaneGuard for crate::stages::mss::MssHandle {}
impl DataplaneGuard for crate::pppoe::pppoe_handle::PppoeHandle {}
impl DataplaneGuard for crate::dao_ns::TcLanDaoHandle {}
impl DataplaneGuard for crate::chain::tc_wan_route::TcWanRouteHandle {}
impl DataplaneGuard for crate::chain::xdp_wan_route::XdpWanRouteHandle {}

// ─────────────────────────────────────────────────────────────────────────
// Firewall
// ─────────────────────────────────────────────────────────────────────────

pub struct EbpfFirewallDataplane {
    rt: Arc<EbpfRuntime>,
}

impl EbpfFirewallDataplane {
    pub(crate) fn new(rt: Arc<EbpfRuntime>) -> Self {
        Self { rt }
    }
}

impl FirewallDataplane for EbpfFirewallDataplane {
    fn sync_blacklist(
        &self,
        new_ips: Vec<landscape_common::domain::flow::ip_mark::IpConfig>,
        old_ips: Vec<landscape_common::domain::flow::ip_mark::IpConfig>,
    ) {
        maps::firewall::sync_firewall_blacklist(&self.rt.paths, new_ips, old_ips);
    }
}

// ─────────────────────────────────────────────────────────────────────────
// NAT
// ─────────────────────────────────────────────────────────────────────────

pub struct EbpfNatDataplane {
    rt: Arc<EbpfRuntime>,
}

impl EbpfNatDataplane {
    pub(crate) fn new(rt: Arc<EbpfRuntime>) -> Self {
        Self { rt }
    }
}

pub(crate) fn sync_static_nat6_with<R, I>(reconcile: R, invalidate_v6_wan_pins: I) -> bool
where
    R: FnOnce() -> Result<maps::nat::ReconcileOutcome, maps::nat::ReconcileError>,
    I: FnOnce(),
{
    match reconcile() {
        Ok(maps::nat::ReconcileOutcome::Updated) => {
            invalidate_v6_wan_pins();
            true
        }
        Ok(maps::nat::ReconcileOutcome::Unchanged) => true,
        Err(maps::nat::ReconcileError::Read(e)) => {
            tracing::error!("read static nat6 map error: {e:?}");
            false
        }
        Err(maps::nat::ReconcileError::Write(e)) => {
            tracing::error!(
                "write static nat6 map error (defensively retiring IPv6 WAN pins): {e:?}"
            );
            invalidate_v6_wan_pins();
            false
        }
    }
}

impl NatDataplane for EbpfNatDataplane {
    fn sync_static_nat4(
        &self,
        _configs: &[landscape_common::domain::static_nat::config4::RuntimeStaticNatMappingV4Config],
    ) {
        // The NAT4 stage reload drops and re-attaches `Nat4Handle`, which
        // retires that link's IPv4 WAN pins via `forget_wan_family` after
        // detaching old ingress programs.
        self.rt.notify_static_nat4();
    }

    fn sync_static_nat6(
        &self,
        configs: &[landscape_common::domain::static_nat::config6::RuntimeStaticNatMappingV6Config],
    ) -> bool {
        sync_static_nat6_with(
            || maps::nat::reconcile_static_nat6_map(&self.rt.paths, configs),
            || {
                self.rt
                    .route_cache()
                    .forget_wan_pins_for_family(crate::chain::stage::StageFamily::V6);
            },
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────
// LAN route chains
// ─────────────────────────────────────────────────────────────────────────

pub struct EbpfLanRouteDataplane {
    rt: Arc<EbpfRuntime>,
}

impl EbpfLanRouteDataplane {
    pub(crate) fn new(rt: Arc<EbpfRuntime>) -> Self {
        Self { rt }
    }
}

impl LanRouteDataplane for EbpfLanRouteDataplane {
    fn set_redirect_able(&self, ifindex: u32, able: bool) {
        self.rt.route_cache().sync_xdp_redirect_able_with(ifindex, able, || {
            maps::redirect_able::set_xdp_redirect_able(&self.rt.paths, ifindex, able)
        });
    }

    fn del_redirect_able(&self, ifindex: u32) {
        self.rt.route_cache().sync_xdp_redirect_able_with(ifindex, false, || {
            maps::redirect_able::del_xdp_redirect_able(&self.rt.paths, ifindex)
        });
    }
}

// ─────────────────────────────────────────────────────────────────────────
// LAN IPv6 DAD observer
// ─────────────────────────────────────────────────────────────────────────

pub struct EbpfIp6DaoFilterDataplane {
    rt: Arc<EbpfRuntime>,
}

impl EbpfIp6DaoFilterDataplane {
    pub(crate) fn new(rt: Arc<EbpfRuntime>) -> Self {
        Self { rt }
    }
}

impl Ip6DaoFilterDataplane for EbpfIp6DaoFilterDataplane {
    fn install_tc_dao(&self, ifindex: u32) -> Result<Box<dyn DataplaneGuard>, String> {
        crate::dao_ns::init_tc_lan_dao(&self.rt, ifindex)
            .map(|handle| Box::new(handle) as Box<dyn DataplaneGuard>)
            .map_err(|e| e.to_string())
    }
}

// ─────────────────────────────────────────────────────────────────────────
// WAN route chains
// ─────────────────────────────────────────────────────────────────────────

pub struct EbpfWanRouteDataplane {
    rt: Arc<EbpfRuntime>,
}

impl EbpfWanRouteDataplane {
    pub(crate) fn new(rt: Arc<EbpfRuntime>) -> Self {
        Self { rt }
    }
}

impl WanRouteDataplane for EbpfWanRouteDataplane {
    fn install_xdp_route(
        &self,
        ifindex: u32,
        has_eth_header: bool,
    ) -> Result<Box<dyn DataplaneGuard>, String> {
        crate::chain::xdp_wan_route::init_xdp_wan_route(&self.rt, ifindex, has_eth_header)
            .map(|handle| Box::new(handle) as Box<dyn DataplaneGuard>)
            .map_err(|e| e.to_string())
    }

    fn install_tc_route(
        &self,
        ifindex: u32,
        has_eth_header: bool,
        xdp_handoff_enabled: bool,
    ) -> Result<Box<dyn DataplaneGuard>, String> {
        crate::chain::tc_wan_route::init_tc_wan_route(
            &self.rt,
            ifindex,
            has_eth_header,
            xdp_handoff_enabled,
        )
        .map(|handle| Box::new(handle) as Box<dyn DataplaneGuard>)
        .map_err(|e| e.to_string())
    }

    fn set_redirect_able(&self, ifindex: u32, able: bool) {
        self.rt.route_cache().sync_xdp_redirect_able_with(ifindex, able, || {
            maps::redirect_able::set_xdp_redirect_able(&self.rt.paths, ifindex, able)
        });
    }

    fn del_redirect_able(&self, ifindex: u32) {
        self.rt.route_cache().sync_xdp_redirect_able_with(ifindex, false, || {
            maps::redirect_able::del_xdp_redirect_able(&self.rt.paths, ifindex)
        });
    }
}

// ─────────────────────────────────────────────────────────────────────────
// System route table
// ─────────────────────────────────────────────────────────────────────────

pub struct EbpfRouteTableDataplane {
    rt: Arc<EbpfRuntime>,
    last_policy_chains: Mutex<BTreeSet<u16>>,
    installed_v4: AtomicBool,
    installed_v6: AtomicBool,
}

impl EbpfRouteTableDataplane {
    pub(crate) fn new(rt: Arc<EbpfRuntime>) -> Self {
        Self {
            rt,
            last_policy_chains: Mutex::new(BTreeSet::new()),
            installed_v4: AtomicBool::new(false),
            installed_v6: AtomicBool::new(false),
        }
    }
}

#[async_trait::async_trait]
impl RouteTableDataplane for EbpfRouteTableDataplane {
    fn add_lan_route(&self, info: landscape_common::route::LanRouteInfo) {
        maps::route::add_lan_route(&self.rt.paths, self.rt.route_cache(), info);
    }

    fn del_lan_route(&self, info: landscape_common::route::LanRouteInfo) {
        maps::route::del_lan_route(&self.rt.paths, info);
    }

    async fn replace_wan_targets(
        &self,
        batch: &WanTargetBatch,
    ) -> Result<PublishOutcome, PublishError> {
        maps::route::replace_wan_route_targets(&self.rt.paths, batch).await
    }

    async fn sync_kernel_default_ipv4(
        &self,
        nexthops: &[landscape_common::route::RouteTargetInfo],
    ) -> bool {
        sync_default("-4", &self.installed_v4, nexthops).await
    }

    async fn sync_kernel_default_ipv6(&self, nexthops: &[RouteTargetInfo]) -> bool {
        sync_default("-6", &self.installed_v6, nexthops).await
    }

    async fn kernel_default_missing(&self, family: IpFamily, expected: &[RouteTargetInfo]) -> bool {
        let family = match family {
            IpFamily::Ipv4 => "-4",
            IpFamily::Ipv6 => "-6",
        };
        let Some(rows) = read_defaults(family, "main").await else { return false };
        default_missing(&rows, expected)
    }

    async fn kernel_wan_policy_ipv4_missing(&self, expected: &[WanRouteTarget]) -> bool {
        let Some(rows) = read_defaults("-4", "all").await else { return false };
        expected.iter().any(|target| {
            let Some(table) = crate::wan_policy_route::skip_route_table_id(target.link_chain_id)
            else {
                return false;
            };
            let table = table.to_string();
            !rows.iter().any(|row| {
                row["table"] == table
                    && hop_matches(row, &target.info)
                    && (target.info.iface_ip.is_unspecified()
                        || row["prefsrc"] == target.info.iface_ip.to_string())
            })
        })
    }

    async fn sync_kernel_wan_policy_ipv4(
        &self,
        targets: &[landscape_common::route::WanRouteTarget],
    ) -> bool {
        crate::wan_policy_route::sync_kernel_wan_policy_ipv4(targets, &self.last_policy_chains)
            .await
    }

    fn invalidate_lan_cache(&self) {
        self.rt.route_cache().invalidate_lan();
    }

    fn invalidate_wan_link_cache(&self, family: IpFamily, link_chain_id: u16) {
        let stage_family = match family {
            IpFamily::Ipv4 => crate::chain::stage::StageFamily::V4,
            IpFamily::Ipv6 => crate::chain::stage::StageFamily::V6,
        };
        self.rt.route_cache().forget_wan_family(stage_family, link_chain_id);
    }
}

// Local routing protocol number used to distinguish managed main-table
// defaults from boot, RA, DHCP and administrator-installed routes.
const LANDSCAPE_ROUTE_PROTO: &str = "241";

async fn sync_default(family: &str, installed: &AtomicBool, hops: &[RouteTargetInfo]) -> bool {
    // The single writer only withdraws routes it has installed. The protocol
    // filter also protects a replacement installed by another manager.
    if hops.is_empty() && !installed.load(Ordering::Relaxed) {
        return true;
    }
    let args = if hops.is_empty() {
        [
            family,
            "route",
            "flush",
            "table",
            "main",
            "proto",
            LANDSCAPE_ROUTE_PROTO,
            "exact",
            "default",
        ]
        .map(String::from)
        .to_vec()
    } else if family == "-4" {
        kernel_default_ipv4_args(hops)
    } else {
        kernel_default_ipv6_args(hops)
    };
    if !run_kernel_default_sync(family, &args).await {
        return false;
    }
    installed.store(!hops.is_empty(), Ordering::Relaxed);
    true
}

async fn read_defaults(family: &str, table: &str) -> Option<Vec<serde_json::Value>> {
    let output = tokio::process::Command::new("ip")
        .args(["-j", "-N", family, "route", "show", "table", table, "exact", "default"])
        .output()
        .await
        .inspect_err(|err| tracing::warn!(family, table, %err, "cannot run ip route show"))
        .ok()?;
    if !output.status.success() {
        tracing::warn!(family, table, stderr = %String::from_utf8_lossy(&output.stderr), "ip route show failed");
        return None;
    }
    serde_json::from_slice(&output.stdout)
        .inspect_err(|err| tracing::warn!(family, table, %err, "invalid ip route JSON"))
        .ok()
}

fn hop_matches(row: &serde_json::Value, expected: &RouteTargetInfo) -> bool {
    row["dev"] == expected.iface_name
        && if expected.dev_only_nexthop {
            row.get("gateway").is_none()
        } else {
            row["gateway"] == expected.gateway_ip.to_string()
        }
}

fn default_missing(rows: &[serde_json::Value], expected: &[RouteTargetInfo]) -> bool {
    let Some(first) = expected.first() else { return false };
    // ip route replace without an explicit metric uses 0 for v4 and 1024 for v6.
    let metric = if first.iface_ip.is_ipv6() { 1024 } else { 0 };
    let mut hops = Vec::new();
    let mut external = false;
    for row in rows {
        if row.get("from").is_some() || row["metric"].as_u64().unwrap_or(0) != metric {
            continue;
        }
        if row["protocol"] != LANDSCAPE_ROUTE_PROTO {
            external = true;
            continue;
        }
        // Accept both a single multipath object and one row per nexthop.
        if let Some(paths) = row["nexthops"].as_array() {
            hops.extend(paths);
        } else {
            hops.push(row);
        }
    }
    if hops.is_empty() {
        return !external;
    }
    if hops.len() != expected.len() {
        return true;
    }
    for target in expected {
        let Some(index) = hops.iter().position(|row| hop_matches(row, target)) else { return true };
        hops.swap_remove(index);
    }
    false
}

/// Run `ip` for one family's kernel default route, logging the command and
/// any failure. Returns `true` only on success so the caller retries.
async fn run_kernel_default_sync(family: &str, args: &[String]) -> bool {
    tracing::info!("sync kernel default {family} route: {}", args.join(" "));
    match tokio::process::Command::new("ip").args(args).output().await {
        Ok(output) if output.status.success() => true,
        Ok(output) => {
            tracing::error!(
                "sync kernel default {family} route failed: {:?}",
                String::from_utf8_lossy(&output.stderr)
            );
            false
        }
        Err(e) => {
            tracing::error!("sync kernel default {family} route failed: {e:?}");
            false
        }
    }
}

/// Build the `ip` arguments for a kernel default route:
/// `<prefix> nexthop via G dev I weight W ...`. Point-to-point nexthops
/// marked `dev_only_nexthop` omit the `via` gateway. The slice is
/// non-empty: an empty target set is a no-op handled before this call.
fn kernel_default_route_args(
    prefix: &[&str],
    nexthops: &[landscape_common::route::RouteTargetInfo],
) -> Vec<String> {
    let mut args: Vec<String> = prefix.iter().map(|arg| (*arg).to_string()).collect();
    args.extend(["proto".to_string(), LANDSCAPE_ROUTE_PROTO.to_string()]);
    if let Some(mtu) = nexthops.iter().filter_map(|n| n.mtu).filter(|&m| m > 0).min() {
        args.push("mtu".to_string());
        args.push(mtu.to_string());
    }
    for nexthop in nexthops {
        args.push("nexthop".to_string());
        if nexthop.dev_only_nexthop {
            args.push("dev".to_string());
        } else {
            args.push("via".to_string());
            args.push(nexthop.gateway_ip.to_string());
            args.push("dev".to_string());
        }
        args.push(nexthop.iface_name.clone());
        args.push("weight".to_string());
        args.push(nexthop.weight.to_string());
    }
    args
}

/// Build the `ip` arguments for the kernel IPv4 default route.
fn kernel_default_ipv4_args(nexthops: &[landscape_common::route::RouteTargetInfo]) -> Vec<String> {
    kernel_default_route_args(&["route", "replace", "default"], nexthops)
}

/// Build the `ip` arguments for the kernel IPv6 default route.
fn kernel_default_ipv6_args(nexthops: &[landscape_common::route::RouteTargetInfo]) -> Vec<String> {
    kernel_default_route_args(&["-6", "route", "replace", "default"], nexthops)
}

// ─────────────────────────────────────────────────────────────────────────
// Flow rules
// ─────────────────────────────────────────────────────────────────────────

pub struct EbpfFlowRuleDataplane {
    rt: Arc<EbpfRuntime>,
}

impl EbpfFlowRuleDataplane {
    pub(crate) fn new(rt: Arc<EbpfRuntime>) -> Self {
        Self { rt }
    }
}

impl FlowRuleDataplane for EbpfFlowRuleDataplane {
    fn sync_flow_matches(&self, configs: &[landscape_common::domain::flow::RuntimeFlowConfig]) {
        if let Err(e) =
            maps::flow::reconcile_flow_match_map(&self.rt.paths, self.rt.route_cache(), configs)
        {
            tracing::error!("reconcile flow match map error: {e:?}");
        }
    }

    fn set_dst_ip_marks(
        &self,
        flow_id: u32,
        ips: Vec<landscape_common::domain::flow::ip_mark::IpMarkInfo>,
    ) {
        maps::flow_wanip::add_wan_ip_mark(&self.rt.paths, flow_id, ips);
    }

    fn set_dst_port_marks(
        &self,
        flow_id: u32,
        ports: Vec<landscape_common::domain::flow::ip_mark::PortMarkInfo>,
    ) {
        maps::flow_wanip::set_dst_port_marks(&self.rt.paths, flow_id, ports);
    }

    fn invalidate_lan_cache(&self) {
        self.rt.route_cache().invalidate_lan();
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Neighbor MAC learning
// ─────────────────────────────────────────────────────────────────────────

pub struct EbpfMacBindingDataplane {
    rt: Arc<EbpfRuntime>,
}

impl EbpfMacBindingDataplane {
    pub(crate) fn new(rt: Arc<EbpfRuntime>) -> Self {
        Self { rt }
    }
}

impl MacBindingDataplane for EbpfMacBindingDataplane {
    fn learn_ipv4(&self, ifindex: u32, ip: std::net::Ipv4Addr, mac: MacAddr, dev_mac: MacAddr) {
        if let Err(e) = self.rt.vmac.learn(ifindex, ip.into(), mac, dev_mac) {
            tracing::error!("upsert ipv4 ip_mac binding error: {e:?}");
        }
    }

    fn learn_ipv6(&self, ifindex: u32, ip: std::net::Ipv6Addr, mac: MacAddr, dev_mac: MacAddr) {
        if let Err(e) = self.rt.vmac.learn(ifindex, ip.into(), mac, dev_mac) {
            tracing::error!("upsert ipv6 ip_mac binding error: {e:?}");
        }
    }
}

#[cfg(test)]
mod kernel_default_tests {
    use super::*;
    use landscape_common::route::RouteTargetInfo;
    use std::net::Ipv4Addr;

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn target(iface: &str, gateway: &str, weight: u32, dev_only: bool) -> RouteTargetInfo {
        let mut info = RouteTargetInfo::new_gateway_v4(
            1,
            iface,
            None,
            Ipv4Addr::new(192, 0, 2, 10),
            gateway.parse().unwrap(),
            true,
        );
        info.weight = weight;
        info.dev_only_nexthop = dev_only;
        info
    }

    #[test]
    fn single_via_nexthop() {
        let args = kernel_default_ipv4_args(&[target("eth0", "192.168.1.1", 1, false)]);
        assert_eq!(
            args,
            strs(&[
                "route",
                "replace",
                "default",
                "proto",
                LANDSCAPE_ROUTE_PROTO,
                "nexthop",
                "via",
                "192.168.1.1",
                "dev",
                "eth0",
                "weight",
                "1"
            ])
        );
    }

    #[test]
    fn mixed_ecmp_nexthops() {
        let args = kernel_default_ipv4_args(&[
            target("eth0", "192.168.1.1", 2, false),
            target("ppp0", "0.0.0.0", 1, true),
        ]);
        assert_eq!(
            args,
            strs(&[
                "route",
                "replace",
                "default",
                "proto",
                LANDSCAPE_ROUTE_PROTO,
                "nexthop",
                "via",
                "192.168.1.1",
                "dev",
                "eth0",
                "weight",
                "2",
                "nexthop",
                "dev",
                "ppp0",
                "weight",
                "1",
            ])
        );
    }

    #[test]
    fn route_mtu_uses_minimum_non_zero_target_mtu() {
        let args = kernel_default_ipv4_args(&[
            target("eth0", "192.168.1.1", 1, false).with_mtu(Some(1492)),
            target("eth1", "192.168.2.1", 1, false).with_mtu(Some(1480)),
        ]);
        assert_eq!(
            args,
            strs(&[
                "route",
                "replace",
                "default",
                "proto",
                LANDSCAPE_ROUTE_PROTO,
                "mtu",
                "1480",
                "nexthop",
                "via",
                "192.168.1.1",
                "dev",
                "eth0",
                "weight",
                "1",
                "nexthop",
                "via",
                "192.168.2.1",
                "dev",
                "eth1",
                "weight",
                "1",
            ])
        );
    }

    #[test]
    fn check_only_managed_main_defaults_and_ignore_source_routes() {
        use serde_json::json;
        let expected = [target("wan0", "192.0.2.1", 1, false)];
        assert!(default_missing(&[], &expected));
        assert!(default_missing(&[json!({"from":"2001:db8::/56","dev":"wan0"})], &expected));
        assert!(!default_missing(&[json!({"protocol":"static","dev":"external"})], &expected));
        let mut row = json!({"protocol":LANDSCAPE_ROUTE_PROTO,"gateway":"192.0.2.1","dev":"wan0"});
        assert!(!default_missing(&[row.clone()], &expected));
        row["dev"] = "other".into();
        assert!(default_missing(&[row.clone()], &expected));
        row["dev"] = "wan0".into();
        row["gateway"] = "192.0.2.2".into();
        assert!(default_missing(&[row], &expected));
    }

    #[test]
    fn managed_defaults_coexist_with_other_metrics_and_support_both_ecmp_formats() {
        use serde_json::json;
        let other = json!({"protocol":"4","metric":100,"dev":"mgmt"});
        assert!(default_missing(
            std::slice::from_ref(&other),
            &[target("wan0", "192.0.2.1", 1, false)]
        ));
        let targets = [1, 2].map(|i| {
            RouteTargetInfo::new_gateway_v6(
                i,
                &format!("wan{i}"),
                None,
                "2001:db8::1".parse().unwrap(),
                format!("fe80::{i}").parse().unwrap(),
                true,
            )
        });
        let rows = [1,2].map(|i| json!({"dev":format!("wan{i}"),"gateway":format!("fe80::{i}"),"protocol":LANDSCAPE_ROUTE_PROTO,"metric":1024}));
        assert!(default_missing(&[other], &targets));
        assert!(!default_missing(&[json!({"dev":"external","metric":1024})], &targets));
        assert!(!default_missing(&rows, &targets));
        assert!(!default_missing(
            &[json!({"protocol":LANDSCAPE_ROUTE_PROTO,"metric":1024,"nexthops":rows})],
            &targets
        ));
        assert!(default_missing(&rows[..1], &targets));
    }

    #[test]
    fn sync_static_nat6_handles_unchanged_read_error_write_error_and_update() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::maps::nat::{ReconcileError, ReconcileOutcome};

        let invalidations = AtomicUsize::new(0);

        // No-op reconcile succeeds without retiring IPv6 WAN pins.
        assert!(sync_static_nat6_with(
            || Ok(ReconcileOutcome::Unchanged),
            || {
                invalidations.fetch_add(1, Ordering::SeqCst);
            },
        ));
        assert_eq!(invalidations.load(Ordering::SeqCst), 0);

        // Read-phase error (BPF map untouched) returns false and does NOT retire pins.
        let missing = crate::maps::LandscapeMapPath::from_root(std::path::Path::new(
            "/nonexistent/landscape-static-nat6-test",
        ));
        assert!(!sync_static_nat6_with(
            || crate::maps::nat::reconcile_static_nat6_map(&missing, &[]),
            || {
                invalidations.fetch_add(1, Ordering::SeqCst);
            },
        ));
        assert_eq!(invalidations.load(Ordering::SeqCst), 0);

        // Write-phase error (map may have been partially mutated by delete_batch)
        // MUST defensively retire IPv6 WAN pins AND return false so caller retries.
        assert!(!sync_static_nat6_with(
            || Err(ReconcileError::Write(libbpf_rs::Error::from_raw_os_error(libc::E2BIG).into(),)),
            || {
                invalidations.fetch_add(1, Ordering::SeqCst);
            },
        ));
        assert_eq!(invalidations.load(Ordering::SeqCst), 1);

        // Clean diff applied succeeds and retires IPv6 WAN pins once.
        assert!(sync_static_nat6_with(
            || Ok(ReconcileOutcome::Updated),
            || {
                invalidations.fetch_add(1, Ordering::SeqCst);
            },
        ));
        assert_eq!(invalidations.load(Ordering::SeqCst), 2);
    }
}
