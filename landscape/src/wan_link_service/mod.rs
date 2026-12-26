mod config_updates;
mod firewall;
mod gateway_arp;
mod health_check;
pub mod http_client;
mod mss;
mod nat4;
mod nat6;
mod pd;
mod portal;
pub mod portal_profiles;
use portal_profiles::PortalProfileService;
pub mod probe;
mod session;
pub(crate) mod socket;
mod v4;

use landscape_common::database::store::WriteMode;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use futures::future::BoxFuture;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use landscape_common::concurrency::{spawn_task, spawn_task_with_resource, task_label};
use landscape_common::database::controller::ConfigStoreController;
use landscape_common::database::error::DbError;
use landscape_common::database::store::{Change, ConfigStore};
use landscape_common::domain::ddns::IpFamily;
use landscape_common::domain::lan::ipv6::{PdPrefixContext, PdPrefixContextMap};
use landscape_common::domain::wan::ipv6_pd::config::DEFAULT_EXPECTED_PD_LEN;
use landscape_common::domain::wan::ipv6_pd::{Ipv6PdPrefixStatus, LDIAPrefix};
use landscape_common::domain::wan::link::{
    SectionKind, WanIpv4Status, WanLinkConfig, WanLinkHealthCheckRuntimeConfig, WanLinkIpv4Model,
    WanLinkRuntimeConfig, WanLinkSectionsSnapshot, WanLinkSectionsState, WanLinkSectionsStore,
    WanLinkState, WanLinkStateHandle, WanLinkStatus, WanLinkStatusHandle, WanLinkStatusStore,
    WanLinkVlanConfig, WanSessionIface, WanSessionPhase, WanSessionState, WanSessionStatus,
};
use landscape_common::event::hub::iface::IfaceObserverAction;
use landscape_common::event::hub::{IAPrefixEventSender, IfaceEventReader};
use landscape_common::service::{
    ServiceHandle, ServiceStatus,
    controller::ConfigStoreServiceController,
    manager::{ServiceManager, ServiceStarterTrait},
};
use landscape_core::pd_prefix::IAPrefixMap;
use landscape_database::provider::LandscapeDBServiceProvider;
use landscape_database::static_nat_mapping_v4::repository::StaticNat4MappingRepository;
use landscape_database::wan_link::repository::WanLinkRepository;
use landscape_ebpf::chain::wan_ctrl::VlanEncap;
use landscape_ebpf::chain::wan_link::WanLinkDataplane;
use landscape_ebpf::runtime::EbpfRuntime;

use crate::get_iface_by_name;
use crate::sys_service::route::IpRouteService;
use crate::wan_shaper::WanShaperService;

use self::config_updates::LinkConfigUpdates;
use self::probe::WanHealthProbe;

/// Backoff before re-spawning a run that ended on its own.
const DEFAULT_RESTART_BACKOFF: Duration = Duration::from_secs(5);
/// Cadence at which a running section samples its status into the display board.
const STATUS_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Config-update fan-out tag. `V4` changes cascade to dependents through the
/// `WanSessionState` rather than individual tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SectionTag {
    Session,
    V4,
    Nat4,
    Nat6,
    Mss,
    Firewall,
    Pd,
    Portal,
    HealthCheck,
    HealthCheckV6,
}

enum Step {
    Stop,
    Restart,
    Ended,
}

/// Attach a section for a given session iface/config, then hold until stopped.
type SectionRunner = Arc<
    dyn Fn(WanSessionIface, WanLinkConfig, ServiceHandle) -> BoxFuture<'static, ()> + Send + Sync,
>;

/// What a running section pins beyond its attach inputs, deciding when the
/// framework restarts it:
///
/// * `Session` — restart on anchor re-index (`epoch`) or session down; a
///   lease change on the same anchor is not its business.
/// * `SessionAndLease` — additionally restart when the v4 lease address
///   changes (nat4 bakes it into rodata, the health check probes from it).
#[derive(Clone, Copy, PartialEq, Eq)]
enum SectionScope {
    Session,
    SessionAndLease,
    SessionAndV6,
    Acquisition,
}

/// The session facts a section's run started with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SectionAnchor {
    epoch: u64,
    v4_lease_generation: u64,
    /// Source address at start for address-dependent scopes.
    lease: Option<IpAddr>,
    ipcp: Option<landscape_common::domain::wan::link::IpcpResult>,
}

/// The session publishes the carrier and negotiated PPP parameters. IPv4,
/// PD and dependent services re-attach when their inputs or their
/// config changes. A dead run is retried after a backoff instead of failing the
/// link; per-section status is published to the store.
#[derive(Clone)]
pub struct WanLinkService {
    native_sessions: crate::wan_service::pppoe_client::NativeSessions,
    route_service: IpRouteService,
    ebpf_rt: Arc<EbpfRuntime>,
    health_probe: Arc<dyn WanHealthProbe>,
    prefix_map: IAPrefixMap,
    prefix_sender: IAPrefixEventSender,
    shared_wan_iid: Arc<u64>,
    iface_events: broadcast::Sender<IfaceObserverAction>,
    config_updates: Arc<LinkConfigUpdates>,
    status_store: WanLinkStatusStore,
    runtime_status_store: WanLinkSectionsStore,
    portal_profiles: PortalProfileService,
    static_nat4_store: StaticNat4MappingRepository,
}

impl WanLinkService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        route_service: IpRouteService,
        ebpf_rt: Arc<EbpfRuntime>,
        health_probe: Arc<dyn WanHealthProbe>,
        prefix_map: IAPrefixMap,
        prefix_sender: IAPrefixEventSender,
        shared_wan_iid: Arc<u64>,
        iface_events: broadcast::Sender<IfaceObserverAction>,
        config_channels: Arc<Mutex<HashMap<Uuid, watch::Sender<WanLinkConfig>>>>,
        status_store: WanLinkStatusStore,
        runtime_status_store: WanLinkSectionsStore,
        portal_profiles: PortalProfileService,
        static_nat4_store: StaticNat4MappingRepository,
    ) -> Self {
        Self {
            native_sessions: Default::default(),
            route_service,
            ebpf_rt,
            health_probe,
            prefix_map,
            prefix_sender,
            shared_wan_iid,
            iface_events,
            config_updates: Arc::new(LinkConfigUpdates::new(config_channels)),
            status_store,
            runtime_status_store,
            portal_profiles,
            static_nat4_store,
        }
    }
}

fn to_vlan_encap(vlan: WanLinkVlanConfig) -> VlanEncap {
    match vlan {
        WanLinkVlanConfig::None => VlanEncap::None,
        WanLinkVlanConfig::Single { vid, pcp } => VlanEncap::Single { vid, pcp },
        WanLinkVlanConfig::QinQ { outer_tpid, s_vid, s_pcp, c_vid, c_pcp } => {
            VlanEncap::QinQ { outer_tpid, s_vid, s_pcp, c_vid, c_pcp }
        }
    }
}

#[async_trait::async_trait]
impl ServiceStarterTrait for WanLinkService {
    type Config = WanLinkConfig;

    async fn start(&self, config: WanLinkConfig) -> ServiceHandle {
        let (config, config_tx) = self.config_updates.start(config);
        let link_status = ServiceHandle::new();
        link_status.just_change_status(ServiceStatus::Staring);

        let active = config.active();

        // Absent at boot (hotplug) is tolerated: the environment task
        // establishes the carrier once the device appears.
        let carrier = get_iface_by_name(&config.attach_iface_name).await;
        if carrier.is_none() {
            tracing::info!(
                iface = %config.attach_iface_name,
                "WAN link attach interface not present yet; waiting for it to appear"
            );
        }
        // The per-link eBPF chain: roots, stage tables and trie
        // publications owned by exactly this link.  Living in the
        // service's run state means stopping the service tears the
        // chain down (last Arc drop).
        let (dp_ifindex, dp_has_eth) = match &carrier {
            Some(iface) => (Some(iface.index), iface.mac.is_some()),
            None => (None, false),
        };
        let (link_state, state_rx) = WanLinkStateHandle::new(carrier);
        let dataplane = match WanLinkDataplane::new_with_vlan(
            self.ebpf_rt.backbone().clone(),
            config.link_chain_id,
            dp_ifindex,
            dp_has_eth,
            to_vlan_encap(config.vlan),
        ) {
            Ok(dp) => dp,
            Err(e) => {
                tracing::error!(
                    iface = %config.attach_iface_name,
                    error = %e,
                    "failed to stand up the wan link dataplane"
                );
                record_dataplane_failure(config.id, &self.status_store, &self.runtime_status_store)
                    .await;
                link_status.just_change_status(ServiceStatus::Failed);
                return link_status;
            }
        };

        let cfg_rx = config_tx.subscribe();
        let sections = Arc::new(WanLinkSectionsState::new(state_rx.clone()));
        sections.set_v4(WanIpv4Status::Idle);
        self.runtime_status_store.install(config.id, sections.clone());
        let v4_runtime = sections.v4_slot();
        let pd_runtime = sections.pd_slot();

        let board = WanLinkStatusHandle::new(config.id, self.status_store.clone(), active);
        board
            .set_session(if active { ServiceStatus::Staring } else { ServiceStatus::Disabled })
            .await;
        board.set_section(SectionKind::Pd, ServiceStatus::Stop).await;
        board.set_section(SectionKind::Nat4, ServiceStatus::Stop).await;
        board.set_section(SectionKind::Nat6, ServiceStatus::Stop).await;
        board.set_section(SectionKind::Firewall, ServiceStatus::Stop).await;
        board.set_section(SectionKind::Mss, ServiceStatus::Stop).await;
        board.set_section(SectionKind::Portal, ServiceStatus::Stop).await;
        board.set_section(SectionKind::HealthCheck, ServiceStatus::Stop).await;
        board.set_section(SectionKind::HealthCheckV6, ServiceStatus::Stop).await;

        link_status.spawn_task_with_resource(
            task_label::task::WAN_LINK_GATEWAY_ARP,
            &config.attach_iface_name,
            gateway_arp::run(dataplane.clone(), state_rx.clone(), link_status.stop_token()),
        );

        let (initial_v4_default, initial_v6_default) = link_default_intents(&config);
        self.route_service
            .set_link_default_intent(config.id, initial_v4_default, initial_v6_default)
            .await;

        {
            let status = link_status.clone();
            let task_status = status.clone();
            let link_state = link_state.clone();
            let iface_rx = self.iface_events.subscribe();
            let env_cfg_rx = cfg_rx.clone();
            let attach_iface = config.attach_iface_name.clone();
            let env_config = config.clone();
            let board = board.clone();
            let route_service = self.route_service.clone();
            status.spawn_task_with_resource(
                task_label::task::WAN_LINK_ENV,
                attach_iface.clone(),
                async move {
                    run_environment(
                        task_status,
                        link_state,
                        iface_rx,
                        env_cfg_rx,
                        board,
                        route_service,
                        env_config,
                    )
                    .await;
                },
            );
        }

        {
            let status = link_status.clone();
            let task_status = status.clone();
            let link_state = link_state.clone();
            let state_rx = state_rx.clone();
            let cfg_rx = cfg_rx.clone();
            let chain_dataplane = dataplane.clone();
            let attach = config.attach_iface_name.clone();
            let board = board.clone();
            let session_runtime = sections.session_slot();
            let native_sessions = self.native_sessions.clone();
            status.spawn_task_with_resource(
                task_label::task::WAN_LINK_SESSION,
                attach.clone(),
                async move {
                    run_session_supervisor(
                        task_status,
                        link_state,
                        board,
                        state_rx,
                        cfg_rx,
                        chain_dataplane,
                        session_runtime,
                        native_sessions,
                        DEFAULT_RESTART_BACKOFF,
                    )
                    .await;
                },
            );
        }

        self.spawn_section(
            &link_status,
            &board,
            state_rx.clone(),
            cfg_rx.clone(),
            SectionTag::V4,
            SectionKind::Ipv4,
            task_label::task::WAN_LINK_V4_SUPERVISOR,
            |cfg| cfg.session.ipv4_active(),
            |state| {
                state.iface().is_some_and(|iface| {
                    iface.access == landscape_common::domain::wan::link::WanSessionAccess::Ethernet
                        || iface.ipcp.is_some()
                })
            },
            SectionScope::Acquisition,
            {
                let route_service = self.route_service.clone();
                let dp = dataplane.clone();
                let state = link_state.clone();
                Arc::new(move |iface, cfg, status| {
                    Box::pin(v4::run(
                        iface,
                        WanLinkRuntimeConfig::from_config(&cfg),
                        status,
                        route_service.clone(),
                        dp.clone(),
                        state.clone(),
                        v4_runtime.clone(),
                    ))
                })
            },
        );

        self.spawn_section(
            &link_status,
            &board,
            state_rx.clone(),
            cfg_rx.clone(),
            SectionTag::Nat4,
            SectionKind::Nat4,
            task_label::task::NAT_RUN,
            |cfg| cfg.nat.enable && cfg.session.v4.enable,
            |state| state.has_v4_lease(),
            SectionScope::SessionAndLease,
            {
                let dataplane = dataplane.clone();
                let nat_runtime = sections.nat4_slot();
                let state_rx = state_rx.clone();
                let ebpf_rt = self.ebpf_rt.clone();
                let static_nat4_store = self.static_nat4_store.clone();
                Arc::new(move |iface, cfg, status| {
                    let dataplane = dataplane.clone();
                    let nat_runtime = nat_runtime.clone();
                    let mut state_rx = state_rx.clone();
                    let ebpf_rt = ebpf_rt.clone();
                    let static_nat4_store = static_nat4_store.clone();
                    Box::pin(async move {
                        let runtime = WanLinkRuntimeConfig::from_config(&cfg);
                        // The ready gate guarantees a v4 lease; read its
                        // address to bake into the NAT objects.
                        let wan_addr = match state_rx.borrow_and_update().session.v4_ip() {
                            Some(std::net::IpAddr::V4(addr)) => addr,
                            _ => {
                                tracing::error!(
                                    "nat4 started without a v4 lease for {}",
                                    iface.iface_name
                                );
                                status.just_change_status(ServiceStatus::Failed);
                                return;
                            }
                        };
                        nat4::run(
                            iface,
                            runtime.nat,
                            wan_addr,
                            status,
                            dataplane,
                            nat_runtime,
                            static_nat4_store,
                            ebpf_rt.subscribe_static_nat4(),
                        )
                        .await;
                    })
                })
            },
        );

        self.spawn_section(
            &link_status,
            &board,
            state_rx.clone(),
            cfg_rx.clone(),
            SectionTag::Nat6,
            SectionKind::Nat6,
            task_label::task::NAT_RUN,
            |cfg| cfg.nat.enable && cfg.session.pd_active(),
            |state| state.has_v6_prefix(),
            SectionScope::Session,
            {
                let dataplane = dataplane.clone();
                let nat_runtime = sections.nat6_slot();
                let state_rx = state_rx.clone();
                Arc::new(move |iface, _cfg, status| {
                    let dataplane = dataplane.clone();
                    let nat_runtime = nat_runtime.clone();
                    let state_rx = state_rx.clone();
                    Box::pin(async move {
                        nat6::run(iface, state_rx, status, dataplane, nat_runtime).await;
                    })
                })
            },
        );

        self.spawn_section(
            &link_status,
            &board,
            state_rx.clone(),
            cfg_rx.clone(),
            SectionTag::Mss,
            SectionKind::Mss,
            task_label::task::MSS_CLAMP_RUN,
            |cfg| cfg.mss.enable,
            |state| state.is_up(),
            SectionScope::Session,
            {
                let dataplane = dataplane.clone();
                let mss_runtime = sections.mss_slot();
                Arc::new(move |iface, cfg, status| {
                    let dataplane = dataplane.clone();
                    let mss_runtime = mss_runtime.clone();
                    Box::pin(async move {
                        let runtime = WanLinkRuntimeConfig::from_config(&cfg);
                        mss::run(iface, runtime.mss, status, dataplane, mss_runtime).await;
                    })
                })
            },
        );

        self.spawn_section(
            &link_status,
            &board,
            state_rx.clone(),
            cfg_rx.clone(),
            SectionTag::Firewall,
            SectionKind::Firewall,
            task_label::task::FIREWALL_RUN,
            |cfg| cfg.firewall.enable,
            |state| state.is_up(),
            SectionScope::Session,
            {
                let dataplane = dataplane.clone();
                let firewall_runtime = sections.firewall_slot();
                Arc::new(move |iface, cfg, status| {
                    let dataplane = dataplane.clone();
                    let firewall_runtime = firewall_runtime.clone();
                    Box::pin(async move {
                        let runtime = WanLinkRuntimeConfig::from_config(&cfg);
                        firewall::run(iface, runtime.firewall, status, dataplane, firewall_runtime)
                            .await;
                    })
                })
            },
        );

        self.spawn_section(
            &link_status,
            &board,
            state_rx.clone(),
            cfg_rx.clone(),
            SectionTag::Pd,
            SectionKind::Pd,
            task_label::task::WAN_IPV6PD_OBSERVER,
            |cfg| cfg.session.pd_active(),
            |state| state.iface().is_some_and(WanSessionIface::ipv6_ready),
            SectionScope::Session,
            {
                let route_service = self.route_service.clone();
                let chain_dataplane = dataplane.clone();
                let prefix_map = self.prefix_map.clone();
                let prefix_sender = self.prefix_sender.clone();
                let shared_wan_iid = self.shared_wan_iid.clone();
                let pd_runtime = pd_runtime.clone();
                let link_state = link_state.clone();
                Arc::new(move |iface, cfg, status| {
                    let runtime = WanLinkRuntimeConfig::from_config(&cfg);
                    let route_service = route_service.clone();
                    let chain_dataplane = chain_dataplane.clone();
                    let prefix_map = prefix_map.clone();
                    let prefix_sender = prefix_sender.clone();
                    let shared_wan_iid = shared_wan_iid.clone();
                    let pd_runtime = pd_runtime.clone();
                    let link_state = link_state.clone();
                    Box::pin(async move {
                        pd::run(
                            runtime.id,
                            runtime.link_chain_id,
                            iface,
                            runtime.pd,
                            status,
                            route_service,
                            chain_dataplane,
                            prefix_map,
                            shared_wan_iid,
                            prefix_sender,
                            pd_runtime,
                            link_state,
                        )
                        .await;
                    })
                })
            },
        );

        self.spawn_section(
            &link_status,
            &board,
            state_rx.clone(),
            cfg_rx.clone(),
            SectionTag::Portal,
            SectionKind::Portal,
            task_label::task::WAN_LINK_PORTAL,
            |cfg| cfg.portal.enable && cfg.session.ipv4_active(),
            WanSessionState::has_v4_lease,
            SectionScope::SessionAndLease,
            {
                let link = link_state.clone();
                let runtime = sections.portal_slot();
                let profiles = self.portal_profiles.clone();
                Arc::new(move |_, cfg, status| {
                    Box::pin(portal::run(
                        link.clone(),
                        cfg.id,
                        cfg.link_chain_id,
                        cfg.portal,
                        profiles.clone(),
                        status,
                        runtime.clone(),
                    ))
                })
            },
        );

        for family in [IpFamily::Ipv4, IpFamily::Ipv6] {
            let enabled: fn(&WanLinkConfig) -> bool = match family {
                IpFamily::Ipv4 => |cfg| {
                    WanLinkHealthCheckRuntimeConfig::from_config(&cfg.health_check, IpFamily::Ipv4)
                        .enable
                },
                IpFamily::Ipv6 => |cfg| {
                    WanLinkHealthCheckRuntimeConfig::from_config(&cfg.health_check, IpFamily::Ipv6)
                        .enable
                },
            };
            let ready: fn(&WanSessionState) -> bool = match family {
                IpFamily::Ipv4 => WanSessionState::has_v4_lease,
                IpFamily::Ipv6 => |state| state.wan_v6_addr.is_some(),
            };
            let (tag, kind, scope, health_runtime) = match family {
                IpFamily::Ipv4 => (
                    SectionTag::HealthCheck,
                    SectionKind::HealthCheck,
                    SectionScope::SessionAndLease,
                    sections.health_check_slot(),
                ),
                IpFamily::Ipv6 => (
                    SectionTag::HealthCheckV6,
                    SectionKind::HealthCheckV6,
                    SectionScope::SessionAndV6,
                    sections.health_check_v6_slot(),
                ),
            };
            self.spawn_section(
                &link_status,
                &board,
                state_rx.clone(),
                cfg_rx.clone(),
                tag,
                kind,
                task_label::task::WAN_LINK_HEALTH_CHECK,
                enabled,
                ready,
                scope,
                {
                    let probe = self.health_probe.clone();
                    let route_service = self.route_service.clone();
                    let link_state = link_state.clone();
                    Arc::new(move |iface, cfg, status| {
                        let probe = probe.clone();
                        let route_service = route_service.clone();
                        let link_state = link_state.clone();
                        let health_runtime = health_runtime.clone();
                        Box::pin(async move {
                            health_check::run(
                                family,
                                cfg.id,
                                cfg.link_chain_id,
                                iface,
                                link_state,
                                WanLinkHealthCheckRuntimeConfig::from_config(
                                    &cfg.health_check,
                                    family,
                                ),
                                status,
                                probe,
                                route_service,
                                health_runtime,
                            )
                            .await;
                        })
                    })
                },
            );
        }
        link_status.just_change_status(ServiceStatus::Running);

        link_status
    }
}

async fn record_dataplane_failure(
    id: Uuid,
    statuses: &WanLinkStatusStore,
    runtime: &WanLinkSectionsStore,
) {
    let mut statuses = statuses.write().await;
    runtime.remove(&id);
    statuses.insert(
        id,
        WanLinkStatus {
            state: landscape_common::domain::wan::link::WanLinkPhase::Failed,
            session: ServiceStatus::Failed,
            ..Default::default()
        },
    );
}

impl WanLinkService {
    #[allow(clippy::too_many_arguments)]
    fn spawn_section(
        &self,
        link_status: &ServiceHandle,
        board: &WanLinkStatusHandle,
        state_rx: watch::Receiver<WanLinkState>,
        cfg_rx: watch::Receiver<WanLinkConfig>,
        tag: SectionTag,
        kind: SectionKind,
        label: &'static str,
        enabled: fn(&WanLinkConfig) -> bool,
        ready: fn(&WanSessionState) -> bool,
        scope: SectionScope,
        runner: SectionRunner,
    ) {
        let status = link_status.clone();
        let task_status = status.clone();
        let board = board.clone();
        status.spawn_task(label, async move {
            run_dependent_section(
                task_status,
                board,
                state_rx,
                cfg_rx,
                tag,
                kind,
                label,
                enabled,
                ready,
                scope,
                runner,
                DEFAULT_RESTART_BACKOFF,
            )
            .await;
        });
    }
}

/// Refresh the carrier snapshot for the WAN attach interface.
///
/// Clears the carrier when the interface is absent. Same-ifindex refreshes are
/// no-ops because the supervisors are only notified when the interface identity
/// changes; carrier transitions rely on the WAN client's own reconnect.
async fn refresh_carrier(link_state: &WanLinkStateHandle, attach_iface: &str) {
    match get_iface_by_name(attach_iface).await {
        Some(iface) => link_state.set_carrier(Some(iface)),
        None => link_state.set_carrier(None),
    }
}

fn link_default_intents(cfg: &WanLinkConfig) -> (bool, bool) {
    let session = &cfg.session;
    (
        session.v4.enable && session.ipv4_model().default_router(),
        session.pd_active() && session.pd.default_router,
    )
}

/// Maintains the carrier and both families' default route preferences.
#[allow(clippy::too_many_arguments)]
async fn run_environment(
    link_status: ServiceHandle,
    link_state: WanLinkStateHandle,
    mut iface_rx: broadcast::Receiver<IfaceObserverAction>,
    mut cfg_rx: watch::Receiver<WanLinkConfig>,
    board: WanLinkStatusHandle,
    route_service: IpRouteService,
    initial_config: WanLinkConfig,
) {
    let stop = link_status.stop_token();
    let link_id = initial_config.id;
    let mut applied = initial_config.clone();
    let mut attach_iface = initial_config.attach_iface_name.clone();

    // Cover an iface that appeared between `start`'s lookup and this subscription.
    if let Some(iface) = get_iface_by_name(&attach_iface).await {
        link_state.set_carrier(Some(iface));
    }

    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            event = iface_rx.recv() => match event {
                Ok(IfaceObserverAction::Up(name)) => {
                    if name == attach_iface {
                        refresh_carrier(&link_state, &attach_iface).await;
                    }
                }
                Ok(IfaceObserverAction::Down(name)) => {
                    if name == attach_iface {
                        link_state.set_carrier(None);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    tracing::warn!(
                        iface = %attach_iface,
                        missed,
                        "iface event stream lagged; resyncing WAN link carrier"
                    );
                    refresh_carrier(&link_state, &attach_iface).await;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
            changed = cfg_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let new = cfg_rx.borrow_and_update().clone();

                if new.attach_iface_name != attach_iface {
                    attach_iface = new.attach_iface_name.clone();
                    match get_iface_by_name(&attach_iface).await {
                        Some(iface) => link_state.set_carrier(Some(iface)),
                        None => link_state.set_carrier(None),
                    }
                }

                if new.active() != applied.active() {
                    board.set_active(new.active()).await;
                }

                let (v4_default, v6_default) = link_default_intents(&new);
                route_service.set_link_default_intent(link_id, v4_default, v6_default).await;

                applied = new;
            }
        }
    }

    route_service.clear_link_default_intent(link_id).await;
}

/// Acquisition tasks depend on address parameters only. Route preference
/// changes are applied directly by the route service, including on renewal.
fn config_change_tags(applied: &WanLinkConfig, new: &WanLinkConfig) -> Vec<SectionTag> {
    let mut tags = Vec::new();
    if new.session.kind != applied.session.kind
        || new.vlan != applied.vlan
        || new.attach_iface_name != applied.attach_iface_name
        || new.active() != applied.active()
    {
        tags.push(SectionTag::Session);
    }
    let acquisition = |cfg: &WanLinkConfig| {
        let mut model = cfg.session.ipv4_model();
        match &mut model {
            WanLinkIpv4Model::Static { default_router, .. }
            | WanLinkIpv4Model::DhcpClient { default_router, .. }
            | WanLinkIpv4Model::Ipcp { default_router } => *default_router = false,
            _ => {}
        }
        (cfg.session.v4.enable, model)
    };
    if acquisition(new) != acquisition(applied) {
        tags.push(SectionTag::V4);
    }
    // Resolved-spec diff: normalized defaults must not respawn.
    let new_rt = WanLinkRuntimeConfig::from_config(new);
    let old_rt = WanLinkRuntimeConfig::from_config(applied);
    if new_rt.nat != old_rt.nat || new_rt.v4.enable != old_rt.v4.enable {
        tags.push(SectionTag::Nat4);
    }
    if new_rt.nat.enable != old_rt.nat.enable || new_rt.pd.enable != old_rt.pd.enable {
        tags.push(SectionTag::Nat6);
    }
    if new_rt.mss != old_rt.mss {
        tags.push(SectionTag::Mss);
    }
    if new_rt.firewall != old_rt.firewall {
        tags.push(SectionTag::Firewall);
    }
    if new_rt.pd.enable != old_rt.pd.enable
        || new_rt.pd.mac != old_rt.pd.mac
        || new_rt.pd.expected_pd_len != old_rt.pd.expected_pd_len
    {
        tags.push(SectionTag::Pd);
    }
    if !new.portal.same_runtime_as(&applied.portal)
        || new.session.ipv4_active() != applied.session.ipv4_active()
    {
        tags.push(SectionTag::Portal);
    }
    if new_rt.health_check != old_rt.health_check {
        tags.push(SectionTag::HealthCheck);
    }
    if new_rt.health_check_v6 != old_rt.health_check_v6 {
        tags.push(SectionTag::HealthCheckV6);
    }

    tags
}

async fn wait_carrier_up(
    state_rx: &mut watch::Receiver<WanLinkState>,
    stop: &CancellationToken,
) -> bool {
    loop {
        if stop.is_cancelled() {
            return false;
        }
        if state_rx.borrow_and_update().carrier.is_some() {
            return true;
        }
        tokio::select! {
            _ = stop.cancelled() => return false,
            changed = state_rx.changed() => {
                if changed.is_err() {
                    return false;
                }
            }
        }
    }
}

async fn wait_carrier_invalidated(state_rx: &mut watch::Receiver<WanLinkState>, ifindex: u32) {
    loop {
        {
            let snapshot = state_rx.borrow_and_update();
            match &snapshot.carrier {
                None => return,
                Some(carrier) if carrier.index != ifindex => return,
                Some(_) => {}
            }
        }
        if state_rx.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_section_invalidated(
    state_rx: &mut watch::Receiver<WanLinkState>,
    scope: SectionScope,
    anchor: &SectionAnchor,
) {
    loop {
        {
            let snapshot = state_rx.borrow_and_update();
            let session = &snapshot.session;
            let lease_changed = match scope {
                SectionScope::Acquisition => session.iface().and_then(|i| i.ipcp) != anchor.ipcp,
                SectionScope::Session => false,
                SectionScope::SessionAndLease => {
                    session.v4_lease_generation != anchor.v4_lease_generation
                        || session.v4_ip() != anchor.lease
                }
                SectionScope::SessionAndV6 => session.wan_v6_addr.map(IpAddr::V6) != anchor.lease,
            };
            if !session.is_up() || session.epoch != anchor.epoch || lease_changed {
                return;
            }
        }
        if state_rx.changed().await.is_err() {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_session_supervisor(
    link_status: ServiceHandle,
    link_state: WanLinkStateHandle,
    board: WanLinkStatusHandle,
    mut state_rx: watch::Receiver<WanLinkState>,
    mut cfg_rx: watch::Receiver<WanLinkConfig>,
    chain_dataplane: Arc<WanLinkDataplane>,
    session_runtime: Arc<ArcSwap<WanSessionStatus>>,
    native_sessions: crate::wan_service::pppoe_client::NativeSessions,
    backoff: Duration,
) {
    let stop = link_status.stop_token();

    loop {
        if stop.is_cancelled() {
            return;
        }
        let cfg = cfg_rx.borrow_and_update().clone();
        if !cfg.session.ipv4_active() {
            chain_dataplane.clear_gateway_arp();
        }
        if !cfg.active() {
            board.set_session(ServiceStatus::Disabled).await;
            tokio::select! {
                _ = stop.cancelled() => return,
                changed = cfg_rx.changed() => if changed.is_err() { return; },
            }
            continue;
        }

        tokio::select! {
            biased;
            changed = cfg_rx.changed() => {
                if changed.is_err() { return; }
                continue;
            }
            ready = wait_carrier_up(&mut state_rx, &stop) => if !ready { return; },
        }
        let Some(iface) = state_rx.borrow_and_update().carrier.clone() else {
            continue;
        };
        let run_ifindex = iface.index;
        let runtime = WanLinkRuntimeConfig::from_config(&cfg);

        let run = ServiceHandle::new();
        run.just_change_status(ServiceStatus::Staring);
        board.set_session(run.current()).await;
        if stop.is_cancelled() {
            return;
        }
        let run_child = run.clone();
        let session = link_state.clone();
        let cd = chain_dataplane.clone();
        let vr = session_runtime.clone();
        let sessions = native_sessions.clone();
        let resource = iface.iface_name.clone();
        let join = run.spawn_task_with_resource(
            task_label::task::WAN_LINK_SESSION,
            resource,
            async move {
                session::run(iface, runtime, run_child, cd, session, vr, sessions).await;
            },
        );
        tokio::pin!(join);

        let mut status_ticker = tokio::time::interval(STATUS_POLL_INTERVAL);
        let mut retry = false;

        loop {
            let mut step: Option<Step> = None;
            tokio::select! {
                _ = stop.cancelled() => step = Some(Step::Stop),
                _ = wait_carrier_invalidated(&mut state_rx, run_ifindex) => step = Some(Step::Restart),
                changed = cfg_rx.changed() => {
                    if changed.is_err() {
                        step = Some(Step::Stop);
                    } else {
                        let next = cfg_rx.borrow_and_update();
                        if !next.session.ipv4_active() {
                            chain_dataplane.clear_gateway_arp();
                        }
                        if config_change_tags(&cfg, &next).contains(&SectionTag::Session) {
                            step = Some(Step::Restart);
                        }
                    }
                },
                _ = &mut join => step = Some(Step::Ended),
                _ = status_ticker.tick() => {
                    let status = match run.current() {
                        ServiceStatus::Running if !state_rx.borrow().session.is_up() => ServiceStatus::Staring,
                        status => status,
                    };
                    board.set_session(status).await;
                }
            }

            match step {
                None => continue,
                Some(Step::Stop) => {
                    run.wait_stop().await;
                    board.set_session(run.current()).await;
                    return;
                }
                Some(Step::Restart) => {
                    run.wait_stop().await;
                    link_state.drain_session().await;
                    board.set_session(ServiceStatus::Stop).await;
                    break;
                }
                Some(Step::Ended) => {
                    link_state.drain_session().await;
                    board.set_session(run.current()).await;
                    retry = true;
                    break;
                }
            }
        }

        if retry {
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(backoff) => {}
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_dependent_section(
    link_status: ServiceHandle,
    board: WanLinkStatusHandle,
    mut state_rx: watch::Receiver<WanLinkState>,
    mut cfg_rx: watch::Receiver<WanLinkConfig>,
    my_tag: SectionTag,
    kind: SectionKind,
    label: &'static str,
    enabled: fn(&WanLinkConfig) -> bool,
    ready: fn(&WanSessionState) -> bool,
    scope: SectionScope,
    runner: SectionRunner,
    backoff: Duration,
) {
    let stop = link_status.stop_token();

    loop {
        if stop.is_cancelled() {
            return;
        }
        let cfg = cfg_rx.borrow_and_update().clone();
        if !enabled(&cfg) {
            board.set_section(kind, ServiceStatus::Stop).await;
            tokio::select! {
                _ = stop.cancelled() => return,
                changed = cfg_rx.changed() => if changed.is_err() { return; },
            }
            continue;
        }

        let session = state_rx.borrow_and_update().session.clone();
        if !ready(&session) {
            let blocked = kind == SectionKind::Pd && session.is_up();
            board
                .set_section(
                    kind,
                    if blocked { ServiceStatus::Failed } else { ServiceStatus::Stop },
                )
                .await;
            tokio::select! {
                _ = stop.cancelled() => return,
                changed = cfg_rx.changed() => if changed.is_err() { return; },
                changed = state_rx.changed() => if changed.is_err() { return; },
            }
            continue;
        }
        let gate = state_rx.borrow().dependents.clone();
        let dependent = tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            permit = gate.read_owned() => permit,
        };
        match cfg_rx.has_changed() {
            Ok(true) => continue,
            Err(_) => return,
            Ok(false) => {}
        }
        let (iface, anchor) = {
            let snapshot = state_rx.borrow_and_update();
            if !ready(&snapshot.session) {
                continue;
            }
            match &snapshot.session.phase {
                WanSessionPhase::Up { iface, .. } => {
                    let anchor = SectionAnchor {
                        epoch: snapshot.session.epoch,
                        v4_lease_generation: snapshot.session.v4_lease_generation,
                        ipcp: iface.ipcp,
                        lease: match scope {
                            SectionScope::Session | SectionScope::Acquisition => None,
                            SectionScope::SessionAndLease => snapshot.session.v4_ip(),
                            SectionScope::SessionAndV6 => {
                                snapshot.session.wan_v6_addr.map(IpAddr::V6)
                            }
                        },
                    };
                    (iface.clone(), anchor)
                }
                WanSessionPhase::Down => continue,
            }
        };

        let run = ServiceHandle::new();
        run.just_change_status(ServiceStatus::Staring);
        board.set_section(kind, run.current()).await;
        if stop.is_cancelled() {
            return;
        }
        let run_child = run.clone();
        let runner = runner.clone();
        let iface_child = iface.clone();
        let cfg_child = cfg.clone();
        let resource = iface.iface_name.clone();
        let join = run.spawn_task_with_resource(label, resource, async move {
            let _dependent = dependent;
            runner(iface_child, cfg_child, run_child).await;
        });
        tokio::pin!(join);

        let mut status_ticker = tokio::time::interval(STATUS_POLL_INTERVAL);
        let mut retry = false;

        loop {
            let mut step: Option<Step> = None;
            tokio::select! {
                _ = stop.cancelled() => step = Some(Step::Stop),
                _ = wait_section_invalidated(&mut state_rx, scope, &anchor) => {
                    step = Some(Step::Restart)
                }
                changed = cfg_rx.changed() => {
                    if changed.is_err() {
                        step = Some(Step::Stop);
                    } else if config_change_tags(&cfg, &cfg_rx.borrow_and_update()).contains(&my_tag) {
                        step = Some(Step::Restart);
                    }
                },
                _ = &mut join => step = Some(Step::Ended),
                _ = status_ticker.tick() => {
                    board.set_section(kind, run.current()).await;
                }
            }

            match step {
                None => continue,
                Some(Step::Stop) => {
                    run.wait_stop().await;
                    board.set_section(kind, run.current()).await;
                    return;
                }
                Some(Step::Restart) => {
                    run.wait_stop().await;
                    board.set_section(kind, ServiceStatus::Stop).await;
                    break;
                }
                Some(Step::Ended) => {
                    board.set_section(kind, run.current()).await;
                    retry = true;
                    break;
                }
            }
        }

        if retry {
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(backoff) => {}
            }
        }
    }
}

#[derive(Clone)]
pub struct WanLinkServiceManagerService {
    // Deleting a row frees its chain ID. Hold off saves until the old roots
    // and status have been removed; independent saves can proceed together.
    config_gate: Arc<tokio::sync::RwLock<()>>,
    store: WanLinkRepository,
    pub portal_profiles: PortalProfileService,
    service: ServiceManager<WanLinkService>,
    prefix_map: IAPrefixMap,
    config_updates: Arc<LinkConfigUpdates>,
    status_store: WanLinkStatusStore,
    runtime_status_store: WanLinkSectionsStore,
    // Reapplies the per-link tc tree after a WAN link is created, edited, or
    // deleted (its chain id / egress iface / kind feed the shaper plan).
    wan_shaper: WanShaperService,
}

#[async_trait::async_trait]
impl ConfigStoreController for WanLinkServiceManagerService {
    type Id = Uuid;
    type Config = WanLinkConfig;
    type Store = WanLinkRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(id: Self::Id) -> landscape_common::database::ServiceConfigError {
        landscape_common::domain::wan::link::WanLinkConfigError::NotFound(id).into()
    }

    async fn notify_changed(&self, _changes: Vec<Change<Self::Config>>) {
        self.reconcile_shaper("wan link change").await;
    }

    async fn notify_deleted(&self, _old: Self::Config) {
        self.reconcile_shaper("wan link delete").await;
    }
}

#[async_trait::async_trait]
impl ConfigStoreServiceController for WanLinkServiceManagerService {
    type H = WanLinkService;

    fn get_service(&self) -> &ServiceManager<Self::H> {
        &self.service
    }

    /// A kind change rebuilds the whole link. Same-kind edits use its section watches.
    async fn write_service_config(
        &self,
        config: Self::Config,
        mode: WriteMode,
    ) -> Result<Self::Config, DbError> {
        let service = self.clone();
        spawn_task_with_resource(task_label::task::WAN_LINK_CONFIG, config.id, async move {
            let _save = service.config_gate.read().await;
            let change = service.get_store().write(config, mode).await?;
            service.notify_changed(vec![change.clone()]).await;
            service
                .config_updates
                .deliver(service.get_service(), &change.new, service.deliver_timeout())
                .await;
            Ok(change.new)
        })
        .await
        .map_err(|err| DbError::Internal(err.to_string()))?
    }

    async fn apply_deleted(&self, old: Self::Config) -> Option<ServiceStatus> {
        let service = self.clone();
        let id = old.id;
        match spawn_task_with_resource(task_label::task::WAN_LINK_CONFIG, id, async move {
            let _delete = service.config_gate.write().await;
            let status = service.get_service().stop_service(id.to_string()).await;
            service.status_store.write().await.remove(&id);
            service.runtime_status_store.remove(&id);
            service.config_updates.remove(id);
            service.notify_deleted(old).await;
            status
        })
        .await
        {
            Ok(status) => status,
            Err(err) => {
                tracing::error!("failed to apply wan link deletion for {id}: {err}");
                None
            }
        }
    }

    async fn delete_and_stop_service(
        &self,
        id: Self::Id,
    ) -> Result<Option<ServiceStatus>, DbError> {
        let service = self.clone();
        spawn_task_with_resource(task_label::task::WAN_LINK_CONFIG, id, async move {
            let _delete = service.config_gate.write().await;
            let Some(old) = service.get_store().delete_and_get(id).await? else { return Ok(None) };
            let status = service.get_service().stop_service(id.to_string()).await;
            service.status_store.write().await.remove(&id);
            service.runtime_status_store.remove(&id);
            service.config_updates.remove(id);
            service.notify_deleted(old).await;
            Ok(status)
        })
        .await
        .map_err(|err| DbError::Internal(err.to_string()))?
    }
}

impl WanLinkServiceManagerService {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        store_service: LandscapeDBServiceProvider,
        mut dev_observer: IfaceEventReader,
        route_service: IpRouteService,
        ebpf_rt: Arc<EbpfRuntime>,
        health_probe: Arc<dyn WanHealthProbe>,
        prefix_map: IAPrefixMap,
        prefix_sender: IAPrefixEventSender,
        shared_wan_iid: Arc<u64>,
        wan_shaper: WanShaperService,
    ) -> Self {
        let store = store_service.wan_link_store();
        let static_nat4_store = store_service.static_nat_mapping_v4_store();

        let (iface_events, _) = broadcast::channel(128);
        let status_store: WanLinkStatusStore = Arc::default();
        let runtime_status_store: WanLinkSectionsStore = Default::default();

        let portal_profiles = PortalProfileService::new(store_service.portal_profile_store());
        let starter = WanLinkService::new(
            route_service,
            ebpf_rt.clone(),
            health_probe,
            prefix_map.clone(),
            prefix_sender,
            shared_wan_iid,
            iface_events.clone(),
            Arc::default(),
            status_store.clone(),
            runtime_status_store.clone(),
            portal_profiles.clone(),
            static_nat4_store,
        );
        let config_updates = starter.config_updates.clone();
        let configs = store.list().await.unwrap();
        for config in &configs {
            config_updates.queue(config);
        }
        let service = ServiceManager::init(configs, starter).await;

        let forward_tx = iface_events.clone();
        spawn_task(task_label::task::WAN_LINK_OBSERVER, async move {
            loop {
                match dev_observer.recv().await {
                    Ok(msg) => {
                        let _ = forward_tx.send(msg);
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        Self {
            config_gate: Arc::default(),
            portal_profiles,
            service,
            store,
            prefix_map,
            config_updates,
            status_store,
            runtime_status_store,
            wan_shaper,
        }
    }

    /// Reapply the tc shaper tree after the WAN link store changed. Best-effort:
    /// failures are logged (a pppX device may not exist yet; the iface-up
    /// observer retries once it appears).
    async fn reconcile_shaper(&self, reason: &str) {
        for (iface, error) in self.wan_shaper.reconcile_once().await {
            tracing::warn!(iface = %iface, error = %error, reason, "wan shaper apply failed");
        }
    }

    /// Keyed by the wan link uuid (stringified for the REST view).
    pub fn get_ipv6_prefix_infos(&self) -> HashMap<String, Option<LDIAPrefix>> {
        self.prefix_map
            .get_info()
            .into_iter()
            .map(|(id, prefix)| (id.to_string(), prefix))
            .collect()
    }

    /// Keyed by the wan link uuid (stringified for the REST view).
    pub fn get_ipv6_prefix_statuses(&self) -> HashMap<String, Ipv6PdPrefixStatus> {
        self.prefix_map
            .get_prefix_statuses()
            .into_iter()
            .map(|(id, status)| (id.to_string(), status))
            .collect()
    }

    pub async fn get_link_statuses(&self) -> HashMap<String, WanLinkStatus> {
        self.status_store
            .read()
            .await
            .iter()
            .map(|(id, status)| (id.to_string(), status.clone()))
            .collect()
    }

    pub fn get_section_runtime_status(&self, id: Uuid) -> Option<WanLinkSectionsSnapshot> {
        self.runtime_status_store.get(&id).map(|sections| sections.snapshot())
    }

    pub async fn get_pd_prefix_contexts(&self) -> PdPrefixContextMap {
        self.store
            .list()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|config| config.session.pd.enable)
            .map(|config| {
                let actual_prefix = self.prefix_map.load_actual(&config.id);
                (
                    config.id,
                    PdPrefixContext {
                        expected_pd_len: config
                            .session
                            .pd
                            .expected_pd_len
                            .unwrap_or(DEFAULT_EXPECTED_PD_LEN),
                        actual_prefix,
                    },
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
