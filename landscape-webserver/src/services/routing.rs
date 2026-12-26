use std::collections::HashMap;

use axum::extract::State;
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::domain::flow::trace::{
    FlowMatchRequest, FlowMatchResult, FlowVerdictRequest, FlowVerdictResult,
};
use landscape_common::domain::wan::link::{WanLinkHealthSnapshot, WanLinkHealthStatus};
use landscape_common::route::{
    Ipv4LanRouteEntry, Ipv6LanRouteEntry, RouteOwner, RouteStatusView, WanRouteEntry,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::LandscapeApp;
use crate::api::JsonBody;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

pub fn get_route_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(reset_cache))
        .routes(routes!(trace_flow_match))
        .routes(routes!(trace_verdict))
        .routes(routes!(get_routing_status))
}

fn link_health(
    healths: &HashMap<Uuid, WanLinkHealthSnapshot>,
    owner: &RouteOwner,
) -> Option<WanLinkHealthStatus> {
    match owner {
        RouteOwner::Link(link_id) => healths.get(link_id).map(|info| info.state),
        RouteOwner::Netns(_) | RouteOwner::NativeContainer(_) => None,
    }
}

#[utoipa::path(
    post,
    path = "/routing/reset_cache",
    tag = "Route",
    summary = "Invalidate the LAN and WAN routing caches",
    responses((status = 200, description = "Success"))
)]
async fn reset_cache(State(state): State<LandscapeApp>) -> LandscapeApiResult<()> {
    state.route_cache.invalidate_lan();
    state.route_cache.invalidate_wan();
    LandscapeApiResp::success(())
}

#[utoipa::path(
    post,
    path = "/routing/trace/flow_match",
    tag = "Route",
    summary = "Trace how traffic matches a flow rule",
    request_body = FlowMatchRequest,
    responses((status = 200, description = "Success", body = CommonApiResp<FlowMatchResult>))
)]
async fn trace_flow_match(
    State(state): State<LandscapeApp>,
    JsonBody(req): JsonBody<FlowMatchRequest>,
) -> LandscapeApiResult<FlowMatchResult> {
    let result = landscape_ebpf::maps::route::trace_flow_match(&state.ebpf_paths, req);
    LandscapeApiResp::success(result)
}

async fn build_ifindex_names(state: &LandscapeApp) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    for target in state.route_service.get_all_ipv4_wan_routes().await.into_values() {
        names.entry(target.info.ifindex).or_insert(target.info.iface_name);
    }
    for target in state.route_service.get_all_ipv6_wan_routes().await.into_values() {
        names.entry(target.info.ifindex).or_insert(target.info.iface_name);
    }
    for infos in state.route_service.get_all_ipv4_lan_routes().await.into_values() {
        for info in infos {
            names.entry(info.ifindex).or_insert(info.iface_name);
        }
    }
    for info in state.route_service.get_all_ipv6_lan_routes().await.into_values() {
        names.entry(info.ifindex).or_insert(info.iface_name);
    }
    names
}

fn enrich_verdict_iface_names(result: &mut FlowVerdictResult, names: &HashMap<u32, String>) {
    for verdict in &mut result.verdicts {
        if let Some(lan) = &mut verdict.lan_route {
            lan.iface_name = names.get(&lan.ifindex).cloned();
        }
        if let Some(egress) = &mut verdict.egress {
            for cand in &mut egress.candidates {
                cand.iface_name = names.get(&cand.ifindex).cloned();
            }
            if let Some(sel) = &mut egress.selected_target {
                sel.iface_name = names.get(&sel.ifindex).cloned();
            }
        }
        for entry in &mut verdict.cache.entries {
            entry.iface_name = names.get(&entry.ifindex).cloned();
        }
    }
}

#[utoipa::path(
    post,
    path = "/routing/trace/verdict",
    tag = "Route",
    summary = "Trace the routing decision for a flow",
    request_body = FlowVerdictRequest,
    responses((status = 200, description = "Success", body = CommonApiResp<FlowVerdictResult>))
)]
async fn trace_verdict(
    State(state): State<LandscapeApp>,
    JsonBody(req): JsonBody<FlowVerdictRequest>,
) -> LandscapeApiResult<FlowVerdictResult> {
    let mut result =
        landscape_ebpf::maps::route::trace_flow_verdict(&state.ebpf_paths, &state.route_cache, req);
    let iface_names = build_ifindex_names(&state).await;
    enrich_verdict_iface_names(&mut result, &iface_names);
    LandscapeApiResp::success(result)
}

#[utoipa::path(
    get,
    path = "/routing/status",
    tag = "Route",
    summary = "Get current routing tables and status",
    responses((status = 200, description = "Success", body = CommonApiResp<RouteStatusView>))
)]
async fn get_routing_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<RouteStatusView> {
    let ipv4_wan = state.route_service.get_all_ipv4_wan_routes().await;
    let ipv6_wan = state.route_service.get_all_ipv6_wan_routes().await;
    let ipv4_lan = state.route_service.get_all_ipv4_lan_routes().await;
    let ipv6_lan = state.route_service.get_all_ipv6_lan_routes().await;
    let link_healths = state.route_service.get_link_healths().await;

    let mut ipv4_wan: Vec<WanRouteEntry> = ipv4_wan
        .into_iter()
        .map(|(owner, target)| {
            let health = link_health(&link_healths, &owner);
            WanRouteEntry { owner, info: target.info, health }
        })
        .collect();
    let link_healths = state.route_service.get_ipv6_link_healths().await;
    let mut ipv6_wan: Vec<WanRouteEntry> = ipv6_wan
        .into_iter()
        .map(|(owner, target)| {
            let health = link_health(&link_healths, &owner);
            WanRouteEntry { owner, info: target.info, health }
        })
        .collect();
    ipv4_wan.sort_by_key(|entry| entry.info.iface_name.clone());
    ipv6_wan.sort_by_key(|entry| entry.info.iface_name.clone());

    let mut ipv4_lan: Vec<Ipv4LanRouteEntry> = ipv4_lan
        .into_iter()
        .flat_map(|(owner, infos)| {
            infos.into_iter().map(move |info| Ipv4LanRouteEntry { owner: owner.clone(), info })
        })
        .collect();
    ipv4_lan.sort_by(|a, b| a.owner.cmp(&b.owner).then(a.info.iface_ip.cmp(&b.info.iface_ip)));

    let mut ipv6_lan: Vec<Ipv6LanRouteEntry> =
        ipv6_lan.into_iter().map(|(key, info)| Ipv6LanRouteEntry { key, info }).collect();
    ipv6_lan.sort_by(|a, b| {
        a.key
            .iface_name
            .cmp(&b.key.iface_name)
            .then(a.key.subnet.cmp(&b.key.subnet))
            .then(a.key.prefix_len.cmp(&b.key.prefix_len))
    });

    LandscapeApiResp::success(RouteStatusView { ipv4_wan, ipv6_wan, ipv4_lan, ipv6_lan })
}
