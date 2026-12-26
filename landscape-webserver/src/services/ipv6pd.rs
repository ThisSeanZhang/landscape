use std::collections::HashMap;

use axum::extract::State;
use landscape_common::api_response::LandscapeApiResp as CommonApiResp;
use landscape_common::domain::wan::ipv6_pd::Ipv6PdPrefixStatus;
use landscape_common::domain::wan::ipv6_pd::LDIAPrefix;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::LandscapeApp;
use crate::{api::LandscapeApiResp, error::LandscapeApiResult};

/// Read-only PD status view; the writable PD config CRUD moved to the WAN
/// link service (`wan_links` table).
pub fn get_iface_pdclient_paths() -> OpenApiRouter<LandscapeApp> {
    OpenApiRouter::new()
        .routes(routes!(get_current_ip_prefix_info))
        .routes(routes!(get_all_prefix_status))
}

#[utoipa::path(
    get,
    path = "/ipv6pd/prefix-status",
    tag = "IPv6 PD",
    summary = "List IPv6 prefix delegation statuses",
    operation_id = "get_all_ipv6pd_prefix_status",
    responses((status = 200, description = "Success", body = CommonApiResp<HashMap<String, Ipv6PdPrefixStatus>>))
)]
async fn get_all_prefix_status(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<HashMap<String, Ipv6PdPrefixStatus>> {
    LandscapeApiResp::success(state.managed.wan_link_service.get_ipv6_prefix_statuses())
}

#[utoipa::path(
    get,
    path = "/ipv6pd/infos",
    tag = "IPv6 PD",
    summary = "Get delegated IPv6 prefixes by interface",
    responses((status = 200, description = "Success", body = CommonApiResp<HashMap<String, Option<LDIAPrefix>>>))
)]
async fn get_current_ip_prefix_info(
    State(state): State<LandscapeApp>,
) -> LandscapeApiResult<HashMap<String, Option<LDIAPrefix>>> {
    LandscapeApiResp::success(state.managed.wan_link_service.get_ipv6_prefix_infos())
}
