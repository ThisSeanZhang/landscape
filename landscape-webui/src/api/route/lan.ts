import { useLanNetworkStore } from "@/stores/lan_network";
import type {
  ServiceStatus,
  RouteLanServiceConfig,
} from "@landscape-router/types/api/schemas";

import {
  getAllRouteLanStatus,
  getRouteLanConfig,
  handleRouteLanStatus,
  deleteAndStopRouteLan,
} from "@landscape-router/types/api/route-lan/route-lan";

export async function get_all_route_lan_status(): Promise<
  Map<string, ServiceStatus>
> {
  const data = await getAllRouteLanStatus();
  return useLanNetworkStore().statusByIface(data);
}

export async function get_route_lan_config(
  id: string,
): Promise<RouteLanServiceConfig> {
  return await getRouteLanConfig(id);
}

export async function update_route_lans_config(
  config: RouteLanServiceConfig,
): Promise<void> {
  await handleRouteLanStatus(config);
}

export async function del_route_lans(iface_name: string): Promise<void> {
  const networks = useLanNetworkStore();
  await networks.load();
  const id = networks.idForIface(iface_name);
  if (id) await deleteAndStopRouteLan(id);
}
