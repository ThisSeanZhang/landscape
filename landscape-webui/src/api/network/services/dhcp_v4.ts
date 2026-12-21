import { useLanNetworkStore } from "@/stores/network/lan_network";
import type {
  DHCPv4ServiceConfig,
  ServiceStatus,
} from "@landscape-router/types/api/schemas";

import {
  getAllDhcpV4ServiceStatus,
  getDhcpV4ServiceConfig,
  createDhcpV4Config,
  updateDhcpV4Config,
  deleteAndStopDhcpV4Service,
} from "@landscape-router/types/api/dhcpv4/dhcpv4";

export async function get_all_dhcp_v4_status(): Promise<
  Map<string, ServiceStatus>
> {
  const data = await getAllDhcpV4ServiceStatus();
  return useLanNetworkStore().statusByIface(data);
}

export async function get_iface_dhcp_v4_config(
  lanNetworkId: string,
): Promise<DHCPv4ServiceConfig> {
  return getDhcpV4ServiceConfig(lanNetworkId, { silent: true });
}

export async function create_dhcp_v4_config(
  dhcp_v4_config: DHCPv4ServiceConfig,
): Promise<void> {
  await createDhcpV4Config(dhcp_v4_config);
}

export async function update_dhcp_v4_config(
  key: string,
  dhcp_v4_config: DHCPv4ServiceConfig,
): Promise<void> {
  await updateDhcpV4Config(key, dhcp_v4_config);
}

export async function stop_and_del_iface_dhcp_v4(name: string): Promise<void> {
  const networks = useLanNetworkStore();
  await networks.load();
  const id = networks.idForIface(name);
  if (id) await deleteAndStopDhcpV4Service(id);
}
