import type {
  WifiServiceConfig,
  ServiceStatus,
} from "@landscape-router/types/api/schemas";

import {
  getAllWifiServiceStatus,
  getWifiServiceConfig,
  createWifiConfig,
  updateWifiConfig,
  deleteAndStopWifiService,
} from "@landscape-router/types/api/wi-fi/wi-fi";

export async function get_all_wifi_status(): Promise<
  Map<string, ServiceStatus>
> {
  const data = await getAllWifiServiceStatus();
  return new Map(Object.entries(data));
}

export async function get_iface_wifi_config(
  iface_name: string,
): Promise<WifiServiceConfig> {
  return getWifiServiceConfig(iface_name, { silent: true });
}

export async function create_wifi_config(
  wifi_config: WifiServiceConfig,
): Promise<void> {
  await createWifiConfig(wifi_config);
}

export async function update_wifi_config(
  key: string,
  wifi_config: WifiServiceConfig,
): Promise<void> {
  await updateWifiConfig(key, wifi_config);
}

export async function stop_and_del_iface_wifi(name: string): Promise<void> {
  await deleteAndStopWifiService(name);
}
