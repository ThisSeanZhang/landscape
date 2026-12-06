import { NetDev } from "@/lib/network/dev";
import axios from "axios";
import {
  getIfaces,
  setController as add_controller,
  createBridge,
  createDev as create_dev,
  deleteIface as delete_iface,
  deleteBridge as delete_bridge,
  createVlan,
  deleteVlan as delete_vlan,
  manageIface as manage_iface,
  changeZone as change_zone,
  changeDevStatus as change_iface_status,
  changeWifiMode as change_wifi_mode,
} from "@landscape-router/types/api/interfaces/interfaces";
import type { VlanCreate } from "@landscape-router/types/api/schemas";
import { applyInterceptors } from "@/api";

const networkAxios = applyInterceptors(
  axios.create({ baseURL: "/api/v1/interfaces", timeout: 30000 }),
);

export {
  add_controller,
  create_dev,
  delete_iface,
  delete_bridge,
  delete_vlan,
  manage_iface,
  change_zone,
  change_iface_status,
  change_wifi_mode,
};

export async function ifaces(): Promise<NetDev[]> {
  const data = await getIfaces();
  return NetDev.fromIfacesInfo(data);
}

export async function create_bridge(name: string) {
  return createBridge({ name });
}

export async function create_vlan(payload: VlanCreate) {
  return createVlan(payload);
}

export async function change_iface_boot_status(
  iface_name: string,
  enable_in_boot: boolean,
) {
  return networkAxios.post(
    `/${encodeURIComponent(iface_name)}/boot/${enable_in_boot}`,
  );
}
