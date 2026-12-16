import { get_all_lan_ipv6_status } from "@/api/network/services/lan_ipv6";
import { defineInterfaceStatusStore } from "./interface_status";

export const useLanIPv6Store = defineInterfaceStatusStore(
  "status_lan_ipv6",
  get_all_lan_ipv6_status,
);
