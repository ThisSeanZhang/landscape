import { get_all_wifi_status } from "@/api/network/services/wifi";
import { defineInterfaceStatusStore } from "./interface_status";

export const useWifiConfigStore = defineInterfaceStatusStore(
  "status_wifi",
  get_all_wifi_status,
);
