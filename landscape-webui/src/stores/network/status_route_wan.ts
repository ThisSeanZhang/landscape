import { get_all_route_wan_status } from "@/api/network/route/wan";
import { defineInterfaceStatusStore } from "./interface_status";

export const useRouteWanConfigStore = defineInterfaceStatusStore(
  "status_route_wan",
  get_all_route_wan_status,
);
