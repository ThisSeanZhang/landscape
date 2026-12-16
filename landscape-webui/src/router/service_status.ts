import { RouteRecordRaw } from "vue-router";

import IPv6PD from "@/views/network/status/IPv6PD.vue";
import LanDevices from "@/views/network/status/LanDevices.vue";
import RouteStatus from "@/views/network/status/RouteStatus.vue";

const service_status_route: Array<RouteRecordRaw> = [
  {
    path: "/network/routes",
    name: "routes.routes",
    component: RouteStatus,
  },
  {
    path: "/network/ipv6-pd",
    name: "routes.ipv6-pd",
    component: IPv6PD,
  },
  {
    path: "/network/lan-devices",
    name: "routes.lan-devices",
    component: LanDevices,
  },
];

export default service_status_route;
