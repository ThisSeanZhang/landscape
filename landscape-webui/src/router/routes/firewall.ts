import type { RouteRecordRaw } from "vue-router";
import Firewall from "@/views/firewall/Firewall.vue";
import StaticNatMappingV4 from "@/views/firewall/StaticNatMappingV4.vue";
import StaticNatMappingV6 from "@/views/firewall/StaticNatMappingV6.vue";

export const firewallRoutes: RouteRecordRaw[] = [
  {
    path: "/firewall-nat/nat/v4",
    name: "routes.nat-v4",
    component: StaticNatMappingV4,
  },
  {
    path: "/firewall-nat/nat/v6",
    name: "routes.nat-v6",
    component: StaticNatMappingV6,
  },
  {
    path: "/firewall-nat/firewall",
    name: "routes.firewall",
    component: Firewall,
  },
];
