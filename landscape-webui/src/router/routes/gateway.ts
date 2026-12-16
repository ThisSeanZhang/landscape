import type { RouteRecordRaw } from "vue-router";
import Gateway from "@/views/gateway/Gateway.vue";

export const gatewayRoutes: RouteRecordRaw[] = [
  {
    path: "/gateway",
    name: "routes.gateway",
    component: Gateway,
    meta: { capability: "gateway" },
  },
];
