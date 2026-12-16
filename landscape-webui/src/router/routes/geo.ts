import type { RouteRecordRaw } from "vue-router";
import GeoDatabase from "@/views/geo/GeoDatabase.vue";

export const geoRoutes: RouteRecordRaw[] = [
  {
    path: "/geo/domain",
    name: "routes.geo-domain",
    component: GeoDatabase,
    props: { kind: "site" },
  },
  {
    path: "/geo/ip",
    name: "routes.geo-ip",
    component: GeoDatabase,
    props: { kind: "ip" },
  },
];
