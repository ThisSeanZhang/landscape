import type { RouteRecordRaw } from "vue-router";
import EnrolledDevice from "@/views/network/EnrolledDevice.vue";
import PortalProfiles from "@/views/network/PortalProfiles.vue";
import Flow from "@/views/network/Flow.vue";
import Topology from "@/views/network/Topology.vue";
import IPv6PD from "@/views/network/status/IPv6PD.vue";
import LanDevices from "@/views/network/status/LanDevices.vue";
import RouteStatus from "@/views/network/status/RouteStatus.vue";

export const networkRoutes: RouteRecordRaw[] = [
  {
    path: "/topology",
    name: "routes.topology",
    redirect: { name: "routes.topology-logical" },
  },
  {
    path: "/topology/logical",
    name: "routes.topology-logical",
    component: Topology,
    props: { mode: "logical" },
    meta: { activeMenu: "routes.topology" },
  },
  {
    path: "/topology/physical",
    name: "routes.topology-physical",
    component: Topology,
    props: { mode: "physical" },
    meta: { activeMenu: "routes.topology" },
  },
  {
    path: "/flow",
    name: "routes.flow",
    component: Flow,
  },
  {
    path: "/network/portal-profiles",
    name: "routes.portal-profiles",
    component: PortalProfiles,
    meta: { activeMenu: "routes.topology" },
  },
  {
    path: "/mac-binding",
    name: "routes.mac-binding",
    component: EnrolledDevice,
  },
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
