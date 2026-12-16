import { RouteRecordRaw } from "vue-router";
import DNSMetricPage from "@/views/metric/dns/DNSMetricPage.vue";
import LiveMetric from "@/views/metric/connect/LiveMetric.vue";
import ConnectHistoryPage from "@/views/metric/connect/ConnectHistoryPage.vue";
import IfaceMetric from "@/views/metric/connect/IfaceMetric.vue";
import LiveIpMetric from "@/views/metric/connect/LiveIpMetric.vue";

const metric_route: Array<RouteRecordRaw> = [
  {
    path: "/metrics/conn/live",
    name: "routes.connect-live",
    component: LiveMetric,
  },
  {
    path: "/metrics/conn/history",
    name: "routes.connect-history",
    component: ConnectHistoryPage,
    meta: { capability: "metric_persistent" },
  },
  {
    path: "/metrics/conn/iface",
    name: "routes.connect-iface",
    component: IfaceMetric,
  },
  {
    path: "/metrics/conn/src",
    name: "routes.connect-src",
    component: LiveIpMetric,
    props: { direction: "src" },
  },
  {
    path: "/metrics/conn/dst",
    name: "routes.connect-dst",
    component: LiveIpMetric,
    props: { direction: "dst" },
  },
  {
    path: "/metrics/conn/history-src",
    name: "routes.connect-history-src",
    component: ConnectHistoryPage,
    props: { direction: "src" },
    meta: {
      capability: "metric_persistent",
      activeMenu: "routes.connect-history",
    },
  },
  {
    path: "/metrics/conn/history-dst",
    name: "routes.connect-history-dst",
    component: ConnectHistoryPage,
    props: { direction: "dst" },
    meta: {
      capability: "metric_persistent",
      activeMenu: "routes.connect-history",
    },
  },
  {
    path: "/metrics/dns",
    name: "routes.dns-metric",
    component: DNSMetricPage,
  },
];

export default metric_route;
