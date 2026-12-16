import type { RouteRecordRaw } from "vue-router";
import DnsRedirect from "@/views/dns/DnsRedirect.vue";
import DnsUpstream from "@/views/dns/DnsUpstream.vue";

export const dnsRoutes: RouteRecordRaw[] = [
  {
    path: "/dns/redirect",
    name: "routes.dns-redirect",
    component: DnsRedirect,
  },
  {
    path: "/dns/upstream",
    name: "routes.dns-upstream",
    component: DnsUpstream,
  },
];
