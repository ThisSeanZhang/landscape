import type { RouteRecordRaw } from "vue-router";
import CertAccounts from "@/views/domain/CertAccounts.vue";
import CertOrders from "@/views/domain/CertOrders.vue";
import DdnsJobs from "@/views/domain/DdnsJobs.vue";
import DnsProviderProfiles from "@/views/domain/DnsProviderProfiles.vue";

export const domainRoutes: RouteRecordRaw[] = [
  {
    path: "/domains/dns-providers",
    name: "routes.dns-provider-profiles",
    component: DnsProviderProfiles,
  },
  {
    path: "/domains/ddns",
    name: "routes.ddns",
    component: DdnsJobs,
  },
  {
    path: "/domains/cert-accounts",
    name: "routes.cert-accounts",
    component: CertAccounts,
  },
  {
    path: "/domains/certs",
    name: "routes.certs",
    component: CertOrders,
  },
];
