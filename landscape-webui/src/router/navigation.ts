import type { Component } from "vue";
import {
  CertificateIcon,
  ContainerIcon,
  DevicesIcon,
  DnsServerIcon,
  DockerIcon,
  FirewallIcon,
  FlowIcon,
  GatewayIcon,
  GaugeIcon,
  GeoDatabaseIcon,
  MetricsIcon,
  LockIcon,
  OverviewIcon,
  SettingsIcon,
  TopologyIcon,
} from "@/icons";

export interface NavigationItem {
  name: string;
  icon?: Component;
  children?: NavigationItem[];
  hideWhenUnavailable?: boolean;
}

export const navigation: NavigationItem[] = [
  {
    name: "routes.dashboard",
    icon: OverviewIcon,
  },
  {
    name: "routes.topology",
    icon: TopologyIcon,
  },
  {
    name: "routes.flow",
    icon: FlowIcon,
  },
  {
    name: "routes.portal-profiles",
    icon: LockIcon,
  },
  {
    name: "routes.mac-binding",
    icon: DevicesIcon,
  },
  {
    name: "routes.network-status",
    icon: GaugeIcon,
    children: [
      { name: "routes.lan-devices" },
      { name: "routes.routes" },
      { name: "routes.ipv6-pd" },
    ],
  },
  {
    name: "routes.firewall-nat",
    icon: FirewallIcon,
    children: [
      { name: "routes.firewall" },
      { name: "routes.nat-v4" },
      { name: "routes.nat-v6" },
    ],
  },
  {
    name: "routes.dns",
    icon: DnsServerIcon,
    children: [
      { name: "routes.dns-upstream" },
      { name: "routes.dns-redirect" },
    ],
  },
  {
    name: "routes.geo",
    icon: GeoDatabaseIcon,
    children: [{ name: "routes.geo-domain" }, { name: "routes.geo-ip" }],
  },
  {
    name: "routes.domains",
    icon: CertificateIcon,
    children: [
      { name: "routes.dns-provider-profiles" },
      { name: "routes.ddns" },
      { name: "routes.cert-accounts" },
      { name: "routes.certs" },
    ],
  },
  {
    name: "routes.gateway",
    icon: GatewayIcon,
  },
  {
    name: "routes.docker",
    icon: DockerIcon,
  },
  {
    name: "routes.container",
    icon: ContainerIcon,
  },
  {
    name: "routes.metric-group",
    icon: MetricsIcon,
    children: [
      { name: "routes.dns-metric" },
      { name: "routes.self-monitor-memory", hideWhenUnavailable: true },
      { name: "routes.connect-live" },
      { name: "routes.connect-iface" },
      { name: "routes.connect-src" },
      { name: "routes.connect-dst" },
      { name: "routes.connect-history" },
    ],
  },
  {
    name: "routes.config",
    icon: SettingsIcon,
  },
];
