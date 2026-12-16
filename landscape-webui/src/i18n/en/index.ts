import dashboard from "./dashboard";
import common from "./common";
import routes from "./routes";

import aboutUi from "./about/index";
import certUi from "./cert/index";
import certErr from "./cert/error";
import ddnsUi from "./ddns/index";
import ddnsErr from "./ddns/error";
import dnsProviderUi from "./dns_provider/index";
import dnsProviderErr from "./dns_provider/error";
import configUi from "./config/index";
import deviceUi from "./device/index";
import lan from "./lan_network/index";
import lanNetworkErr from "./lan_network/error";
import deviceErr from "./device/error";
import dhcpV4Ui from "./dhcp_v4/index";
import dhcpV4Err from "./dhcp_v4/error";
import dnsUi from "./dns/index";
import dnsErr from "./dns/error";
import dockerUi from "./docker/index";
import dockerErr from "./docker/error";
import containerUi from "./container/index";
import containerErr from "./container/error";
import firewallUi from "./firewall/index";
import firewallErr from "./firewall/error";
import flowUi from "./flow/index";
import flowErr from "./flow/error";
import gatewayUi from "./gateway/index";
import gatewayErr from "./gateway/error";
import geoUi from "./geo/index";
import geoErr from "./geo/error";
import interfaceUi from "./interface/index";
import interfaceErr from "./interface/error";
import lanIpv6Ui from "./lan_ipv6/index";
import lanIpv6Err from "./lan_ipv6/error";
import lanDeviceUi from "./lan_device/index";
import dnsMetrics from "./metrics/dns";
import connectMetrics from "./metrics/connect";
import selfMonitorUi from "./self_monitor/index";
import natUi from "./nat/index";
import natErr from "./nat/error";
import networkUi from "./network/index";
import notFoundUi from "./not_found/index";
import unavailableUi from "./unavailable/index";
import pppoeUi from "./pppoe/index";
import routeStatusUi from "./route_status/index";
import sysinfoUi from "./sysinfo/index";
import terminalUi from "./terminal/index";
import topologyUi from "./topology/index";
import wifiUi from "./wifi/index";
import wifiErr from "./wifi/error";
import wanLinkErr from "./wan_link/error";

import authErr from "./error/auth";
import configErr from "./error/config";
import serviceErr from "./error/service";
import commonErr from "./error/common";

export default {
  dashboard,
  common,
  routes,
  about: aboutUi,
  cert: certUi,
  ddns: ddnsUi,
  dns_provider: dnsProviderUi,
  config: configUi,
  device: deviceUi,
  dhcp_v4: dhcpV4Ui,
  dns: dnsUi,
  docker: dockerUi,
  container: containerUi,
  firewall: firewallUi,
  flow: flowUi,
  gateway: gatewayUi,
  geo: geoUi,
  interface: interfaceUi,
  lan_ipv6: lanIpv6Ui,
  lan_device: lanDeviceUi,
  nat: natUi,
  network: networkUi,
  not_found: notFoundUi,
  unavailable: unavailableUi,
  pppoe: pppoeUi,
  route_status: routeStatusUi,
  sysinfo: sysinfoUi,
  terminal: terminalUi,
  lan,
  topology: topologyUi,
  wifi: wifiUi,
  // "metric" is a cross-cutting concern for metrics display pages.
  // DNS metrics here display query analytics, not DNS feature configuration.
  metric: {
    dns: dnsMetrics,
    connect: connectMetrics,
  },
  self_monitor: selfMonitorUi,
  errors: {
    ...certErr,
    ...ddnsErr,
    ...dnsProviderErr,
    ...deviceErr,
    ...lanNetworkErr,
    ...dhcpV4Err,
    ...dnsErr,
    ...dockerErr,
    ...containerErr,
    ...firewallErr,
    ...flowErr,
    ...gatewayErr,
    ...geoErr,
    ...interfaceErr,
    ...lanIpv6Err,
    ...natErr,
    ...wanLinkErr,
    ...wifiErr,
    ...authErr,
    ...configErr,
    ...serviceErr,
    ...commonErr,
  },
};
