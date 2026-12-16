import { defineStore } from "pinia";
import { usePolling } from "@/composables/usePolling";

import { useSysInfo } from "@/stores/system/systeminfo";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { useDockerStore } from "@/stores/container/status_docker";
import { useLanIPv6Store } from "@/stores/network/status_lan_ipv6";
import { useLanDeviceStore } from "@/stores/network/lan_device";
import { useWifiConfigStore } from "@/stores/network/status_wifi";
import { useDHCPv4ConfigStore } from "@/stores/network/status_dhcp_v4";
import { useTopologyMetricsStore } from "@/stores/network/topology_metrics";
import { useRouteWanConfigStore } from "@/stores/network/status_route_wan";

import useDockerImgTask from "@/stores/container/docker_img_task";

export const useFetchIntervalStore = defineStore("fetch_interval", () => {
  const sysinfo = useSysInfo();
  const ifaceNodeStore = useIfaceNodeStore();
  const wanLinkStore = useWanLinkStore();
  const dockerStore = useDockerStore();
  const lanIpv6Store = useLanIPv6Store();
  const lanDeviceStore = useLanDeviceStore();
  const wifiConfigStore = useWifiConfigStore();
  const dhcpv4ConfigStore = useDHCPv4ConfigStore();
  const topologyMetrics = useTopologyMetricsStore();
  const routeWanConfigStore = useRouteWanConfigStore();

  const dockerImgTask = useDockerImgTask();
  const services = [
    sysinfo,
    dockerStore,
    ifaceNodeStore,
    wanLinkStore,
    lanIpv6Store,
    lanDeviceStore,
    wifiConfigStore,
    dhcpv4ConfigStore,
    topologyMetrics,
    routeWanConfigStore,
  ];

  return usePolling(async (isCurrent) => {
    for (const service of services) {
      if (!isCurrent()) return;
      await service.UPDATE_INFO();
    }
    if (isCurrent()) dockerImgTask.CONNECT();
  });
});
