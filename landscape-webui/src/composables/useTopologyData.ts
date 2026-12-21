import { onMounted, onUnmounted, ref } from "vue";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import { useLanNetworkStore } from "@/stores/network/lan_network";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useLanDeviceStore } from "@/stores/network/lan_device";
import { useDHCPv4ConfigStore } from "@/stores/network/status_dhcp_v4";
import { useLanIPv6Store } from "@/stores/network/status_lan_ipv6";
import { useInterfaceMetrics } from "@/stores/network/topology_metrics";
import { useRouteWanConfigStore } from "@/stores/network/status_route_wan";
import { useWanLinkStore } from "@/stores/network/wan_link";

export function useTopologyData() {
  const topology = useLanTopologyStore();
  const ifaceNodeStore = useIfaceNodeStore();
  const wanLinkStore = useWanLinkStore();
  const routeWanStore = useRouteWanConfigStore();
  const topologyMetrics = useInterfaceMetrics();
  const lanDeviceStore = useLanDeviceStore();
  const dhcpv4Store = useDHCPv4ConfigStore();
  const lanIpv6Store = useLanIPv6Store();

  const ready = ref(false);
  const refreshing = ref(false);
  let statusTimer: ReturnType<typeof setInterval> | undefined;

  async function refreshAll() {
    refreshing.value = true;
    try {
      await Promise.allSettled([
        topology.refresh(),
        topology.refreshStatus(),
        useLanNetworkStore().load(true),
        useEnrolledDeviceStore().UPDATE_INFO(),
        ifaceNodeStore.UPDATE_INFO(),
        wanLinkStore.UPDATE_INFO(),
        routeWanStore.UPDATE_INFO(),
        lanDeviceStore.UPDATE_INFO(),
        dhcpv4Store.UPDATE_INFO(),
        lanIpv6Store.UPDATE_INFO(),
        topologyMetrics.UPDATE_INFO(),
      ]);
    } finally {
      ready.value = true;
      refreshing.value = false;
    }
  }

  onMounted(() => {
    void refreshAll();
    statusTimer = setInterval(() => {
      void topology.refreshStatus();
    }, 5000);
  });

  onUnmounted(() => {
    if (statusTimer !== undefined) {
      clearInterval(statusTimer);
    }
  });
  return { ready, refreshing, refreshAll };
}
