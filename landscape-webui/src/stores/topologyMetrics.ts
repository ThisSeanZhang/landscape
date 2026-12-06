import { defineStore } from "pinia";
import { ref } from "vue";
import { get_iface_stats, get_src_ip_stats } from "@/api/metric";
import type {
  IfaceRealtimeStat,
  IpRealtimeStat,
} from "@landscape-router/types/api/schemas";

export const useTopologyMetricsStore = defineStore("topology_metrics", () => {
  const active = ref(false);
  const src_ip_active = ref(false);
  const iface_stats = ref<IfaceRealtimeStat[]>([]);
  const src_ip_stats = ref<IpRealtimeStat[]>([]);
  let pending: Promise<void> | undefined;

  function UPDATE_INFO() {
    if (!active.value) return;
    pending ??= Promise.all([
      get_iface_stats().catch(() => undefined),
      src_ip_active.value
        ? get_src_ip_stats().catch(() => undefined)
        : Promise.resolve(undefined),
    ])
      .then(([ifaces, srcIps]) => {
        if (ifaces !== undefined) iface_stats.value = ifaces;
        if (srcIps !== undefined) src_ip_stats.value = srcIps;
      })
      .finally(() => {
        pending = undefined;
      });
    return pending;
  }
  return {
    active,
    src_ip_active,
    iface_stats,
    src_ip_stats,
    UPDATE_INFO,
  };
});
