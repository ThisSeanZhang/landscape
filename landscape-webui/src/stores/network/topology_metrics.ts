import { defineStore } from "pinia";
import { onMounted, onUnmounted, ref } from "vue";
import { get_iface_stats, get_src_ip_stats } from "@/api/metric";
import type {
  IfaceRealtimeStat,
  IpRealtimeStat,
} from "@landscape-router/types/api/schemas";

export const useTopologyMetricsStore = defineStore("topology_metrics", () => {
  const subscribers = ref(0);
  const failed = ref(false);
  const updatedAt = ref<number>();
  const src_ip_active = ref(false);
  const iface_stats = ref<IfaceRealtimeStat[]>([]);
  const src_ip_stats = ref<IpRealtimeStat[]>([]);
  let pending: Promise<void> | undefined;

  function UPDATE_INFO() {
    if (!subscribers.value) return;
    pending ??= Promise.all([
      get_iface_stats().catch(() => undefined),
      src_ip_active.value
        ? get_src_ip_stats().catch(() => undefined)
        : Promise.resolve(undefined),
    ])
      .then(([ifaces, srcIps]) => {
        failed.value = ifaces === undefined;
        if (ifaces !== undefined) {
          updatedAt.value = Date.now();
          iface_stats.value = ifaces;
        }
        if (srcIps !== undefined) src_ip_stats.value = srcIps;
      })
      .finally(() => {
        pending = undefined;
      });
    return pending;
  }
  return {
    subscribers,
    failed,
    updatedAt,
    src_ip_active,
    iface_stats,
    src_ip_stats,
    UPDATE_INFO,
  };
});

export function useInterfaceMetrics() {
  const metrics = useTopologyMetricsStore();
  onMounted(() => {
    if (++metrics.subscribers === 1) void metrics.UPDATE_INFO();
  });
  onUnmounted(() => {
    metrics.subscribers--;
  });
  return metrics;
}
