<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
import { ArrowDownIcon, ArrowUpIcon } from "@/icons";
import type { IfaceRealtimeStat } from "@landscape-router/types/api/schemas";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { get_iface_stats } from "@/api/metric";
import { useMetricAutoRefresh } from "@/composables/useMetricAutoRefresh";
import { useAsyncState } from "@vueuse/core";
import ConnectViewSwitcher from "@/components/metric/connect/ConnectViewSwitcher.vue";
import SpeedTrendChart, {
  type SpeedPoint,
} from "@/components/metric/connect/live/SpeedTrendChart.vue";
import { formatPackets, formatRate } from "@/lib/util";

const MAX_TREND_SLOTS = 60;

interface IfaceTrendSlot {
  timestamp: number;
  byIface: Map<number, SpeedPoint>;
}

const { t } = useI18n();
const themeVars = useThemeVars();
const selectedIfindex = ref<number | null>(null);
const trendSlots = ref<IfaceTrendSlot[]>([]);

const {
  state: ifaceStats,
  isLoading,
  execute: refresh,
} = useAsyncState<IfaceRealtimeStat[]>(
  async () => {
    const stats = await get_iface_stats();
    const byIface = new Map<number, SpeedPoint>();
    for (const item of stats) {
      byIface.set(item.ifindex, {
        ingress_bps: item.stats.ingress_bps || 0,
        egress_bps: item.stats.egress_bps || 0,
      });
    }
    const next = [...trendSlots.value, { timestamp: Date.now(), byIface }];
    if (next.length > MAX_TREND_SLOTS) {
      next.splice(0, next.length - MAX_TREND_SLOTS);
    }
    trendSlots.value = next;
    return stats;
  },
  [],
  { resetOnExecute: false },
);
useMetricAutoRefresh(refresh, isLoading);

const ifaceNodeStore = useIfaceNodeStore();

const trendTimestamps = computed(() =>
  trendSlots.value.map((slot) => slot.timestamp),
);

const trendSeries = computed(() => {
  const slots = trendSlots.value;
  if (slots.length === 0) return [];

  const indices = new Set<number>();
  if (selectedIfindex.value !== null) {
    indices.add(selectedIfindex.value);
  } else {
    for (const slot of slots) {
      for (const idx of slot.byIface.keys()) {
        indices.add(idx);
      }
    }
  }

  return Array.from(indices)
    .map((ifindex) => {
      const points = slots.map(
        (slot) =>
          slot.byIface.get(ifindex) ?? { ingress_bps: 0, egress_bps: 0 },
      );
      const total = points.reduce(
        (acc, p) => acc + p.ingress_bps + p.egress_bps,
        0,
      );
      return { ifindex, label: ifaceName(ifindex), points, total };
    })
    .sort((a, b) => b.total - a.total || a.ifindex - b.ifindex)
    .map(({ label, points }) => ({ label, points }));
});

function toggleIface(ifindex: number) {
  selectedIfindex.value = selectedIfindex.value === ifindex ? null : ifindex;
}

const ifaceRows = computed(() =>
  [...ifaceStats.value].sort(
    (a, b) =>
      (b.stats.egress_bps || 0) +
      (b.stats.ingress_bps || 0) -
      ((a.stats.egress_bps || 0) + (a.stats.ingress_bps || 0)),
  ),
);

const totalStats = computed(() => {
  const stats = {
    ingressBps: 0,
    egressBps: 0,
    ingressPps: 0,
    egressPps: 0,
    activeConns: 0,
  };
  ifaceRows.value.forEach((item) => {
    stats.ingressBps += item.stats.ingress_bps || 0;
    stats.egressBps += item.stats.egress_bps || 0;
    stats.ingressPps += item.stats.ingress_pps || 0;
    stats.egressPps += item.stats.egress_pps || 0;
    stats.activeConns += item.stats.active_conns || 0;
  });
  return stats;
});

function ifaceName(ifindex: number) {
  return ifaceNodeStore.FIND_DEV_BY_IFINDEX(ifindex)?.name ?? `#${ifindex}`;
}

onMounted(async () => {
  await ifaceNodeStore.UPDATE_INFO();
});
</script>

<template>
  <n-flex vertical style="flex: 1; overflow: hidden">
    <n-card
      size="small"
      :bordered="false"
      style="margin-bottom: 12px; background-color: #f9f9f910"
    >
      <n-flex align="center" justify="space-between">
        <ConnectViewSwitcher />

        <n-flex align="center" size="large">
          <n-flex align="center" size="small">
            <span style="color: #888; font-size: 13px"
              >{{ t("metric.connect.stats.total_active_ifaces") }}:</span
            >
            <span style="font-weight: bold">{{ ifaceRows.length }}</span>
          </n-flex>
          <n-divider vertical />
          <n-flex align="center" size="small">
            <span style="color: #888; font-size: 13px"
              >{{ t("metric.connect.stats.total_active_conns") }}:</span
            >
            <span style="font-weight: bold">{{ totalStats.activeConns }}</span>
          </n-flex>
          <n-divider vertical />
          <n-flex align="center" size="small">
            <span style="color: #888; font-size: 13px"
              >{{ t("metric.connect.stats.total_egress") }}:</span
            >
            <span :style="{ fontWeight: 'bold', color: themeVars.infoColor }">{{
              formatRate(totalStats.egressBps)
            }}</span>
          </n-flex>
          <n-divider vertical />
          <n-flex align="center" size="small">
            <span style="color: #888; font-size: 13px"
              >{{ t("metric.connect.stats.total_ingress") }}:</span
            >
            <span
              :style="{ fontWeight: 'bold', color: themeVars.successColor }"
              >{{ formatRate(totalStats.ingressBps) }}</span
            >
          </n-flex>
        </n-flex>
      </n-flex>
    </n-card>

    <SpeedTrendChart
      :title="t('metric.connect.stats.iface_trend_1m')"
      :timestamps="trendTimestamps"
      :series="trendSeries"
      :single-target-label="
        selectedIfindex !== null ? ifaceName(selectedIfindex) : null
      "
      @clear-target="selectedIfindex = null"
    />

    <n-flex align="center" justify="space-between" style="margin-bottom: 12px">
      <n-h3 style="margin: 0">{{ t("metric.connect.stats.live_iface") }}</n-h3>
      <n-button @click="refresh()" :loading="isLoading" type="primary">
        {{ t("metric.connect.stats.refresh_sample") }}
      </n-button>
    </n-flex>

    <n-grid :cols="1" :x-gap="12" :y-gap="12">
      <n-gi v-for="item in ifaceRows" :key="item.ifindex">
        <n-card
          size="small"
          :bordered="selectedIfindex === item.ifindex"
          style="background-color: #f9f9f910; cursor: pointer"
          @click="toggleIface(item.ifindex)"
        >
          <n-flex align="center" justify="space-between">
            <n-flex vertical size="small">
              <n-flex align="center" size="small">
                <span style="font-size: 18px; font-weight: 700">{{
                  ifaceName(item.ifindex)
                }}</span>
                <n-tag size="small" :bordered="false">
                  {{ t("metric.connect.col.ifindex") }} {{ item.ifindex }}
                </n-tag>
              </n-flex>
              <span style="color: #888">
                {{ t("metric.connect.col.active_conns") }}:
                {{ item.stats.active_conns }}
              </span>
            </n-flex>

            <n-flex align="center" size="large">
              <n-flex
                align="center"
                :wrap="false"
                size="small"
                style="width: 150px"
              >
                <n-icon :color="themeVars.infoColor" size="22">
                  <ArrowUpIcon />
                </n-icon>
                <n-flex vertical :size="[-4, 0]">
                  <span style="font-size: 15px; font-weight: 700">{{
                    formatRate(item.stats.egress_bps)
                  }}</span>
                  <span style="font-size: 11px; color: #888">{{
                    formatPackets(item.stats.egress_pps)
                  }}</span>
                </n-flex>
              </n-flex>

              <n-flex
                align="center"
                :wrap="false"
                size="small"
                style="width: 150px"
              >
                <n-icon :color="themeVars.successColor" size="22">
                  <ArrowDownIcon />
                </n-icon>
                <n-flex vertical :size="[-4, 0]">
                  <span style="font-size: 15px; font-weight: 700">{{
                    formatRate(item.stats.ingress_bps)
                  }}</span>
                  <span style="font-size: 11px; color: #888">{{
                    formatPackets(item.stats.ingress_pps)
                  }}</span>
                </n-flex>
              </n-flex>
            </n-flex>
          </n-flex>
        </n-card>
      </n-gi>
    </n-grid>
  </n-flex>
</template>
