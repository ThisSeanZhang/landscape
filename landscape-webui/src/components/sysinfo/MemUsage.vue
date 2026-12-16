<script setup lang="ts">
import type { CardLayout } from "@/components/dashboard/cardLayout";
import MemoryReading from "./MemoryReading.vue";
import OverviewSections from "@/components/dashboard/OverviewSections.vue";
import { useI18n } from "vue-i18n";
import { computed } from "vue";
import { useRouter } from "vue-router";
import { useThemeVars } from "naive-ui";
import { ChartIcon } from "@/icons";
import SampleStatus from "./SampleStatus.vue";
import { useFetchIntervalStore } from "@/stores/app/fetch_interval";
import { useSysInfo } from "@/stores/system/systeminfo";

import { useCapabilityStore } from "@/stores/system/capability";
const capabilities = useCapabilityStore();
const sysinfo = useSysInfo();
const polling = useFetchIntervalStore();
const router = useRouter();
defineProps<{ layout?: CardLayout }>();
const { t } = useI18n({ useScope: "global" });
const themeVars = useThemeVars();

// Format bytes to GB with 2 decimal places
const formatGB = (bytes: number) => (bytes / 1024 / 1024 / 1024).toFixed(2);

// Memory data
const memData = computed(() => {
  const mem = sysinfo.router_status.mem;
  return {
    total: formatGB(mem.total_mem),
    unused: formatGB(mem.total_mem - mem.used_mem),
    used: formatGB(mem.used_mem),
    percentage: mem.total_mem > 0 ? (mem.used_mem / mem.total_mem) * 100 : 0,
  };
});

// Swap data
const swapData = computed(() => {
  const mem = sysinfo.router_status.mem;
  return {
    total: formatGB(mem.total_swap),
    unused: formatGB(mem.total_swap - mem.used_swap),
    used: formatGB(mem.used_swap),
    percentage: mem.total_swap > 0 ? (mem.used_swap / mem.total_swap) * 100 : 0,
    enabled: mem.total_swap > 0,
  };
});

// Get color based on usage percentage
const getUsageColor = (percentage: number) => {
  if (percentage >= 90) return themeVars.value.errorColor;
  if (percentage >= 70) return themeVars.value.warningColor;
  return themeVars.value.successColor;
};
</script>

<template>
  <n-card content-style="display: flex; flex-direction: column; height: 100%;">
    <!-- Header -->
    <template #header>
      <n-flex align="center" justify="space-between">
        <n-flex align="center" :size="4">
          <span>{{ t("sysinfo.mem") }}</span>
          <n-tooltip v-if="capabilities.HAS('mem_track')" trigger="hover">
            <template #trigger>
              <n-button
                quaternary
                circle
                size="tiny"
                @click="router.push('/self-monitor/memory')"
              >
                <template #icon>
                  <n-icon><ChartIcon /></n-icon>
                </template>
              </n-button>
            </template>
            {{ t("self_monitor.mem.title") }}
          </n-tooltip>
        </n-flex>
        <n-tag
          v-if="layout !== 'compact' && sysinfo.lastSampleAt !== undefined"
          size="small"
          :bordered="false"
          >{{ memData.total }} GB</n-tag
        >
      </n-flex>
    </template>

    <SampleStatus
      :failed="sysinfo.sampleFailed"
      :updated-at="sysinfo.lastSampleAt"
      @retry="polling.refreshNow"
    />
    <template v-if="sysinfo.lastSampleAt !== undefined">
      <div v-if="layout === 'compact'">
        <div class="overview-line">
          <strong class="overview-value"
            >{{ memData.percentage.toFixed(1) }}%</strong
          >
          <small>{{ memData.used }} / {{ memData.total }} GB</small>
        </div>
        <div class="overview-meter" aria-hidden="true">
          <span
            :style="{
              width: memData.percentage + '%',
              background: getUsageColor(memData.percentage),
            }"
          />
        </div>
      </div>
      <template v-else>
        <OverviewSections :layout="layout">
          <MemoryReading
            :layout="layout"
            :title="t('sysinfo.memory_usage')"
            :data="memData"
            :color="getUsageColor(memData.percentage)"
          />
          <template #below>
            <MemoryReading
              :layout="layout"
              :title="t('sysinfo.swap_usage')"
              :data="swapData"
              :color="getUsageColor(swapData.percentage)"
            />
          </template>
        </OverviewSections>
      </template>
    </template>
  </n-card>
</template>
