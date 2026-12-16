<script setup lang="ts">
import type { CardLayout } from "@/components/dashboard/cardLayout";
import OverviewSections from "@/components/dashboard/OverviewSections.vue";
import { computed } from "vue";
import { useThemeVars } from "naive-ui";
import SampleStatus from "./SampleStatus.vue";
import { useFetchIntervalStore } from "@/stores/app/fetch_interval";
import { useSysInfo } from "@/stores/system/systeminfo";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useI18n } from "vue-i18n";

const props = defineProps<{ layout?: CardLayout }>();
const { t } = useI18n({ useScope: "global" });
const themeVars = useThemeVars();
const sysinfo = useSysInfo();
const polling = useFetchIntervalStore();
const frontEndStore = useFrontEndStore();

const cpus = computed(() => sysinfo.router_status.cpus);

const cpuCount = computed(() => cpus.value.length);

const dense = computed(
  () => cpuCount.value > (props.layout === "narrow" ? 5 : 8),
);

const cpuModel = computed(() => {
  const cpu = cpus.value[0];
  if (!cpu) return "";
  const brand = cpu.brand;
  if (frontEndStore.presentation_mode) {
    const firstSpace = brand.indexOf(" ");
    return firstSpace > 0 ? brand.substring(0, firstSpace) + " ***" : brand;
  }
  return brand;
});

const load_avg = computed(() => sysinfo.router_status.load_avg);

const globalUsage = computed(() => sysinfo.router_status.global_cpu_info);

const globalTemp = computed(() => sysinfo.router_status.global_cpu_temp);

// Helper to get color based on usage percentage (0-100)
const getUsageColor = (usage: number) => {
  if (usage >= 80) return themeVars.value.errorColor;
  if (usage >= 50) return themeVars.value.warningColor;
  return themeVars.value.successColor;
};

// Helper to get color based on temperature (Celsius)
const getTempColor = (temp: number) => {
  if (temp >= 80) return themeVars.value.errorColor;
  if (temp >= 60) return themeVars.value.warningColor;
  return themeVars.value.successColor;
};

// Format CPU index for display
const getCpuIndex = (name: string, index: number) => {
  // Try to extract number from name like "CPU 0", "cpu1", etc.
  const match = name.match(/\d+/);
  return match ? match[0] : String(index);
};
</script>

<template>
  <n-card content-style="display: flex; flex-direction: column; height: 100%;">
    <!-- Header -->
    <template #header>
      <div class="cpu-heading">
        <span>CPU</span>
        <span v-if="layout !== 'compact'" class="cpu-model"
          ><n-ellipsis :tooltip="{ width: 300 }">{{
            cpuModel
          }}</n-ellipsis></span
        >
        <n-tag
          v-if="layout !== 'compact' && sysinfo.lastSampleAt !== undefined"
          size="small"
          :bordered="false"
          >{{ cpuCount }} {{ t("sysinfo.cores") }}</n-tag
        >
      </div>
    </template>

    <SampleStatus
      :failed="sysinfo.sampleFailed"
      :updated-at="sysinfo.lastSampleAt"
      @retry="polling.refreshNow"
    />
    <template v-if="sysinfo.lastSampleAt !== undefined">
      <div v-if="layout === 'compact'">
        <div class="overview-line">
          <strong class="overview-value">{{ globalUsage.toFixed(1) }}%</strong>
          <small v-if="globalTemp != null">{{ globalTemp.toFixed(1) }}°C</small>
        </div>
        <div class="overview-meter" aria-hidden="true">
          <span
            :style="{
              width: globalUsage + '%',
              background: getUsageColor(globalUsage),
            }"
          />
        </div>
      </div>
      <template v-else>
        <OverviewSections :layout="layout">
          <!-- Global Stats -->
          <n-flex
            class="cpu-stats"
            :wrap="false"
            :vertical="layout === 'narrow'"
            :size="layout === 'narrow' ? 2 : 8"
            justify="space-between"
          >
            <n-statistic :label="t('sysinfo.total_cpu_usage')">
              <n-text :style="{ color: getUsageColor(globalUsage) }">
                {{ globalUsage.toFixed(1) }}%
              </n-text>
            </n-statistic>
            <n-statistic :label="t('sysinfo.cpu_temp')">
              <n-text
                v-if="globalTemp != null"
                :style="{ color: getTempColor(globalTemp) }"
              >
                {{ globalTemp.toFixed(1) }}°C
              </n-text>
              <n-tooltip v-else trigger="hover">
                <template #trigger>
                  <n-text depth="3" style="cursor: help">N/A</n-text>
                </template>
                {{ t("sysinfo.no_sensor") }}
              </n-tooltip>
            </n-statistic>
            <n-statistic :label="t('sysinfo.average_load')">
              <n-ellipsis
                >{{ load_avg.one }} / {{ load_avg.five }} /
                {{ load_avg.fifteen }}</n-ellipsis
              >
            </n-statistic>
          </n-flex>

          <template #below>
            <div
              v-if="cpuCount"
              class="core-meters"
              :class="{ dense }"
              :style="{ '--cores': Math.min(32, cpuCount) }"
            >
              <n-tooltip v-for="(cpu, index) in cpus" :key="cpu.name">
                <template #trigger>
                  <div class="cpu-core-box">
                    <span v-if="!dense" class="core-name">{{
                      getCpuIndex(cpu.name, index)
                    }}</span>
                    <span class="core-level"
                      ><span
                        :style="{
                          height: cpu.usage + '%',
                          backgroundColor: getUsageColor(cpu.usage),
                        }"
                    /></span>
                    <span v-if="!dense">{{ Math.round(cpu.usage) }}%</span>
                    <small
                      v-if="layout === 'expanded' && !dense && cpu.frequency"
                      class="frequency"
                      >{{ cpu.frequency }} MHz</small
                    >
                  </div>
                </template>
                {{ cpu.name }} · {{ cpu.usage.toFixed(1) }}% ·
                {{ cpu.frequency }} MHz
                <template v-if="cpu.temperature">
                  · {{ cpu.temperature.toFixed(1) }}°C</template
                >
              </n-tooltip>
            </div>
          </template>
        </OverviewSections>
      </template>
    </template>
  </n-card>
</template>

<style scoped>
.cpu-heading {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  align-items: center;
  white-space: nowrap;
  gap: 10px;
}
.cpu-model {
  color: v-bind("themeVars.textColor3");
  font-size: 13px;
  font-weight: 400;
}

.cpu-stats :deep(.n-statistic-value__content) {
  font-size: clamp(16px, 5.65cqw, 25px);
}
.core-meters {
  display: grid;
  grid-template-columns: repeat(var(--cores), minmax(0, 1fr));
  gap: clamp(4px, calc(4cqw - 9px), 12px);
}
.cpu-core-box {
  display: grid;
  gap: 3px;
  text-align: center;
  white-space: nowrap;
  font-size: 13px;
  line-height: 1.4;
  font-variant-numeric: tabular-nums;
}
.core-name {
  color: v-bind("themeVars.textColor3");
  font-size: 12px;
}
.core-level {
  background: v-bind("themeVars.dividerColor");
  height: clamp(20px, calc(31cqh - 48px), 56px);
  display: flex;
  align-items: end;
  border-radius: 3px;
  overflow: hidden;
}
.core-level span {
  width: 100%;
  min-height: 1px;
}
.dense {
  gap: 3px;
  max-height: clamp(44px, 30cqh, 108px);
  overflow: auto;
}
.dense .core-level {
  height: clamp(24px, 24cqh, 80px);
}
@container (max-width: 370px) {
  .cpu-core-box {
    font-size: 12px;
    gap: 2px;
  }
}
.frequency {
  color: v-bind("themeVars.textColor3");
  font-size: clamp(10px, 2cqw, 13px);
}
.expanded .core-meters {
  gap: clamp(4px, calc(3cqw - 11px), 12px);
}

.cpu-stats :deep(.n-statistic:last-child) {
  min-width: 0;
}
.cpu-stats :deep(.n-ellipsis) {
  vertical-align: bottom;
}
@container (max-height: 150px) {
  .wide .cpu-core-box {
    gap: 1px;
    line-height: 1.1;
  }
  .wide .core-level {
    height: clamp(12px, calc(100cqh - 70px), 46px);
  }
}
</style>
