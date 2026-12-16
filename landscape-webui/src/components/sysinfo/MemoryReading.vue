<script setup lang="ts">
import type { CardLayout } from "@/components/dashboard/cardLayout";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
defineProps<{
  title: string;
  layout?: CardLayout;
  data: {
    percentage: number;
    used: string;
    unused: string;
    total: string;
    enabled?: boolean;
  };
  color: string;
}>();
const { t } = useI18n();
const theme = useThemeVars();
</script>

<template>
  <div class="memory-reading">
    <n-statistic :label="title">
      <n-text v-if="data.enabled !== false" :style="{ color }"
        >{{ data.percentage.toFixed(1) }}%</n-text
      >
      <n-text v-else depth="3">--</n-text>
    </n-statistic>
    <div class="capacity">
      <div
        class="breakdown"
        v-if="layout === 'expanded' && data.enabled !== false"
      >
        <span>{{ t("sysinfo.used") }} {{ data.used }} GB</span>
        <span>{{ t("sysinfo.unused") }} {{ data.unused }} GB</span>
      </div>
      <n-text
        v-else-if="data.enabled !== false"
        :title="t('sysinfo.used') + ' / ' + t('sysinfo.total')"
        >{{ data.used }} / {{ data.total }} GB</n-text
      >
      <n-text v-else depth="3">{{ t("sysinfo.disabled") }}</n-text>
      <div
        class="meter"
        :role="data.enabled === false ? undefined : 'meter'"
        :aria-hidden="data.enabled === false"
        :aria-label="title"
        :aria-valuenow="data.percentage"
        aria-valuemin="0"
        aria-valuemax="100"
      >
        <span :style="{ width: data.percentage + '%', background: color }" />
      </div>
    </div>
  </div>
</template>

<style scoped>
.memory-reading {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.45fr);
  align-items: center;
  gap: 14px;
}
.capacity {
  display: grid;
  gap: 12px;
  font-size: 15px;
  font-variant-numeric: tabular-nums;
  text-align: right;
}
.meter {
  height: 10px;
  border-radius: 3px;
  overflow: hidden;
  background: v-bind("theme.dividerColor");
}
.meter span {
  display: block;
  height: 100%;
}
@container (max-width:370px) {
  .capacity {
    font-size: 13px;
    gap: 10px;
  }
}
.narrow .memory-reading,
.wide .memory-reading {
  grid-template-columns: 1fr;
  gap: 4px;
}
.narrow .capacity,
.wide .capacity {
  font-size: 12px;
  gap: 6px;
  text-align: left;
}
.wide .memory-reading {
  grid-template-columns: 1fr 1.4fr;
}
.wide .capacity {
  text-align: right;
}
.expanded .memory-reading {
  grid-template-columns: minmax(0, 1fr) minmax(0, 2fr);
}
.breakdown {
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  font-size: clamp(12px, 2.5cqw, 16px);
}
.expanded .meter {
  height: 14px;
}
</style>
