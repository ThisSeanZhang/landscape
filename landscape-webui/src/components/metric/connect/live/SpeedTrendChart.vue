<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import MetricLineChart from "@/components/metric/connect/MetricLineChart.vue";
import { formatRate } from "@/lib/util";

export interface SpeedPoint {
  ingress_bps: number;
  egress_bps: number;
}

export interface NamedSpeedSeries {
  label: string;
  points: SpeedPoint[];
}

interface Props {
  title: string;
  timestamps: number[];
  series: NamedSpeedSeries[];
  singleTargetLabel?: string | null;
  height?: number;
}

const props = withDefaults(defineProps<Props>(), {
  singleTargetLabel: null,
  height: 200,
});

const emit = defineEmits<{
  (e: "clear-target"): void;
}>();

const { t } = useI18n();
const mode = ref<"total" | "ingress" | "egress">("total");

const chartSeries = computed(() => {
  const ts = props.timestamps;
  if (ts.length === 0 || props.series.length === 0) {
    return [];
  }

  // When a single target is focused, plot ingress and egress as two separate curves.
  if (props.singleTargetLabel && props.series.length === 1) {
    const only = props.series[0];
    return [
      {
        name: t("metric.connect.col.ingress_rate"),
        data: ts.map((time, i): [number, number] => [
          time,
          only.points[i]?.ingress_bps ?? 0,
        ]),
      },
      {
        name: t("metric.connect.col.egress_rate"),
        data: ts.map((time, i): [number, number] => [
          time,
          only.points[i]?.egress_bps ?? 0,
        ]),
      },
    ];
  }

  return props.series.map((item) => ({
    name: item.label,
    data: ts.map((time, i): [number, number] => {
      const point = item.points[i];
      if (!point) return [time, 0];
      if (mode.value === "ingress") return [time, point.ingress_bps];
      if (mode.value === "egress") return [time, point.egress_bps];
      return [time, point.ingress_bps + point.egress_bps];
    }),
  }));
});
</script>

<template>
  <n-card
    size="small"
    :bordered="false"
    style="margin-bottom: 12px; background-color: #f9f9f910"
  >
    <n-flex
      align="center"
      justify="space-between"
      style="margin-bottom: 8px"
      :wrap="true"
      size="small"
    >
      <n-flex align="center" size="small">
        <span style="font-weight: 600; font-size: 14px">{{ title }}</span>
        <n-tag
          v-if="singleTargetLabel"
          size="small"
          type="info"
          closable
          @close="emit('clear-target')"
        >
          {{ singleTargetLabel }}
        </n-tag>
      </n-flex>

      <n-radio-group
        v-if="!singleTargetLabel"
        v-model:value="mode"
        size="small"
      >
        <n-radio-button value="total">
          {{ t("metric.connect.stats.trend_direction_all") }}
        </n-radio-button>
        <n-radio-button value="ingress">
          {{ t("metric.connect.col.ingress_rate") }}
        </n-radio-button>
        <n-radio-button value="egress">
          {{ t("metric.connect.col.egress_rate") }}
        </n-radio-button>
      </n-radio-group>
    </n-flex>

    <MetricLineChart
      v-if="chartSeries.length > 0"
      compact
      :height="height"
      :series="chartSeries"
      x-axis-title=""
      y-axis-title=""
      :value-formatter="formatRate"
    />
    <n-empty
      v-else
      size="small"
      :description="t('metric.connect.stats.trend_no_data')"
      :style="{ height: `${height}px`, justifyContent: 'center' }"
    />
  </n-card>
</template>
