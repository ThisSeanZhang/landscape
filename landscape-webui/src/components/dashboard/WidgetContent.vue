<script setup lang="ts">
import { computed, ref, type Component } from "vue";
import { useElementSize } from "@vueuse/core";
import { useThemeVars } from "naive-ui";
import { useI18n } from "vue-i18n";
import CPUUsage from "@/components/sysinfo/CPUUsage.vue";
import MemUsage from "@/components/sysinfo/MemUsage.vue";
import Temperatures from "@/components/sysinfo/Temperatures.vue";
import DnsStatusCard from "@/components/dns/DnsStatusCard.vue";
import SystemInfo from "@/components/sysinfo/SystemInfo.vue";
import InterfaceTraffic from "./InterfaceTraffic.vue";
import TopologyWidget from "./TopologyWidget.vue";
import { cardLayout } from "./cardLayout";
import type { Widget } from "./layout";

const props = defineProps<{ item: Widget }>();
const { t } = useI18n();
const theme = useThemeVars();
const element = ref<HTMLElement>();
const { width, height } = useElementSize(element);
const layout = computed(() => cardLayout(width.value, height.value));
const cards = new Map<string, Component>([
  ["cpu", CPUUsage],
  ["memory", MemUsage],
  ["temperature", Temperatures],
  ["dns", DnsStatusCard],
  ["system", SystemInfo],
] as const);
const card = computed(() => cards.get(props.item.type));
</script>

<template>
  <div
    ref="element"
    class="widget-body"
    :class="
      card || item.type === 'traffic'
        ? [layout, { detailed: layout !== 'compact' }]
        : []
    "
  >
    <component v-if="card" :is="card" :layout="layout" />
    <TopologyWidget v-else-if="item.type === 'topology'" />
    <InterfaceTraffic
      v-else-if="item.type === 'traffic'"
      :layout="layout"
      :name="item.config?.interface ?? ''"
    />
    <n-card v-else>{{ t("dashboard.unknown", { type: item.type }) }}</n-card>
  </div>
</template>

<style scoped>
.widget-body {
  height: 100%;
  overflow: auto;
  container-type: size;
}
.widget-body > .n-card {
  min-height: 100%;
  height: auto;
}
.compact :deep(.host-summary) {
  min-height: 100%;
  box-sizing: border-box;
  background: v-bind("theme.cardColor");
  border: 1px solid v-bind("theme.dividerColor");
  border-radius: 3px;
  padding-block: 6px;
}
.compact :deep(.host-identity strong),
.compact :deep(.host-identity small) {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.compact :deep(.overview-line) {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 4px;
}
.compact :deep(.overview-line small) {
  display: none;
}
@container (min-width: 224px) {
  .compact :deep(.overview-line small) {
    display: inline;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    font-size: 13px;
    color: v-bind("theme.textColor2");
  }
}
.compact :deep(.n-card-header) {
  padding: 14px 16px 4px;
}
.compact :deep(.n-card-content) {
  padding: 6px 16px 14px !important;
  display: flex;
  flex-direction: column;
  justify-content: center;
}
.compact :deep(.overview-value) {
  flex-shrink: 0;
  font-size: clamp(21px, 10cqw, 38px);
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  overflow-wrap: anywhere;
}
.compact :deep(.overview-meter) {
  height: 6px;
  margin-top: 10px;
  border-radius: 3px;
  background: v-bind("theme.dividerColor");
  overflow: hidden;
}
.compact :deep(.overview-meter span) {
  display: block;
  height: 100%;
}

.detailed > .n-card {
  --overview-gap: clamp(4px, calc(10cqh - 19px), 12px);
  --inset: clamp(14px, 5.6cqw, 24px);
  height: 100%;
}
.detailed :deep(.n-card-header) {
  min-height: clamp(42px, 19cqh, 64px);
  box-sizing: border-box;
  padding: clamp(8px, 4cqh, 16px) var(--inset) 0;
}
.detailed :deep(.n-card-content) {
  padding: 0 var(--inset) !important;
  height: auto !important;
}
.detailed :deep(.n-statistic-value__content),
.detailed :deep(.n-statistic-value__suffix) {
  font-size: clamp(16px, 5.65cqw, 25px);
}
.expanded :deep(.n-statistic-value__content),
.expanded :deep(.n-statistic-value__suffix) {
  font-size: clamp(26px, 5.6cqw, 34px);
  line-height: 1.25;
}
.strip :deep(.n-card-header),
.wide :deep(.n-card-header) {
  min-height: 0;
  padding-top: clamp(3px, 7cqh, 12px);
}
.strip :deep(.n-card-content),
.wide :deep(.n-card-content) {
  padding-bottom: clamp(3px, 6cqh, 10px) !important;
}
.narrow :deep(.n-statistic) {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
}
.narrow :deep(.n-statistic__label) {
  flex: none;
}
.narrow :deep(.n-statistic-value) {
  min-width: 0;
  margin-top: 0;
  line-height: 1.25;
}
.narrow :deep(.n-statistic-value__content),
.narrow :deep(.n-statistic-value__suffix) {
  font-size: clamp(14px, 5.65cqw, 17px);
  line-height: 1.25;
}
@container (max-width: 370px) {
  .detailed > .n-card {
    --inset: 14px;
  }
  .detailed :deep(.n-statistic__label) {
    font-size: 12px;
  }
  .detailed :deep(.n-card-header__main .n-text) {
    font-size: 10px !important;
  }
}
@container (max-height: 225px) {
  .standard :deep(.overview-sections > div > .n-flex) {
    row-gap: 4px !important;
  }
  .detailed:not(.narrow) :deep(.n-statistic-value__content),
  .detailed:not(.narrow) :deep(.n-statistic-value__suffix) {
    font-size: clamp(16px, 5cqw, 21px);
  }
}
@container (max-height: 125px) {
  .detailed :deep(.n-card-header__main) {
    font-size: 15px;
  }
  .detailed :deep(.n-statistic__label) {
    font-size: 12px;
    line-height: 1.4;
  }
  .detailed :deep(.n-statistic-value__content),
  .detailed :deep(.n-statistic-value__suffix) {
    line-height: 1.35;
  }
  .compact :deep(.n-card-header) {
    padding: 6px 12px 0;
  }
  .compact :deep(.n-card-header__main) {
    font-size: 14px;
  }
  .compact :deep(.n-card-content) {
    padding: 0 12px 8px !important;
  }
  .compact :deep(.overview-value) {
    font-size: clamp(20px, 24cqh, 28px);
    line-height: 1.2;
  }
  .compact :deep(.query-label) {
    line-height: 1.2;
  }
  .compact :deep(.overview-meter) {
    margin-top: 4px;
  }
}
</style>
