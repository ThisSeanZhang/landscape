<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
import { ArrowDownIcon, ArrowUpIcon } from "@/icons";
import type { CardLayout } from "./cardLayout";
import { formatPackets, formatRate } from "@/lib/util";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useInterfaceMetrics } from "@/stores/network/topology_metrics";
import SampleStatus from "@/components/sysinfo/SampleStatus.vue";

const props = defineProps<{ name: string; layout: CardLayout }>();
const { t } = useI18n();
const theme = useThemeVars();
const devices = useIfaceNodeStore();
const metrics = useInterfaceMetrics();
const device = computed(() =>
  devices.net_devs.find((d) => d.name === props.name),
);
const stats = computed(
  () =>
    metrics.iface_stats.find((entry) => entry.ifindex === device.value?.index)
      ?.stats,
);
</script>

<template>
  <n-card
    class="traffic"
    content-style="display:flex; flex-direction:column; justify-content:center;"
  >
    <template #header
      ><n-ellipsis>{{ name }}</n-ellipsis></template
    >
    <template #header-extra v-if="layout !== 'compact' && layout !== 'narrow'"
      ><n-text depth="3">{{ t("dashboard.traffic") }}</n-text></template
    >
    <SampleStatus
      :updated-at="metrics.updatedAt"
      :failed="metrics.failed"
      @retry="metrics.UPDATE_INFO()"
    />
    <template v-if="stats">
      <div class="rates">
        <div v-for="dir in ['ingress', 'egress'] as const" :key="dir">
          <n-text depth="3">
            <n-icon
              :color="dir === 'ingress' ? theme.primaryColor : theme.infoColor"
              :component="dir === 'ingress' ? ArrowDownIcon : ArrowUpIcon"
            />
            {{ t("dashboard." + dir) }}
          </n-text>
          <strong>{{ formatRate(stats[`${dir}_bps`] ?? 0) }}</strong>
          <n-text
            v-if="layout === 'expanded' && stats[`${dir}_pps`] != null"
            depth="3"
            >{{ formatPackets(stats[`${dir}_pps`]) }}</n-text
          >
        </div>
      </div>
      <div
        v-if="
          ['expanded', 'standard', 'narrow'].includes(layout) &&
          stats.active_conns != null
        "
        class="connections"
      >
        <n-text depth="3">{{ t("topology.logical.active_conns") }}</n-text>
        {{ stats.active_conns.toLocaleString() }}
      </div>
    </template>
    <n-text v-else-if="metrics.updatedAt && !metrics.failed" depth="3">{{
      t(device ? "dashboard.noSample" : "dashboard.missing")
    }}</n-text>
  </n-card>
</template>

<style scoped>
.connections {
  display: flex;
  justify-content: space-between;
  border-top: 1px solid v-bind("theme.dividerColor");
  margin-top: 8cqh;
  padding-top: 6cqh;
  font-size: clamp(12px, 4cqw, 16px);
}
.rates {
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
  font-variant-numeric: tabular-nums;
}
.rates div {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
strong {
  font-size: clamp(16px, 5cqw, 32px);
  font-weight: 500;
  white-space: nowrap;
}
@container (max-height:125px) {
  .rates div {
    gap: 0;
    line-height: 1.35;
  }
  strong {
    font-size: clamp(14px, 5cqw, 24px);
  }
}
@container (max-width:299px) and (min-height:190px) {
  .rates {
    flex-direction: column;
    gap: 3cqh;
    line-height: 1.25;
  }
  .connections {
    margin-top: 4cqh;
    padding-top: 4cqh;
  }
  strong {
    font-size: clamp(18px, 8cqw, 24px);
  }
}
@container (max-width:265px) and (max-height:189px) {
  .rates {
    flex-direction: column;
    gap: 4px;
  }
  .rates div {
    flex-direction: row;
    align-items: center;
    justify-content: space-between;
    font-size: 12px;
  }
  strong {
    font-size: 13px;
  }
}
</style>
