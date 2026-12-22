<script setup lang="ts">
import TopologyWidget from "./TopologyWidget.vue";
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
import { ChevronDownIcon, ChevronUpIcon } from "@/icons";

import CPUUsage from "@/components/sysinfo/CPUUsage.vue";
import MemUsage from "@/components/sysinfo/MemUsage.vue";
import Temperatures from "@/components/sysinfo/Temperatures.vue";
import { useSysInfo } from "@/stores/system/systeminfo";
import DnsStatusCard from "@/components/dns/DnsStatusCard.vue";
import SystemInfo from "@/components/sysinfo/SystemInfo.vue";

const { t } = useI18n();
const theme = useThemeVars();
const sysinfo = useSysInfo();

const showDetails = ref(false);
const layout = computed(() => (showDetails.value ? "standard" : "compact"));
</script>

<template>
  <div class="mobile-overview">
    <div v-if="showDetails" class="section-heading">
      <h2>{{ t("routes.dashboard") }}</h2>
      <n-button
        size="small"
        quaternary
        :aria-expanded="true"
        aria-controls="overview-cards"
        @click="showDetails = false"
      >
        {{ t("common.hide_details") }}
        <template #icon><n-icon :component="ChevronUpIcon" /></template>
      </n-button>
    </div>
    <div
      id="overview-cards"
      class="overview"
      :class="{ compact: !showDetails }"
    >
      <SystemInfo :layout="layout">
        <template #details>
          <n-button
            size="small"
            quaternary
            :aria-expanded="false"
            aria-controls="overview-cards"
            @click="showDetails = true"
          >
            {{ t("common.show_details") }}
            <template #icon><n-icon :component="ChevronDownIcon" /></template>
          </n-button>
        </template>
      </SystemInfo>
      <CPUUsage :layout="layout" />
      <MemUsage :layout="layout" />
      <DnsStatusCard :layout="layout" />
      <Temperatures
        v-if="showDetails && sysinfo.router_status.temperature_sensors?.length"
        class="mobile-temperatures"
      />
    </div>

    <TopologyWidget class="mobile-topology" />
  </div>
</template>

<style scoped>
.mobile-overview {
  display: flex;
  flex-direction: column;
  gap: var(--page-gap);
}
.mobile-topology {
  flex: none;
  height: clamp(360px, 68dvh, 660px);
}
.mobile-overview > .overview,
.mobile-overview > .section-heading {
  flex-shrink: 0;
}
.overview {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--page-gap);
}
.overview > * {
  min-height: 280px;
  min-width: 0;
}
.overview > .mobile-temperatures {
  grid-column: 1 / -1;
  min-height: 0;
  max-height: 360px;
}
@container (max-width: 599px) {
  .overview {
    grid-template-columns: minmax(0, 1fr);
  }
}
.overview.compact {
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 0;
  border: 1px solid v-bind("theme.dividerColor");
  border-radius: 12px;
  background: v-bind("theme.cardColor");
  overflow: hidden;
}
.compact > * {
  min-height: 0;
}
.compact > :first-child {
  grid-column: 1 / -1;
}
.compact > .n-card {
  border: none;
  border-radius: 0;
}
.compact > .n-card + .n-card {
  border-inline-start: 1px solid v-bind("theme.dividerColor");
}
.compact :deep(.n-card-header) {
  padding: 12px 12px 4px;
}
.compact :deep(.n-card-header__main) {
  font-size: 13px;
}
.compact :deep(.n-card-content) {
  padding: 0 12px 14px !important;
}
.compact :deep(.overview-line small) {
  display: none;
}
.compact :deep(.overview-value) {
  display: block;
  font-size: clamp(18px, 5.4vw, 24px);
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  overflow-wrap: anywhere;
}
.compact :deep(.overview-meter) {
  height: 4px;
  margin-top: 8px;
  background: v-bind("theme.dividerColor");
  border-radius: 2px;
  overflow: hidden;
}
.compact :deep(.overview-meter span) {
  display: block;
  height: 100%;
  border-radius: inherit;
}
.section-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.section-heading h2 {
  margin: 0;
  font-size: 17px;
  font-weight: 600;
}
</style>
