<script setup lang="ts">
import type { CardLayout } from "@/components/dashboard/cardLayout";
import OverviewSections from "@/components/dashboard/OverviewSections.vue";
import { ref, onMounted, watch } from "vue";
import SampleStatus from "@/components/sysinfo/SampleStatus.vue";
import { dnsLatencyStats } from "@/components/metric/dns/latencyStats";
import { useI18n } from "vue-i18n";
import {
  useThemeVars,
  NStatistic,
  NText,
  NNumberAnimation,
  NIcon,
  NTooltip,
} from "naive-ui";
import { HelpIcon, RefreshIcon } from "@/icons";

import type { DnsLightweightSummaryResponse } from "@landscape-router/types/api/schemas";
import { get_dns_lightweight_summary } from "@/api/metric/dns";
import DnsRuleDrawer from "@/components/dns/DnsRuleDrawer.vue";
import WanIpRuleDrawer from "@/components/flow/wan/WanIpRuleDrawer.vue";
const themeVars = useThemeVars();
const { t } = useI18n();

const props = defineProps<{
  startTime?: number;
  layout?: CardLayout;
}>();

const summary = ref<DnsLightweightSummaryResponse | null>(null);
const loading = ref(true);
const failed = ref(false);
const updatedAt = ref<number>();

const show_rule_drawer = ref(false);
const show_ip_rule = ref(false);

let requestId = 0;
const loadSummary = async () => {
  const id = ++requestId;
  loading.value = true;
  try {
    const result = await get_dns_lightweight_summary({
      start_time: props.startTime ?? 0,
      end_time: 0,
    });
    if (requestId === id) {
      summary.value = result;
      updatedAt.value = Date.now();
      failed.value = false;
    }
  } catch {
    if (requestId === id) failed.value = true;
  } finally {
    if (requestId === id) loading.value = false;
  }
};

watch(() => props.startTime, loadSummary);

onMounted(() => {
  loadSummary();
});

const calculatePercentFromValues = (
  hit: number | undefined,
  total: number | undefined,
) => {
  if (hit === undefined || total === undefined || total === 0) return null;
  return Number(((hit / total) * 100).toFixed(1));
};

const calculatePercent = (count: number) => {
  if (!summary.value || summary.value.total_queries === 0) return 0;
  return Number(((count / summary.value.total_queries) * 100).toFixed(1));
};

defineExpose({ refresh: loadSummary });
</script>

<template>
  <n-card
    class="dns-status-card"
    content-style="display: flex; flex-direction: column; height: 100%;"
  >
    <template #header>
      <n-flex align="center" :size="4">
        <span>DNS</span>
        <n-text
          depth="3"
          :class="{
            'hide-period': layout === 'strip' || layout === 'standard',
          }"
          style="font-size: 12px"
          >{{ t("metric.dns.dash.recent_5m") }}</n-text
        >
      </n-flex>
    </template>

    <template v-if="layout !== 'compact'" #header-extra>
      <n-flex :size="6" align="center">
        <n-tooltip trigger="hover">
          <template #trigger>
            <n-button
              size="tiny"
              secondary
              circle
              :loading="loading"
              :aria-label="t('common.refresh')"
              @click="loadSummary"
            >
              <template #icon>
                <n-icon><RefreshIcon /></n-icon>
              </template>
            </n-button>
          </template>
          {{ t("metric.dns.dash.refresh") || "Refresh" }}
        </n-tooltip>
        <n-button
          v-if="layout !== 'narrow'"
          size="tiny"
          secondary
          @click="show_rule_drawer = true"
        >
          {{ t("metric.dns.dash.rules") }}
        </n-button>
        <n-button
          v-if="layout !== 'narrow'"
          size="tiny"
          secondary
          @click="show_ip_rule = true"
        >
          {{ t("metric.dns.dash.ip_rules") }}
        </n-button>
      </n-flex>
    </template>

    <SampleStatus
      :failed="failed"
      :updated-at="updatedAt"
      @retry="loadSummary"
    />
    <div v-if="layout === 'compact' && summary">
      <div class="overview-line">
        <strong class="overview-value">{{
          summary.total_queries.toLocaleString()
        }}</strong>
        <small
          v-if="
            summary.total_effective_queries && summary.cache_hit_count != null
          "
          >{{ t("metric.dns.dash.cache_hit_rate") }}
          {{
            calculatePercentFromValues(
              summary.cache_hit_count,
              summary.total_effective_queries,
            )
          }}%</small
        >
      </div>
      <n-text depth="3" class="query-label">{{
        t("metric.dns.dash.total_queries")
      }}</n-text>
    </div>
    <OverviewSections v-else-if="summary" :layout="layout">
      <div class="dns-stats">
        <!-- Total Queries -->

        <n-statistic :label="t('metric.dns.dash.total_queries')">
          <n-tooltip trigger="hover">
            <template #trigger>
              <span
                ><n-number-animation
                  :from="0"
                  :to="summary?.total_queries || 0"
              /></span>
            </template>
            NX: {{ summary?.nxdomain_count || 0 }} / Err:
            {{ summary?.error_count || 0 }}
          </n-tooltip>
        </n-statistic>

        <!-- Cache Hit Rate -->

        <n-statistic>
          <template #label>
            <n-flex align="center" :size="4" :wrap="false">
              {{ t("metric.dns.dash.cache_hit_rate") }}
              <n-tooltip trigger="hover" :width="240">
                <template #trigger>
                  <n-icon size="14" depth="3" style="cursor: help">
                    <HelpIcon />
                  </n-icon>
                </template>
                {{ t("metric.dns.dash.cache_hit_tip") }}
              </n-tooltip>
            </n-flex>
          </template>
          <template
            #suffix
            v-if="
              calculatePercentFromValues(
                summary?.cache_hit_count,
                summary?.total_effective_queries,
              ) !== null
            "
            >%</template
          >
          <n-tooltip
            v-if="
              calculatePercentFromValues(
                summary?.cache_hit_count,
                summary?.total_effective_queries,
              ) !== null
            "
            trigger="hover"
            :disabled="!summary?.total_v4 && !summary?.total_v6"
          >
            <template #trigger>
              <span>
                <n-number-animation
                  :from="0"
                  :to="
                    calculatePercentFromValues(
                      summary?.cache_hit_count,
                      summary?.total_effective_queries,
                    ) || 0
                  "
                  :precision="1"
                />
              </span>
            </template>
            v4:
            {{
              calculatePercentFromValues(
                summary?.hit_count_v4,
                summary?.total_v4,
              ) ?? "-"
            }}% / v6:
            {{
              calculatePercentFromValues(
                summary?.hit_count_v6,
                summary?.total_v6,
              ) ?? "-"
            }}%
          </n-tooltip>
          <n-text v-else depth="3" class="no-data-text">{{
            t("metric.dns.dash.no_data")
          }}</n-text>
        </n-statistic>

        <!-- Block Rate -->

        <n-statistic :label="t('metric.dns.dash.block_rate')">
          <template #suffix>%</template>
          <n-number-animation
            :from="0"
            :to="calculatePercent(summary?.block_count || 0)"
            :precision="1"
          />
        </n-statistic>
      </div>

      <n-flex v-if="layout === 'expanded'" class="outcomes" :size="24">
        <n-text depth="3"
          >{{ t("metric.dns.dash.nxdomain") }}
          <n-text>{{ summary.nxdomain_count ?? "--" }}</n-text></n-text
        >
        <n-text depth="3"
          >{{ t("metric.dns.dash.errors") }}
          <n-text>{{ summary.error_count ?? "--" }}</n-text></n-text
        >
      </n-flex>
      <template #below>
        <!-- Latency Section -->
        <n-flex class="latency" vertical :size="8">
          <n-flex align="center" :size="4">
            <n-text depth="3" style="font-size: 13px">
              {{ t("metric.dns.dash.query_latency") }} (ms)
            </n-text>
            <n-tooltip trigger="hover" :width="280">
              <template #trigger>
                <n-icon size="13" depth="3" style="cursor: help">
                  <HelpIcon />
                </n-icon>
              </template>
              {{ t("metric.dns.dash.latency_tip") }}
            </n-tooltip>
          </n-flex>
          <n-flex justify="space-between">
            <n-flex
              vertical
              align="center"
              :size="2"
              v-for="stat in dnsLatencyStats"
              :class="stat.field"
              :key="stat.field"
            >
              <n-text
                depth="3"
                style="font-size: 12px; text-transform: uppercase"
                >{{ t(stat.label) }}</n-text
              >
              <n-text
                strong
                style="font-size: 16px"
                :style="{ color: themeVars[stat.color] }"
              >
                <n-number-animation
                  :from="0"
                  :to="summary?.[stat.field] ?? 0"
                  :precision="1"
                />
              </n-text>
            </n-flex>
          </n-flex>
        </n-flex>
      </template>
    </OverviewSections>

    <DnsRuleDrawer v-model:show="show_rule_drawer" />
    <WanIpRuleDrawer v-model:show="show_ip_rule" />
  </n-card>
</template>

<style scoped>
.dns-stats {
  display: grid;
  grid-template-columns: 1fr minmax(max-content, 1fr) 1fr;
  gap: clamp(6px, 2.5cqw, 12px);
}
.dns-stats :deep(.n-statistic__label) {
  white-space: nowrap;
}
@container (max-height:225px) {
  .latency :deep(.n-text) {
    line-height: 1.25;
  }
}
.query-label {
  display: block;
  font-size: 12px;
}
.no-data-text {
  font-size: 11px;
}
.outcomes {
  margin-top: 8px;
}
.outcomes .n-text .n-text {
  margin-inline-start: 6px;
}
.narrow .dns-stats {
  grid-template-columns: 1fr;
  gap: 2px;
}
.narrow .latency {
  row-gap: 4px !important;
}
@container (max-width: 230px) {
  .narrow .latency .p50_duration_ms,
  .narrow .latency .max_duration_ms {
    display: none !important;
  }
}
.narrow .latency :deep(.n-text) {
  line-height: 1.25;
  font-size: 12px !important;
}
.wide .latency {
  row-gap: 2px !important;
}
.wide .latency :deep(.n-text) {
  line-height: 1.2;
}
@container (max-width: 330px) {
  .hide-period {
    display: none;
  }
}
</style>
