<script setup lang="ts">
import { computed } from "vue";
import { useThemeVars } from "naive-ui";
import { useI18n } from "vue-i18n";
import type { TemperatureSensor } from "@landscape-router/types/api/schemas";
import { useSysInfo } from "@/stores/system/systeminfo";
import { useFetchIntervalStore } from "@/stores/app/fetch_interval";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import SampleStatus from "./SampleStatus.vue";

const { t } = useI18n();
const theme = useThemeVars();
const sysinfo = useSysInfo();
const polling = useFetchIntervalStore();
const preferences = useFrontEndStore();
const order = new Intl.Collator(undefined, { numeric: true });
const sensors = computed(() =>
  [...(sysinfo.router_status.temperature_sensors ?? [])].sort((a, b) =>
    order.compare(a.label, b.label),
  ),
);

function reading(value?: number | null) {
  return value != null && Number.isFinite(value)
    ? value.toFixed(1) + "°C"
    : "—";
}

function critical(sensor: TemperatureSensor) {
  return (
    sensor.temperature != null &&
    sensor.critical != null &&
    sensor.temperature >= sensor.critical
  );
}
</script>

<template>
  <n-card
    class="temperatures"
    :title="t('sysinfo.temperatures')"
    content-style="display: flex; flex-direction: column; min-height: 0;"
  >
    <SampleStatus
      :failed="sysinfo.sampleFailed"
      :updated-at="sysinfo.lastSampleAt"
      @retry="polling.refreshNow"
    />
    <div v-if="sensors.length" class="readings">
      <table :aria-label="t('sysinfo.temperatures')">
        <thead>
          <tr>
            <th scope="col">{{ t("sysinfo.sensor") }}</th>
            <th scope="col">{{ t("sysinfo.current_temp") }}</th>
            <th scope="col">{{ t("sysinfo.max_temp") }}</th>
            <th scope="col">{{ t("sysinfo.critical_temp") }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="sensor in sensors" :key="sensor.id ?? sensor.label">
            <th scope="row">
              {{
                preferences.MASK_INFO(sensor.label || sensor.id) ||
                t("sysinfo.sensor")
              }}
              <small v-if="critical(sensor)" class="alert">{{
                t("sysinfo.critical_reached")
              }}</small>
            </th>
            <td class="current" :class="{ alert: critical(sensor) }">
              {{ reading(sensor.temperature) }}
            </td>
            <td>
              <span>{{ t("sysinfo.max_temp") }}</span
              >{{ reading(sensor.max) }}
            </td>
            <td>
              <span>{{ t("sysinfo.critical_temp") }}</span
              >{{ reading(sensor.critical) }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <n-text
      v-else-if="sysinfo.lastSampleAt !== undefined && !sysinfo.sampleFailed"
      depth="3"
    >
      {{ t("sysinfo.no_sensor") }}
    </n-text>
  </n-card>
</template>

<style scoped>
.readings {
  container-type: inline-size;
  overflow: auto;
  min-height: 0;
  margin-block: 6px;
}
table {
  width: 100%;
  border-spacing: 0;
  font-size: 13px;
  font-variant-numeric: tabular-nums;
}
th,
td {
  font-weight: 400;
  text-align: end;
  padding: 7px 0 7px 10px;
  color: v-bind("theme.textColor2");
  white-space: nowrap;
}
th:first-child {
  text-align: start;
  padding-inline-start: 0;
  white-space: normal;
  overflow-wrap: anywhere;
}
thead th {
  position: sticky;
  top: 0;
  background: v-bind("theme.cardColor");
  font-size: 12px;
}
tbody th,
td {
  border-top: 1px solid v-bind("theme.dividerColor");
}
tbody th,
.current {
  color: v-bind("theme.textColor1");
}
.current {
  font-weight: 600;
}
.alert {
  color: v-bind("theme.errorColor");
}
small.alert {
  display: block;
  font-size: 12px;
}
td span {
  display: none;
}
@container (max-width: 315px) {
  thead {
    display: none;
  }
  tr {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: baseline;
    gap: 2px 8px;
    padding-block: 6px;
  }
  tr + tr {
    border-top: 1px solid v-bind("theme.dividerColor");
  }
  tbody th,
  td {
    padding: 0;
    border: none;
  }
  td:not(.current) {
    font-size: 12px;
  }
  td:nth-child(3) {
    text-align: start;
  }
  td span {
    display: inline;
    margin-inline-end: 4px;
  }
}
@container (max-width: 200px) {
  td span {
    display: block;
    margin: 0;
  }
}
</style>
