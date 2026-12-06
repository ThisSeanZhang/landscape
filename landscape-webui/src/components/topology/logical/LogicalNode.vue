<script setup lang="ts">
import { Handle, Position } from "@vue-flow/core";
import { Devices, Network3, NetworkPublic, Router, Wifi } from "@vicons/carbon";
import { useThemeVars } from "naive-ui";
import { changeColor } from "seemly";
import { computed } from "vue";
import { useI18n } from "vue-i18n";

import type { LanDeviceView } from "@landscape-router/types/api/schemas";
import type { LogicalNodeData } from "@/lib/network/logical_topology";
import { get_service_status_color } from "@/lib/network/services";
import { formatRate } from "@/lib/util";
import { useFrontEndStore } from "@/stores/front_end_config";

const props = withDefaults(
  defineProps<{
    data: LogicalNodeData;
    width: number;
    selected?: boolean;
    dimmed?: boolean;
  }>(),
  {
    selected: false,
    dimmed: false,
  },
);

const { t } = useI18n();
const themeVars = useThemeVars();
const frontEndStore = useFrontEndStore();

function mask(value?: string) {
  if (!value) return "";
  return frontEndStore.MASK_INFO(value) || value;
}

const wanSubtitle = computed(() => {
  const data = props.data;
  if (data.kind !== "wan_link") return "";
  if (data.unconfigured) {
    return t("topology.logical.subtitle_wan", {
      type: data.devType ?? "",
    });
  }
  if (data.isPppd) {
    return t("topology.logical.subtitle_pppoe", {
      attach: data.attachIfaceName,
      iface: data.ifaceName,
    });
  }
  return t("topology.logical.subtitle_ethernet", {
    iface: data.attachIfaceName,
  });
});

const accentColor = computed(() => {
  switch (props.data.kind) {
    case "wan_link":
      return themeVars.value.warningColor;
    case "router":
      return themeVars.value.primaryColor;
    case "lan_network":
      return props.data.isDocker
        ? themeVars.value.successColor
        : themeVars.value.infoColor;
    case "lan_port":
      return themeVars.value.textColor2;
    case "lan_client":
    case "lan_clients":
      return themeVars.value.infoColor;
  }
});

const nodeStyle = computed(() => ({
  "--ln-width": `${props.width}px`,
  "--ln-accent": accentColor.value,
  "--ln-accent-soft": changeColor(accentColor.value, { alpha: 0.14 }),
  "--ln-accent-border": changeColor(accentColor.value, { alpha: 0.45 }),
  "--ln-border": themeVars.value.borderColor,
  "--ln-bg": changeColor(themeVars.value.cardColor, { alpha: 0.98 }),
  "--ln-bg-soft": changeColor(themeVars.value.tableColor, { alpha: 0.85 }),
  "--ln-pill-bg": changeColor(themeVars.value.bodyColor, { alpha: 0.72 }),
  "--ln-text": themeVars.value.textColor1,
  "--ln-muted": themeVars.value.textColor3,
  "--ln-egress": themeVars.value.infoColor,
  "--ln-ingress": themeVars.value.successColor,
  "--ln-selected-shadow": `0 14px 32px ${changeColor(accentColor.value, { alpha: 0.22 })}, 0 0 0 1px ${changeColor(accentColor.value, { alpha: 0.35 })}`,
}));

const showLeftHandle = computed(() => props.data.kind !== "wan_link");
const showRightHandle = computed(
  () =>
    props.data.kind === "wan_link" ||
    props.data.kind === "router" ||
    props.data.kind === "lan_network",
);

const healthTagType = computed(() => {
  if (props.data.kind !== "wan_link") return "default";
  switch (props.data.health) {
    case "healthy":
      return "success";
    case "unhealthy":
      return "error";
    default:
      return "default";
  }
});

function hasRate(metric?: {
  stats: { egress_bps?: number; ingress_bps?: number };
}) {
  if (!metric) return false;
  return (
    (metric.stats.egress_bps || 0) > 0 || (metric.stats.ingress_bps || 0) > 0
  );
}

function deviceLabel(dev: LanDeviceView) {
  const raw = dev.display_name || dev.hostname;
  return raw ? mask(raw) : t("topology.logical.unnamed_device");
}

function hasSpeed(speed?: {
  egressBps: number;
  ingressBps: number;
  activeConns?: number;
}) {
  return Boolean(
    speed &&
    (speed.egressBps > 0 ||
      speed.ingressBps > 0 ||
      (speed.activeConns ?? 0) > 0),
  );
}

function deviceMonogram(dev: LanDeviceView) {
  if (frontEndStore.presentation_mode) return "";
  const name = dev.display_name || dev.hostname;
  if (name && name.trim().length > 0) {
    return name.trim().slice(0, 1).toUpperCase();
  }
  return "";
}
</script>

<template>
  <div
    class="logical-node"
    :class="[
      `is-${data.kind}`,
      {
        'is-selected': selected,
        'is-dimmed': dimmed,
        'is-missing': 'missing' in data && Boolean(data.missing),
      },
    ]"
    :style="nodeStyle"
  >
    <Handle
      v-if="showLeftHandle"
      type="target"
      :position="Position.Left"
      class="logical-node__handle"
    />

    <!-- WAN Uplink Node -->
    <div v-if="data.kind === 'wan_link'" class="logical-node__card">
      <div class="logical-node__header">
        <div class="logical-node__title-wrap">
          <span class="logical-node__icon">
            <n-icon :component="NetworkPublic" />
          </span>
          <div class="logical-node__title-col">
            <span class="logical-node__title">{{ data.title }}</span>
            <span class="logical-node__subtitle">{{ wanSubtitle }}</span>
          </div>
        </div>
        <span
          class="logical-node__dot"
          :class="{ 'is-online': data.online, 'is-offline': !data.online }"
        />
      </div>

      <div class="logical-node__tags">
        <n-tag v-if="data.missing" size="tiny" type="error" round>
          {{ t("topology.link_state.notpresent") }}
        </n-tag>
        <n-tag v-if="data.defaultRoute" size="tiny" type="warning" round>
          {{ t("topology.logical.default_route") }}
        </n-tag>
        <n-tag v-if="data.unconfigured" size="tiny" type="default" round>
          {{ t("topology.logical.unconfigured") }}
        </n-tag>
        <n-tag v-if="data.health" size="tiny" :type="healthTagType" round>
          {{ t(`route_status.health_${data.health}`) }}
        </n-tag>
        <span
          v-for="svc in data.services"
          :key="svc.key"
          class="logical-node__svc-chip"
          :style="{ color: get_service_status_color(svc.status, themeVars) }"
        >
          {{ svc.label }}
        </span>
      </div>

      <div v-if="hasRate(data.metric)" class="logical-node__rates">
        <span class="logical-node__rate">
          <b class="is-egress">↑</b>
          {{ formatRate(data.metric!.stats.egress_bps || 0) }}
        </span>
        <span class="logical-node__rate">
          <b class="is-ingress">↓</b>
          {{ formatRate(data.metric!.stats.ingress_bps || 0) }}
        </span>
      </div>
    </div>

    <!-- Router Core Node -->
    <div v-else-if="data.kind === 'router'" class="logical-node__card is-core">
      <div class="logical-node__header">
        <div class="logical-node__title-wrap">
          <span class="logical-node__icon">
            <n-icon :component="Router" />
          </span>
          <div class="logical-node__title-col">
            <span class="logical-node__title">{{ data.title }}</span>
            <span class="logical-node__subtitle">
              {{ t("topology.logical.router_core_subtitle") }}
            </span>
          </div>
        </div>
      </div>

      <div class="logical-node__core-stats">
        <div class="logical-node__core-stat">
          <span class="logical-node__core-val">
            {{ data.wanOnlineCount }}/{{ data.wanCount }}
          </span>
          <span class="logical-node__core-label">WAN</span>
        </div>
        <div class="logical-node__core-stat">
          <span class="logical-node__core-val">{{ data.lanCount }}</span>
          <span class="logical-node__core-label">LAN</span>
        </div>
        <div class="logical-node__core-stat">
          <span class="logical-node__core-val">{{
            data.onlineClientCount
          }}</span>
          <span class="logical-node__core-label">
            {{ t("topology.logical.clients_short") }}
          </span>
        </div>
      </div>

      <div
        v-if="data.egressBps > 0 || data.ingressBps > 0"
        class="logical-node__rates"
      >
        <span class="logical-node__rate">
          <b class="is-egress">↑</b> {{ formatRate(data.egressBps) }}
        </span>
        <span class="logical-node__rate">
          <b class="is-ingress">↓</b> {{ formatRate(data.ingressBps) }}
        </span>
      </div>
    </div>

    <!-- LAN Network Node -->
    <div v-else-if="data.kind === 'lan_network'" class="logical-node__card">
      <div class="logical-node__header">
        <div class="logical-node__title-wrap">
          <span class="logical-node__icon">
            <n-icon :component="data.isBridge ? Network3 : Router" />
          </span>
          <div class="logical-node__title-col">
            <span class="logical-node__title">{{ data.title }}</span>
            <span class="logical-node__subtitle">
              {{
                data.isDocker
                  ? "Docker"
                  : data.isBridge
                    ? t("topology.bridge")
                    : "LAN"
              }}
              <template v-if="data.memberCount > 0">
                ·
                {{
                  t("topology.logical.member_count", {
                    count: data.memberCount,
                  })
                }}
              </template>
            </span>
          </div>
        </div>
        <span
          class="logical-node__dot"
          :class="{ 'is-online': data.online, 'is-offline': !data.online }"
        />
      </div>

      <div class="logical-node__tags">
        <n-tag v-if="data.missing" size="tiny" type="error" round>
          {{ t("topology.link_state.notpresent") }}
        </n-tag>
        <span
          v-if="data.dhcpV4Status"
          class="logical-node__svc-chip"
          :style="{
            color: get_service_status_color(data.dhcpV4Status, themeVars),
          }"
        >
          DHCPv4
        </span>
        <span
          v-if="data.lanIpv6Status"
          class="logical-node__svc-chip"
          :style="{
            color: get_service_status_color(data.lanIpv6Status, themeVars),
          }"
        >
          LANv6
        </span>
        <n-tag v-if="data.totalClientCount > 0" size="tiny" type="info" round>
          {{
            t("topology.logical.online_clients", {
              online: data.onlineClientCount,
              total: data.totalClientCount,
            })
          }}
        </n-tag>
      </div>

      <div v-if="hasRate(data.metric)" class="logical-node__rates">
        <span class="logical-node__rate">
          <b class="is-egress">↑</b>
          {{ formatRate(data.metric!.stats.egress_bps || 0) }}
        </span>
        <span class="logical-node__rate">
          <b class="is-ingress">↓</b>
          {{ formatRate(data.metric!.stats.ingress_bps || 0) }}
        </span>
      </div>
    </div>

    <!-- LAN Bridge Member Port Node -->
    <div
      v-else-if="data.kind === 'lan_port'"
      class="logical-node__card is-compact"
    >
      <div class="logical-node__header">
        <div class="logical-node__title-wrap">
          <span class="logical-node__icon is-small">
            <n-icon :component="data.wifiType ? Wifi : Router" />
          </span>
          <div class="logical-node__title-col">
            <span class="logical-node__title">{{ data.title }}</span>
            <span class="logical-node__subtitle">
              {{
                data.missing
                  ? t("topology.link_state.notpresent")
                  : data.wifiType || data.devType
              }}
            </span>
          </div>
        </div>
        <span
          class="logical-node__dot"
          :class="{
            'is-online': data.online && data.carrier,
            'is-offline': !data.online || !data.carrier,
          }"
        />
      </div>
      <div v-if="hasRate(data.metric)" class="logical-node__rates">
        <span class="logical-node__rate">
          <b class="is-egress">↑</b>
          {{ formatRate(data.metric!.stats.egress_bps || 0) }}
        </span>
        <span class="logical-node__rate">
          <b class="is-ingress">↓</b>
          {{ formatRate(data.metric!.stats.ingress_bps || 0) }}
        </span>
      </div>
    </div>

    <!-- Single LAN Client Node (when count <= threshold) -->
    <div
      v-else-if="data.kind === 'lan_client'"
      class="logical-node__card is-compact"
    >
      <div class="logical-node__header">
        <div class="logical-node__title-wrap">
          <span class="logical-node__icon is-small">
            <n-icon :component="Devices" />
          </span>
          <div class="logical-node__title-col">
            <span class="logical-node__title">
              {{
                data.title
                  ? mask(data.title)
                  : t("topology.logical.unnamed_device")
              }}
            </span>
            <span class="logical-node__subtitle">
              {{ data.parentLanName }}
              <template v-if="data.speed && data.speed.activeConns > 0">
                ·
                {{
                  t("topology.logical.conns_short", {
                    count: data.speed.activeConns,
                  })
                }}
              </template>
            </span>
          </div>
        </div>
        <span
          class="logical-node__dot"
          :class="{ 'is-online': data.online, 'is-offline': !data.online }"
        />
      </div>

      <div v-if="hasSpeed(data.speed)" class="logical-node__rates">
        <span class="logical-node__rate">
          <b class="is-egress">↑</b>
          {{ formatRate(data.speed!.egressBps) }}
        </span>
        <span class="logical-node__rate">
          <b class="is-ingress">↓</b>
          {{ formatRate(data.speed!.ingressBps) }}
        </span>
      </div>
    </div>

    <!-- Aggregated LAN Clients Cluster Node (when count > threshold) -->
    <div
      v-else-if="data.kind === 'lan_clients'"
      class="logical-node__card is-compact"
    >
      <div class="logical-node__header">
        <div class="logical-node__title-wrap">
          <span class="logical-node__icon is-small">
            <n-icon :component="Devices" />
          </span>
          <div class="logical-node__title-col">
            <span class="logical-node__title">
              {{
                t("topology.logical.online_clients", {
                  online: data.onlineCount,
                  total: data.totalCount,
                })
              }}
            </span>
            <span class="logical-node__subtitle">
              {{ data.parentLanName }}
              <template v-if="data.activeConns > 0">
                ·
                {{
                  t("topology.logical.conns_short", { count: data.activeConns })
                }}
              </template>
            </span>
          </div>
        </div>
      </div>

      <div
        v-if="data.egressBps > 0 || data.ingressBps > 0"
        class="logical-node__rates"
      >
        <span class="logical-node__rate">
          <b class="is-egress">↑</b>
          {{ formatRate(data.egressBps) }}
        </span>
        <span class="logical-node__rate">
          <b class="is-ingress">↓</b>
          {{ formatRate(data.ingressBps) }}
        </span>
      </div>

      <div class="logical-node__circle-grid">
        <n-tooltip
          v-for="dev in data.devices"
          :key="dev.entry_id"
          trigger="hover"
          placement="top"
        >
          <template #trigger>
            <span
              class="logical-node__device-circle"
              :class="{
                'is-online': dev.online,
                'is-offline': !dev.online,
                'is-active-traffic': hasSpeed(
                  data.speedByEntryId[dev.entry_id],
                ),
              }"
            >
              {{ deviceMonogram(dev) }}
            </span>
          </template>
          <div class="logical-node__device-tip">
            <div class="logical-node__device-tip-head">
              <strong>{{ deviceLabel(dev) }}</strong>
              <span
                class="logical-node__device-tip-state"
                :class="{ 'is-online': dev.online }"
              >
                {{
                  dev.online
                    ? t("topology.logical.device_online")
                    : t("topology.logical.device_offline")
                }}
              </span>
            </div>
            <div
              v-if="hasSpeed(data.speedByEntryId[dev.entry_id])"
              class="logical-node__device-tip-row"
            >
              <span>↑ {{ t("topology.logical.egress") }}</span>
              <span class="logical-node__mono">
                {{ formatRate(data.speedByEntryId[dev.entry_id]!.egressBps) }}
              </span>
            </div>
            <div
              v-if="hasSpeed(data.speedByEntryId[dev.entry_id])"
              class="logical-node__device-tip-row"
            >
              <span>↓ {{ t("topology.logical.ingress") }}</span>
              <span class="logical-node__mono">
                {{ formatRate(data.speedByEntryId[dev.entry_id]!.ingressBps) }}
              </span>
            </div>
            <div
              v-if="(data.speedByEntryId[dev.entry_id]?.activeConns ?? 0) > 0"
              class="logical-node__device-tip-row"
            >
              <span>{{ t("topology.logical.active_conns") }}</span>
              <span class="logical-node__mono">
                {{ data.speedByEntryId[dev.entry_id]!.activeConns }}
              </span>
            </div>
          </div>
        </n-tooltip>
      </div>
    </div>

    <Handle
      v-if="showRightHandle"
      type="source"
      :position="Position.Right"
      class="logical-node__handle"
    />
  </div>
</template>

<style scoped>
.logical-node {
  position: relative;
  width: var(--ln-width);
  box-sizing: border-box;
  cursor: pointer;
  transition:
    opacity 0.18s ease,
    filter 0.18s ease;
}

.logical-node.is-dimmed {
  opacity: 0.3;
  filter: saturate(0.5);
}

.logical-node.is-missing .logical-node__card {
  border-style: dashed;
  opacity: 0.86;
}

.logical-node__card {
  width: 100%;
  padding: 11px 13px;
  border-radius: 14px;
  border: 1px solid var(--ln-border);
  background: linear-gradient(180deg, var(--ln-bg), var(--ln-bg-soft));
  box-sizing: border-box;
  transition:
    border-color 0.2s ease,
    box-shadow 0.2s ease,
    transform 0.2s ease;
}

.logical-node__card.is-core {
  border-color: var(--ln-accent-border);
  box-shadow: 0 8px 24px var(--ln-accent-soft);
}

.logical-node__card.is-compact {
  padding: 9px 11px;
  border-radius: 12px;
}

.logical-node.is-selected .logical-node__card {
  border-color: var(--ln-accent-border);
  box-shadow: var(--ln-selected-shadow);
  transform: translateY(-1px);
}

.logical-node__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.logical-node__title-wrap {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

.logical-node__icon {
  display: grid;
  place-items: center;
  width: 30px;
  height: 30px;
  border-radius: 9px;
  flex-shrink: 0;
  background: var(--ln-accent-soft);
  color: var(--ln-accent);
  font-size: 16px;
}

.logical-node__icon.is-small {
  width: 24px;
  height: 24px;
  border-radius: 7px;
  font-size: 14px;
}

.logical-node__title-col {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.logical-node__title {
  font-size: 13.5px;
  font-weight: 650;
  color: var(--ln-text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.logical-node__subtitle {
  font-size: 11px;
  color: var(--ln-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.logical-node__dot {
  width: 8px;
  height: 8px;
  border-radius: 999px;
  flex-shrink: 0;
  background: var(--ln-muted);
}

.logical-node__dot.is-online {
  background: var(--ln-ingress);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--ln-ingress) 22%, transparent);
}

.logical-node__dot.is-offline {
  opacity: 0.45;
}

.logical-node__tags {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 5px;
  margin-top: 8px;
}

.logical-node__svc-chip {
  font-size: 10.5px;
  font-weight: 650;
  padding: 2px 6px;
  border-radius: 999px;
  background: var(--ln-pill-bg);
  border: 1px solid var(--ln-border);
  line-height: 1.2;
}

.logical-node__meta-lines {
  display: flex;
  flex-direction: column;
  gap: 3px;
  margin-top: 8px;
}

.logical-node__meta-line {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11.5px;
}

.logical-node__meta-key {
  color: var(--ln-muted);
  flex-shrink: 0;
}

.logical-node__mono {
  font-family: var(--font-mono, monospace);
  color: var(--ln-text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.logical-node__core-stats {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 6px;
  margin-top: 10px;
}

.logical-node__core-stat {
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 6px 4px;
  border-radius: 8px;
  background: var(--ln-pill-bg);
}

.logical-node__core-val {
  font-size: 14px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  color: var(--ln-text);
}

.logical-node__core-label {
  font-size: 10.5px;
  color: var(--ln-muted);
}

.logical-node__rates {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 6px;
  margin-top: 8px;
  font-variant-numeric: tabular-nums;
}

.logical-node__rate {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px 6px;
  border-radius: 7px;
  background: var(--ln-pill-bg);
  font-size: 11px;
  font-weight: 600;
  color: var(--ln-text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.logical-node__rate .is-egress {
  color: var(--ln-egress);
}

.logical-node__rate .is-ingress {
  color: var(--ln-ingress);
}

.logical-node__circle-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 9px;
}

.logical-node__device-circle {
  display: inline-grid;
  place-items: center;
  width: 22px;
  height: 22px;
  border-radius: 999px;
  font-size: 10px;
  font-weight: 700;
  line-height: 1;
  user-select: none;
  border: 1.5px solid var(--ln-border);
  background: var(--ln-pill-bg);
  color: var(--ln-muted);
  transition:
    transform 0.14s ease,
    border-color 0.14s ease,
    box-shadow 0.14s ease;
}

.logical-node__device-circle.is-online {
  border-color: color-mix(in srgb, var(--ln-ingress) 65%, transparent);
  background: color-mix(in srgb, var(--ln-ingress) 18%, transparent);
  color: var(--ln-ingress);
}

.logical-node__device-circle.is-offline {
  opacity: 0.52;
}

.logical-node__device-circle.is-active-traffic {
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--ln-egress) 38%, transparent);
}

.logical-node__device-circle:hover {
  transform: scale(1.18);
  z-index: 2;
  box-shadow: 0 0 0 3px var(--ln-accent-soft);
}

.logical-node__device-tip {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 170px;
  font-size: 12px;
}

.logical-node__device-tip-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.logical-node__device-tip-state {
  font-size: 11px;
  opacity: 0.72;
}

.logical-node__device-tip-state.is-online {
  color: #63e2b7;
  opacity: 1;
}

.logical-node__device-tip-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  font-size: 11.5px;
}

.logical-node__device-tip-row > span:first-child {
  opacity: 0.7;
}

.logical-node__handle {
  width: 6px;
  height: 6px;
  opacity: 0;
  pointer-events: none;
}
</style>
