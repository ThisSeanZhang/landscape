<script setup lang="ts">
import { CloseIcon, ExternalLinkIcon, SettingsIcon } from "@/icons";
import type {
  PdLease,
  WanLinkSectionsSnapshot,
} from "@landscape-router/types/api/schemas";
import { useThemeVars } from "naive-ui";
import { changeColor } from "seemly";
import { computed, onUnmounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useRouter } from "vue-router";

import { get_wan_link_runtime_status } from "@/api/network/services/wan_link";
import {
  formatDeviceName,
  type LogicalNodeData,
} from "@/lib/network/logical_topology";
import { formatPackets, formatRate } from "@/lib/util";
import {
  formatHealthRuntime,
  formatPdRuntime,
  formatServiceStatus,
  formatV4Runtime,
  type RuntimeDisplay,
  type RuntimeMask,
  type RuntimeT,
} from "@/lib/network/wan/wan_runtime";
import { useFrontEndStore } from "@/stores/app/front_end_config";

const props = defineProps<{
  node: LogicalNodeData;
  inDrawer?: boolean;
}>();

const emit = defineEmits<{
  close: [];
  manage: [ifaceName: string];
}>();

const { t } = useI18n();
const router = useRouter();
const themeVars = useThemeVars();
const frontEndStore = useFrontEndStore();
const runtimeSnapshot = ref<WanLinkSectionsSnapshot | undefined>(undefined);
const runtimeState = ref<"pending" | "ok" | "not_running" | "unavailable">(
  "pending",
);
let runtimeTimer: ReturnType<typeof setInterval> | undefined;

const runtimeRt: RuntimeT = (key, params) => t(key, params ?? {});
const runtimeMask: RuntimeMask = (value) =>
  frontEndStore.MASK_INFO(value) || value;

const activeLinkId = computed(() =>
  props.node.kind === "wan_link" ? props.node.link?.id : undefined,
);

async function refreshRuntime(linkId: string) {
  try {
    const snap = await get_wan_link_runtime_status(linkId);
    if (activeLinkId.value !== linkId) return;
    runtimeSnapshot.value = snap;
    runtimeState.value = "ok";
  } catch (err) {
    if (activeLinkId.value !== linkId) return;
    runtimeState.value =
      (err as { error_id?: string })?.error_id === "service.config_not_found"
        ? "not_running"
        : "unavailable";
  }
}

watch(
  activeLinkId,
  (linkId) => {
    if (runtimeTimer !== undefined) {
      clearInterval(runtimeTimer);
      runtimeTimer = undefined;
    }
    runtimeSnapshot.value = undefined;
    runtimeState.value = "pending";
    if (linkId !== undefined) {
      void refreshRuntime(linkId);
      runtimeTimer = setInterval(() => void refreshRuntime(linkId), 2000);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  if (runtimeTimer !== undefined) clearInterval(runtimeTimer);
});

function pdLease(rt: WanLinkSectionsSnapshot["pd"]): PdLease | undefined {
  if (typeof rt === "string") return undefined;
  if ("bound" in rt) return rt.bound;
  if ("renewing" in rt) return rt.renewing;
  if ("rebinding" in rt) return rt.rebinding;
  return undefined;
}

const runtimeRows = computed(() => {
  if (
    props.node.kind !== "wan_link" ||
    !props.node.link ||
    !runtimeSnapshot.value
  ) {
    return [];
  }
  const link = props.node.link;
  const snap = runtimeSnapshot.value;
  const rows: Array<{ label: string; display: RuntimeDisplay }> = [];

  if (link.v4.enable) {
    rows.push({
      label: t("topology.panel.runtime_v4"),
      display: formatV4Runtime(snap.v4, runtimeRt, runtimeMask),
    });
  }
  if (link.pd.enable) {
    const lease = pdLease(snap.pd);
    if (lease?.wan_ip) {
      rows.push({
        label: t("topology.panel.runtime_ipv6"),
        display: { text: runtimeMask(lease.wan_ip), tone: "success" },
      });
    }
    rows.push({
      label: t("topology.panel.runtime_pd"),
      display: formatPdRuntime(snap.pd, runtimeRt, runtimeMask),
    });
  }
  if (link.nat.enable) {
    rows.push({
      label: t("topology.panel.runtime_nat4"),
      display: formatServiceStatus(snap.nat4, runtimeRt),
    });
  }
  if (link.nat.enable && link.pd.enable) {
    rows.push({
      label: t("topology.panel.runtime_nat6"),
      display: formatServiceStatus(snap.nat6, runtimeRt),
    });
  }
  if (link.mss.enable) {
    rows.push({
      label: t("topology.panel.runtime_mss"),
      display: formatServiceStatus(snap.mss, runtimeRt),
    });
  }
  if (link.firewall.enable) {
    rows.push({
      label: t("topology.panel.runtime_firewall"),
      display: formatServiceStatus(snap.firewall, runtimeRt),
    });
  }
  if (link.health_check.enable) {
    const h = formatHealthRuntime(snap.health_check, runtimeRt, runtimeMask);
    rows.push({
      label: t("topology.panel.runtime_health"),
      display: h.verdict,
    });
  }
  return rows;
});

function mask(value?: string | null) {
  if (!value) return "N/A";
  return frontEndStore.MASK_INFO(value) || value;
}

const panelStyle = computed(() => ({
  "--ldp-border": themeVars.value.borderColor,
  "--ldp-bg": changeColor(themeVars.value.cardColor, { alpha: 0.98 }),
  "--ldp-bg-soft": changeColor(themeVars.value.bodyColor, { alpha: 0.92 }),
  "--ldp-text": themeVars.value.textColor1,
  "--ldp-muted": themeVars.value.textColor3,
}));
</script>

<template>
  <div
    class="logical-detail"
    :class="{ 'in-drawer': inDrawer }"
    :style="panelStyle"
  >
    <div class="logical-detail__header">
      <div class="logical-detail__title-col">
        <h3 class="logical-detail__title">
          {{
            node.kind === "lan_clients"
              ? t("topology.logical.clients_title", {
                  name: node.parentLanName,
                })
              : node.kind === "lan_client"
                ? node.title
                  ? mask(node.title)
                  : t("topology.logical.unnamed_device")
                : node.title
          }}
        </h3>
        <span class="logical-detail__badge">
          {{ t(`topology.logical.kind_${node.kind}`) }}
        </span>
      </div>
      <n-button
        quaternary
        circle
        size="small"
        :aria-label="t('common.close')"
        @click="emit('close')"
      >
        <template #icon><n-icon :component="CloseIcon" /></template>
      </n-button>
    </div>

    <div class="logical-detail__body">
      <!-- WAN Link Detail -->
      <template v-if="node.kind === 'wan_link'">
        <div class="logical-detail__section">
          <div v-if="node.ipv4" class="logical-detail__kv">
            <span>IPv4</span><span class="mono">{{ mask(node.ipv4) }}</span>
          </div>
          <div v-if="node.ipv6" class="logical-detail__kv">
            <span>IPv6</span><span class="mono">{{ mask(node.ipv6) }}</span>
          </div>
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.status") }}</span
            ><span>{{
              t(
                node.online
                  ? "topology.logical.device_online"
                  : "topology.logical.device_offline",
              )
            }}</span>
          </div>
        </div>
        <div class="logical-detail__section">
          <h4>{{ t("topology.panel.runtime_status") }}</h4>
          <div v-if="runtimeRows.length" class="logical-detail__kv-list">
            <div
              v-for="row in runtimeRows"
              :key="row.label"
              class="logical-detail__kv"
            >
              <span>{{ row.label }}</span>
              <n-tag
                size="small"
                :type="
                  row.display.tone === 'success'
                    ? 'success'
                    : row.display.tone === 'error'
                      ? 'error'
                      : row.display.tone === 'warning'
                        ? 'warning'
                        : 'default'
                "
              >
                {{ row.display.text }}
              </n-tag>
            </div>
          </div>
          <div v-else class="logical-detail__muted">
            {{
              runtimeState === "pending"
                ? "…"
                : runtimeState === "not_running"
                  ? t("topology.panel.runtime_not_running")
                  : t("topology.panel.runtime_unavailable")
            }}
          </div>
        </div>
      </template>

      <!-- Router Core Detail -->
      <template v-else-if="node.kind === 'router'">
        <div class="logical-detail__section">
          <div class="logical-detail__kv">
            <span>WAN</span>
            <span>{{ node.wanOnlineCount }} / {{ node.wanCount }}</span>
          </div>
          <div class="logical-detail__kv">
            <span>LAN</span>
            <span>{{ node.lanCount }}</span>
          </div>
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.clients_short") }}</span>
            <span>
              {{
                t("topology.logical.online_clients", {
                  online: node.onlineClientCount,
                  total: node.totalClientCount,
                })
              }}
            </span>
          </div>
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.total_egress") }}</span>
            <span class="mono">{{ formatRate(node.egressBps) }}</span>
          </div>
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.total_ingress") }}</span>
            <span class="mono">{{ formatRate(node.ingressBps) }}</span>
          </div>
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.active_conns") }}</span>
            <span class="mono">{{ node.activeConns }}</span>
          </div>
        </div>
      </template>

      <!-- LAN Network Detail -->
      <template v-else-if="node.kind === 'lan_network'">
        <div class="logical-detail__section">
          <div v-if="node.vid" class="logical-detail__kv">
            <span>VID</span><span>{{ node.vid }}</span>
          </div>
          <div
            v-for="address in [...node.subnetsV4, ...node.subnetsV6]"
            :key="address"
            class="logical-detail__kv"
          >
            <span>{{ address.includes(":") ? "IPv6" : "IPv4" }}</span
            ><span class="address">{{ mask(address) }}</span>
          </div>
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.status") }}</span
            ><span>{{
              t(
                node.online
                  ? "topology.logical.device_online"
                  : "topology.logical.device_offline",
              )
            }}</span>
          </div>
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.clients_short") }}</span>
            <span>
              {{
                t("topology.logical.online_clients", {
                  online: node.onlineClientCount,
                  total: node.totalClientCount,
                })
              }}
            </span>
          </div>
        </div>
      </template>

      <!-- Single LAN Client Detail -->
      <template v-else-if="node.kind === 'lan_client'">
        <div class="logical-detail__section">
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.parent_lan") }}</span>
            <span class="mono">{{ node.parentLanName }}</span>
          </div>
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.status") }}</span>
            <n-tag size="small" :type="node.online ? 'success' : 'default'">
              {{
                node.online
                  ? t("topology.logical.device_online")
                  : t("topology.logical.device_offline")
              }}
            </n-tag>
          </div>
          <div v-if="node.device.hostname" class="logical-detail__kv">
            <span>Hostname</span>
            <span class="mono">{{ mask(node.device.hostname) }}</span>
          </div>
          <div v-if="node.device.ipv4" class="logical-detail__kv">
            <span>IPv4</span>
            <span class="address">{{ mask(node.device.ipv4.ip) }}</span>
          </div>
          <div
            v-for="address in node.device.ipv6_addrs"
            :key="address.ip"
            class="logical-detail__kv"
          >
            <span>IPv6</span>
            <span class="address">{{ mask(address.ip) }}</span>
          </div>
          <div v-if="node.device.mac" class="logical-detail__kv">
            <span>MAC</span>
            <span class="mono">{{ mask(node.device.mac) }}</span>
          </div>
          <template v-if="node.speed">
            <div class="logical-detail__kv">
              <span>{{ t("topology.logical.active_conns") }}</span>
              <span class="mono">{{ node.speed.activeConns }}</span>
            </div>
            <div class="logical-detail__kv">
              <span>↑ {{ t("topology.logical.egress") }}</span>
              <span class="mono">{{ formatRate(node.speed.egressBps) }}</span>
            </div>
            <div class="logical-detail__kv">
              <span>↓ {{ t("topology.logical.ingress") }}</span>
              <span class="mono">{{ formatRate(node.speed.ingressBps) }}</span>
            </div>
          </template>
          <n-button
            block
            secondary
            size="small"
            style="margin-top: 6px"
            @click="router.push({ name: 'routes.lan-devices' })"
          >
            <template #icon><n-icon :component="ExternalLinkIcon" /></template>
            {{ t("topology.logical.open_lan_devices") }}
          </n-button>
        </div>
      </template>

      <!-- LAN Clients Detail -->
      <template v-else-if="node.kind === 'lan_clients'">
        <div class="logical-detail__section">
          <div class="logical-detail__client-items">
            <div
              v-for="dev in node.devices"
              :key="dev.entry_id"
              class="logical-detail__client-item"
            >
              <div class="logical-detail__client-head">
                <span
                  class="logical-detail__client-dot"
                  :class="{ 'is-online': dev.online }"
                />
                <span class="logical-detail__client-name">
                  {{
                    frontEndStore.MASK_INFO(formatDeviceName(dev)) ||
                    t("topology.logical.unnamed_device")
                  }}
                </span>
              </div>
              <span
                v-if="node.speedByEntryId[dev.entry_id]"
                class="mono logical-detail__muted"
              >
                {{
                  t("topology.logical.conns_short", {
                    count: node.speedByEntryId[dev.entry_id]!.activeConns,
                  })
                }}
                · ↑{{
                  formatRate(node.speedByEntryId[dev.entry_id]!.egressBps)
                }}
                ↓{{ formatRate(node.speedByEntryId[dev.entry_id]!.ingressBps) }}
              </span>
            </div>
          </div>
          <n-button
            block
            secondary
            size="small"
            style="margin-top: 10px"
            @click="router.push({ name: 'routes.lan-devices' })"
          >
            <template #icon><n-icon :component="ExternalLinkIcon" /></template>
            {{ t("topology.logical.open_lan_devices") }}
          </n-button>
        </div>
      </template>

      <!-- Live Traffic Section (if available on node) -->
      <div
        v-if="
          (node.kind === 'wan_link' || node.kind === 'lan_network') &&
          node.metric
        "
        class="logical-detail__section"
      >
        <h4>{{ t("topology.logical.realtime_traffic") }}</h4>
        <div class="logical-detail__kv">
          <span>↑ {{ t("topology.logical.egress") }}</span>
          <span class="mono">
            {{ formatRate(node.metric.stats.egress_bps || 0) }} ·
            {{ formatPackets(node.metric.stats.egress_pps || 0) }}
          </span>
        </div>
        <div class="logical-detail__kv">
          <span>↓ {{ t("topology.logical.ingress") }}</span>
          <span class="mono">
            {{ formatRate(node.metric.stats.ingress_bps || 0) }} ·
            {{ formatPackets(node.metric.stats.ingress_pps || 0) }}
          </span>
        </div>
      </div>
    </div>

    <div
      v-if="node.kind === 'wan_link' || node.kind === 'lan_network'"
      class="logical-detail__footer"
    >
      <n-button
        v-if="node.kind === 'lan_network'"
        block
        secondary
        type="primary"
        @click="
          router.push({
            name: 'routes.topology-physical',
            query: { lan: node.networkId },
          })
        "
      >
        <template #icon><n-icon :component="SettingsIcon" /></template
        >{{ t("lan.manage") }}
      </n-button>
      <n-button
        type="primary"
        secondary
        block
        v-else
        @click="emit('manage', node.manageIfaceName)"
      >
        <template #icon><n-icon :component="SettingsIcon" /></template>
        {{ t("topology.logical.manage_in_physical") }}
      </n-button>
    </div>
  </div>
</template>

<style scoped>
.logical-detail {
  display: flex;
  flex-direction: column;
  height: 100%;
  border-radius: 6px;
  border: 1px solid var(--ldp-border);
  background: var(--ldp-bg);
  overflow: hidden;
  box-sizing: border-box;
}

.logical-detail.in-drawer {
  border: none;
  border-radius: 0;
  box-shadow: none;
}

.logical-detail__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 14px 16px;
  border-bottom: 1px solid var(--ldp-border);
  background: var(--ldp-bg-soft);
}

.logical-detail__title-col {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.logical-detail__title {
  margin: 0;
  font-size: 15px;
  font-weight: 650;
  color: var(--ldp-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.logical-detail__badge {
  font-size: 11.5px;
  color: var(--ldp-muted);
}

.logical-detail__body {
  flex: 1;
  overflow-y: auto;
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.logical-detail__section {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 4px 0;
}
.logical-detail__section + .logical-detail__section {
  padding-top: 16px;
  border-top: 1px solid var(--ldp-border);
}
.address {
  overflow-wrap: anywhere;
  text-align: right;
}

.logical-detail__section h4 {
  margin: 0 0 2px;
  font-size: 12.5px;
  font-weight: 650;
  color: var(--ldp-muted);
}

.logical-detail__kv-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.logical-detail__kv {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  font-size: 12.5px;
  color: var(--ldp-text);
}

.logical-detail__kv > span:first-child {
  color: var(--ldp-muted);
  flex-shrink: 0;
}

.logical-detail__muted {
  font-size: 12px;
  color: var(--ldp-muted);
}

.mono {
  font-family: var(--font-mono, monospace);
  font-variant-numeric: tabular-nums;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.logical-detail__client-items {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.logical-detail__client-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12.5px;
}

.logical-detail__client-head {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.logical-detail__client-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  background: var(--ldp-muted);
  opacity: 0.45;
  flex-shrink: 0;
}

.logical-detail__client-dot.is-online {
  background: #18a058;
  opacity: 1;
}

.logical-detail__client-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.logical-detail__footer {
  padding: 12px 16px;
  border-top: 1px solid var(--ldp-border);
  background: var(--ldp-bg-soft);
}
</style>
