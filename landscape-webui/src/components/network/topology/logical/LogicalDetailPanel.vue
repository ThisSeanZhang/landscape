<script setup lang="ts">
import { CloseIcon, ExternalLinkIcon, SettingsIcon } from "@/icons";
import type {
  PdLease,
  WanLinkSectionsSnapshot,
} from "@landscape-router/types/api/schemas";
import { useThemeVars } from "naive-ui";
import { computed, onUnmounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useRouter } from "vue-router";

import { wanStateTone } from "@/lib/network/logical_wan";
import { healthFamilies } from "@/lib/network/wan/wan_link";
import { get_wan_link_runtime_status } from "@/api/network/services/wan_link";
import { formatDeviceName } from "@/lib/network/lan_device";
import type { LogicalNodeData } from "@/lib/network/logical_topology";
import { formatPackets, formatRate } from "@/lib/util";
import {
  formatHealthRuntime,
  formatPdRuntime,
  formatServiceStatus,
  formatPortalRuntime,
  formatWanIpv4Runtime,
  upstreamDnsRows,
  type RuntimeDisplay,
  type RuntimeMask,
  type RuntimeT,
} from "@/lib/network/wan/wan_runtime";
import { useFrontEndStore } from "@/stores/app/front_end_config";

const props = defineProps<{
  node: LogicalNodeData;
}>();

const emit = defineEmits<{
  close: [];
  client: [entryId: string];
}>();

const { t, te } = useI18n();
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
  props.node.kind === "wan_link" && props.node.state !== "disabled"
    ? props.node.link.id
    : undefined,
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
  const rows: Array<{ label: string; display: RuntimeDisplay }> = [];
  if (props.node.kind === "lan_network") {
    const { dhcpV4Status, lanIpv6Status } = props.node;
    if (dhcpV4Status)
      rows.push({
        label: t("topology.panel.open_dhcp_v4"),
        display: formatServiceStatus(dhcpV4Status, runtimeRt),
      });
    if (lanIpv6Status)
      rows.push({
        label: t("topology.panel.open_lanv6"),
        display: formatServiceStatus(lanIpv6Status, runtimeRt),
      });
    return rows;
  }
  if (
    props.node.kind !== "wan_link" ||
    !props.node.link ||
    !runtimeSnapshot.value
  ) {
    return [];
  }
  const link = props.node.link;
  const snap = runtimeSnapshot.value;

  const ppp =
    snap.session?.t === "pppoe" || snap.session?.t === "pppd"
      ? snap.session
      : undefined;
  const address = ppp ?? snap.v4;
  if (link.session.v4.enable) {
    rows.push({
      label: ppp ? "IPv4 · IPCP" : t("topology.panel.runtime_v4"),
      display: formatWanIpv4Runtime(address, runtimeRt, runtimeMask),
    });
  }
  rows.push(...upstreamDnsRows(snap.upstream_dns, runtimeRt, runtimeMask));
  if (link.portal.enable && snap.portal) {
    rows.push({
      label: t("network.portal.title"),
      display: formatPortalRuntime(snap.portal, runtimeRt),
    });
  }
  if (link.session.pd.enable) {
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
  if (link.nat.enable && link.session.v4.enable) {
    rows.push({
      label: t("topology.panel.runtime_nat4"),
      display: formatServiceStatus(snap.nat4, runtimeRt),
    });
  }
  if (link.nat.enable && link.session.pd.enable) {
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
  for (const family of healthFamilies(link)) {
    const h = formatHealthRuntime(
      family === "IPv4" ? snap.health_check : snap.health_check_v6,
      runtimeRt,
      runtimeMask,
    );
    rows.push({
      label: family + " · " + t("topology.panel.runtime_health"),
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
  "--ldp-bg": themeVars.value.modalColor,
  "--ldp-bg-soft": themeVars.value.actionColor,
  "--ldp-text": themeVars.value.textColor1,
  "--ldp-muted": themeVars.value.textColor2,
}));
</script>

<template>
  <aside class="logical-detail" :style="panelStyle">
    <div class="logical-detail__header">
      <div class="logical-detail__title-col">
        <h3 class="logical-detail__title">
          {{
            node.kind === "lan_clients"
              ? t("topology.logical.clients_title", {
                  name: node.parentLanName,
                })
              : node.kind === "lan_client"
                ? formatDeviceName(
                    node.device,
                    frontEndStore.presentation_mode,
                  ) || t("topology.logical.unnamed_device")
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
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.status") }}</span>
            <n-tag size="small" :type="wanStateTone[node.state]">{{
              t(`topology.logical.wan_state.${node.state}`)
            }}</n-tag>
          </div>
          <div class="logical-detail__kv">
            <span>{{ t("topology.logical.attach_iface") }}</span>
            <span class="mono">{{ node.link.attach_iface_name }}</span>
          </div>
          <div v-if="node.online && node.ipv4" class="logical-detail__kv">
            <span>IPv4</span><span class="mono">{{ mask(node.ipv4) }}</span>
          </div>
          <div v-if="node.online && node.ipv6" class="logical-detail__kv">
            <span>IPv6</span
            ><span class="mono address">{{ mask(node.ipv6) }}</span>
          </div>
          <div
            v-if="
              node.wr &&
              node.state !== 'disabled' &&
              !node.issues.some((issue) => issue.key.startsWith('wr_'))
            "
            class="logical-detail__kv"
          >
            <span
              >{{ t("topology.panel.open_route_wan") }} ·
              {{ node.link.section_iface_name() }}</span
            >
            <n-tag
              size="small"
              :type="formatServiceStatus(node.wr, runtimeRt).tone"
              >{{ formatServiceStatus(node.wr, runtimeRt).text }}</n-tag
            >
          </div>
          <p
            v-if="te(`topology.logical.wan_hint.${node.state}`)"
            class="logical-detail__hint"
          >
            {{
              t(`topology.logical.wan_hint.${node.state}`, {
                iface: node.link.attach_iface_name,
              })
            }}
          </p>
          <n-alert
            v-for="issue in node.issues"
            :key="
              issue.key + (issue.params.service ?? issue.params.family ?? '')
            "
            :type="issue.tone"
            :show-icon="false"
            :title="t(`topology.logical.wan_issue.${issue.key}`, issue.params)"
          >
            {{ t(`topology.logical.wan_hint.${issue.key}`, issue.params) }}
            <n-button
              v-if="issue.key.startsWith('wr_') && !node.isPppd"
              text
              type="primary"
              class="logical-detail__wr-link"
              @click="
                router.push({
                  name: 'routes.topology-physical',
                  query: { iface: node.manageIfaceName },
                })
              "
            >
              {{
                t("topology.logical.manage_wr", { iface: node.manageIfaceName })
              }}
            </n-button>
          </n-alert>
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
          <div class="logical-detail__kv">
            <span>{{ t("lan.mode") }}</span>
            <span>{{ t(`lan.${node.mode}`) }}</span>
          </div>
          <div v-if="node.ifaceName" class="logical-detail__kv">
            <span>{{ t("lan.linked_iface") }}</span>
            <span class="mono">{{ node.ifaceName }}</span>
          </div>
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
        </div>
      </template>

      <!-- LAN Clients Detail -->
      <template v-else-if="node.kind === 'lan_clients'">
        <div class="logical-detail__section">
          <div class="logical-detail__client-items">
            <button
              type="button"
              @click="emit('client', dev.entry_id)"
              v-for="dev in node.devices"
              :key="dev.entry_id"
              class="logical-detail__client-item"
            >
              <span class="logical-detail__client-head">
                <span
                  class="logical-detail__client-dot"
                  :class="{ 'is-online': dev.online }"
                />
                <span class="logical-detail__client-name">
                  {{
                    formatDeviceName(dev, frontEndStore.presentation_mode) ||
                    t("topology.logical.unnamed_device")
                  }}
                </span>
              </span>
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
            </button>
          </div>
        </div>
      </template>

      <div
        v-if="activeLinkId || runtimeRows.length"
        class="logical-detail__section"
      >
        <h4>{{ t("topology.panel.runtime_status") }}</h4>
        <div v-if="runtimeRows.length" class="logical-detail__kv-list">
          <div
            v-for="row in runtimeRows"
            :key="row.label"
            class="logical-detail__kv"
          >
            <span>{{ row.label }}</span>
            <n-tag size="small" :type="row.display.tone">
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

      <!-- Live Traffic Section (if available on node) -->
      <div
        v-if="
          ((node.kind === 'wan_link' && node.online) ||
            node.kind === 'lan_network') &&
          node.metric
        "
        class="logical-detail__section"
      >
        <h4>
          {{
            node.kind === "wan_link" && node.sharedPort
              ? t("interface.shared_rate", {
                  name: node.link.attach_iface_name,
                })
              : t("topology.logical.realtime_traffic")
          }}
        </h4>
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

    <div v-if="node.kind !== 'router'" class="logical-detail__footer">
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
        v-else-if="node.kind === 'wan_link'"
        @click="
          router.push({
            name: 'routes.topology-physical',
            query: { iface: node.manageIfaceName, link: node.link.id },
          })
        "
      >
        <template #icon><n-icon :component="SettingsIcon" /></template>
        {{ t("topology.logical.manage_in_physical") }}
      </n-button>
      <n-button
        v-else
        type="primary"
        secondary
        block
        @click="
          router.push({
            name: 'routes.lan-devices',
            query:
              node.kind === 'lan_client'
                ? node.device.device_id
                  ? { device_id: node.device.device_id }
                  : { entry: node.device.entry_id }
                : { iface: node.ifaceName },
          })
        "
      >
        <template #icon><n-icon :component="ExternalLinkIcon" /></template>
        {{ t("topology.logical.open_lan_devices") }}
      </n-button>
    </div>
  </aside>
</template>

<style scoped>
.logical-detail {
  display: flex;
  flex-direction: column;
  border-radius: 6px;
  box-shadow: 0 4px 18px rgba(0, 0, 0, 0.18);
  background: var(--ldp-bg);
  overflow: hidden;
  box-sizing: border-box;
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
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.logical-detail__hint {
  margin: 0;
  color: var(--ldp-muted);
  font-size: 13px;
}
.logical-detail__wr-link {
  display: flex;
  margin-top: 8px;
  font-size: 13px;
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

.logical-detail__client-item:hover,
.logical-detail__client-item:focus-visible {
  background: var(--ldp-bg-soft);
}
.logical-detail__client-item {
  cursor: pointer;
  background: transparent;
  border: 0;
  color: inherit;
  padding: 6px;
  border-radius: 4px;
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
