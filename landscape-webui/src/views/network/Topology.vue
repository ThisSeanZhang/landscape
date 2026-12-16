<script setup lang="ts">
import { RefreshIcon, SettingsIcon, TopologyIcon } from "@/icons";
import type { RouteStatusView } from "@landscape-router/types/api/schemas";
import { useThemeVars } from "naive-ui";
import { computed, onMounted, onUnmounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";

import { get_route_status } from "@/api/network/route/status";
import LogicalTopologyView from "@/components/network/topology/logical/LogicalTopologyView.vue";
import PhysicalInterfaceManager from "@/components/network/topology/physical/PhysicalInterfaceManager.vue";
import { useLanNetworkStore } from "@/stores/network/lan_network";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useLanDeviceStore } from "@/stores/network/lan_device";
import { useDHCPv4ConfigStore } from "@/stores/network/status_dhcp_v4";
import { useLanIPv6Store } from "@/stores/network/status_lan_ipv6";
import { useTopologyMetricsStore } from "@/stores/network/topology_metrics";
import { useWanLinkStore } from "@/stores/network/wan_link";

type TopologyMode = "logical" | "physical";

const props = withDefaults(
  defineProps<{
    mode?: TopologyMode;
  }>(),
  {
    mode: "logical",
  },
);

const { t } = useI18n();
const route = useRoute();
const router = useRouter();
const themeVars = useThemeVars();

const topology = useLanTopologyStore();
const ifaceNodeStore = useIfaceNodeStore();
const wanLinkStore = useWanLinkStore();
const topologyMetrics = useTopologyMetricsStore();
const lanDeviceStore = useLanDeviceStore();
const dhcpv4Store = useDHCPv4ConfigStore();
const lanIpv6Store = useLanIPv6Store();

const mode = computed<TopologyMode>(() => props.mode);
const focusIfaceName = computed(() =>
  typeof route.query.iface === "string" && route.query.iface.length > 0
    ? route.query.iface
    : null,
);
const routeStatus = ref<RouteStatusView | undefined>(undefined);
const refreshing = ref(false);
let routeTimer: ReturnType<typeof setInterval> | undefined;

function setMode(next: TopologyMode) {
  const targetName = `routes.topology-${next}`;
  if (route.name !== targetName) {
    void router.push({ name: targetName });
  }
}

function handleManageIface(ifaceName: string) {
  void router.push({
    name: "routes.topology-physical",
    query: { iface: ifaceName },
  });
}

function clearFocusQuery() {
  if (route.query.iface !== undefined || route.query.lan !== undefined) {
    const rest = { ...route.query };
    delete rest.iface;
    delete rest.lan;
    void router.replace({ name: route.name as string, query: rest });
  }
}

async function fetchRouteStatus() {
  try {
    routeStatus.value = await get_route_status();
  } catch {
    // Keep last known route status on transient errors.
  }
}

async function refreshAll() {
  refreshing.value = true;
  try {
    await Promise.allSettled([
      topology.refresh(),
      topology.refreshStatus(),
      useLanNetworkStore().load(true),
      ifaceNodeStore.UPDATE_INFO(),
      wanLinkStore.UPDATE_INFO(),
      lanDeviceStore.UPDATE_INFO(),
      dhcpv4Store.UPDATE_INFO(),
      lanIpv6Store.UPDATE_INFO(),
      topologyMetrics.UPDATE_INFO(),
      fetchRouteStatus(),
    ]);
  } finally {
    refreshing.value = false;
  }
}

onMounted(() => {
  topologyMetrics.active = true;
  void refreshAll();
  routeTimer = setInterval(() => {
    void fetchRouteStatus();
    void topology.refreshStatus();
  }, 5000);
});

onUnmounted(() => {
  topologyMetrics.active = false;
  if (routeTimer !== undefined) {
    clearInterval(routeTimer);
  }
});
</script>

<template>
  <div class="topology-page">
    <header class="topology-page__header">
      <div class="topology-page__heading">
        <h2>{{ t("routes.topology") }}</h2>
        <span class="topology-page__desc">
          {{
            mode === "logical"
              ? t("topology.mode_logical_desc")
              : t("topology.mode_physical_desc")
          }}
        </span>
      </div>

      <div class="topology-page__controls">
        <div
          class="mode-switch"
          role="tablist"
          :aria-label="t('routes.topology')"
        >
          <button
            type="button"
            role="tab"
            :aria-selected="mode === 'logical'"
            :class="{ 'is-active': mode === 'logical' }"
            @click="setMode('logical')"
          >
            <n-icon :component="TopologyIcon" size="15" />
            <span>{{ t("topology.mode_logical") }}</span>
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="mode === 'physical'"
            :class="{ 'is-active': mode === 'physical' }"
            @click="setMode('physical')"
          >
            <n-icon :component="SettingsIcon" size="15" />
            <span>{{ t("topology.mode_physical") }}</span>
          </button>
        </div>

        <n-button
          size="small"
          secondary
          :loading="refreshing"
          @click="refreshAll"
        >
          <template #icon><n-icon :component="RefreshIcon" /></template>
        </n-button>
      </div>
    </header>

    <div class="topology-page__content">
      <LogicalTopologyView
        v-if="mode === 'logical'"
        :route-status="routeStatus"
        @manage="handleManageIface"
      />
      <PhysicalInterfaceManager
        v-else
        :focus-iface-name="focusIfaceName"
        @refresh="refreshAll"
        @focus-consumed="clearFocusQuery"
      />
    </div>
  </div>
</template>

<style scoped>
.topology-page {
  display: flex;
  flex-direction: column;
  gap: 14px;
  width: 100%;
  height: 100%;
  min-height: 0;
  min-width: 0;
}

.topology-page__header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-shrink: 0;
}

.topology-page__heading {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.topology-page__heading h2 {
  margin: 0;
  font-size: 18px;
  font-weight: 650;
  color: v-bind("themeVars.textColor1");
}

.topology-page__desc {
  font-size: 12.5px;
  color: v-bind("themeVars.textColor3");
}

.topology-page__controls {
  display: flex;
  align-items: center;
  gap: 10px;
}

.mode-switch {
  display: inline-flex;
  padding: 3px;
  border-radius: 10px;
  border: 1px solid v-bind("themeVars.borderColor");
  background: v-bind("themeVars.cardColor");
}

.mode-switch button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 13px;
  border: none;
  border-radius: 7px;
  background: transparent;
  color: v-bind("themeVars.textColor2");
  font: inherit;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition:
    background-color 0.16s ease,
    color 0.16s ease;
}

.mode-switch button.is-active {
  background: color-mix(
    in srgb,
    v-bind("themeVars.primaryColor") 14%,
    transparent
  );
  color: v-bind("themeVars.primaryColor");
  font-weight: 600;
}

.topology-page__content {
  flex: 1;
  display: flex;
  min-height: 0;
  min-width: 0;
}
@media (max-width: 640px) {
  .topology-page__controls {
    width: 100%;
    gap: 4px;
  }
  .mode-switch {
    flex: 1;
  }
  .mode-switch button {
    flex: 1;
    justify-content: center;
    padding: 6px 4px;
    font-size: 12px;
  }
  .mode-switch .n-icon,
  .topology-page__desc {
    display: none;
  }
}
</style>
