<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
import { ChevronRightIcon } from "@/icons";
import { changeColor } from "seemly";
import type { ServiceStatus } from "@landscape-router/types/api/schemas";
import type { NetDev } from "@/lib/network/dev";
import {
  type ServiceEditorKey,
  ServiceExhibitSwitch,
  get_service_status_color,
  get_service_status_label,
} from "@/lib/network/services";
import {
  healthFamilies,
  wanLinkEnabled,
  wanServiceStatus,
} from "@/lib/network/wan/wan_link";
import { useWanLinkStore } from "@/stores/network/wan_link";
import ServiceEditor from "./ServiceEditor.vue";
import { useRouteWanConfigStore } from "@/stores/network/status_route_wan";
import { useWifiConfigStore } from "@/stores/network/status_wifi";

const {
  node,
  list = false,
  linkId,
  deviceOnly,
} = defineProps<{
  node: NetDev;
  list?: boolean;
  linkId?: string;
  deviceOnly?: boolean;
}>();
const emit = defineEmits<{ refresh: [] }>();
const { t } = useI18n();
const theme = useThemeVars();
const wan = useWanLinkStore();
const wifi = useWifiConfigStore();
const wanRoute = useRouteWanConfigStore();
const editing = ref<ServiceEditorKey>();
const show = computed(() => new ServiceExhibitSwitch(node));
const link = computed(() => {
  if (deviceOnly) return undefined;
  if (linkId) return wan.byId.get(linkId);
  return wan.RESOLVE_NODE_LINK(node.name).value;
});

// WR belongs to an interface. Only pppd gives a link its own PPP interface.
const routeIface = computed(() => {
  if (link.value?.ppp_iface_name) return link.value.ppp_iface_name;
  return !linkId && show.value.route_wan ? node.name : undefined;
});

watch(
  [() => list, () => node.name, routeIface, () => show.value.wifi],
  () => {
    if (!list) return;
    const requests = [];
    if (!deviceOnly && (linkId || show.value.route_wan))
      requests.push(wan.UPDATE_INFO());
    if (routeIface.value) requests.push(wanRoute.UPDATE_INFO());
    if (show.value.wifi) requests.push(wifi.UPDATE_INFO());
    void Promise.allSettled(requests);
  },
  { immediate: true },
);

interface Badge {
  key: ServiceEditorKey | "ipv4";
  short: string;
  label: string;
  status?: ServiceStatus;
  verdict?: string;
}

const badges = computed(() => {
  const items: Badge[] = [];
  const current = link.value;
  if (current) {
    const status = wan.status.get(current.id);
    const enabled = wanLinkEnabled(current);
    const v4 = current.session.v4.enable;
    const pd = current.session.pd.enable;
    const families = healthFamilies(current);
    const section = (
      active: boolean,
      state?: ServiceStatus,
    ): ServiceStatus | undefined =>
      enabled && active ? state : { t: "disabled" };
    const address = (active: boolean, state?: ServiceStatus) =>
      section(
        active,
        status?.session?.t === "running" ? state : status?.session,
      );
    items.push(
      {
        key: "ipv4",
        short: "IPv4",
        label: "IPv4",
        status: address(v4, status?.ipv4),
      },
      {
        key: "ipv6pd",
        short: "IPv6-PD",
        label: t("topology.panel.runtime_pd"),
        status: address(pd, status?.pd),
      },
      {
        key: "mss_clamp",
        short: "MSS",
        label: t("topology.panel.open_mss_clamp"),
        status: section(current.mss.enable, status?.mss),
      },
      {
        key: "health_check",
        short: "HC",
        label: t("topology.panel.open_health_check"),
        status: section(
          families.length > 0,
          wanServiceStatus(
            ...families.map((f) =>
              f === "IPv4" ? status?.health_check : status?.health_check_v6,
            ),
          ),
        ),
        verdict: families.length
          ? t(
              "route_status.health_" +
                (wan.health.get(current.id) ?? "unknown"),
            )
          : undefined,
      },
      {
        key: "nat",
        short: "NAT",
        label: t("topology.panel.open_nat"),
        status: section(
          current.nat.enable,
          wanServiceStatus(
            v4 ? status?.nat4 : undefined,
            pd ? status?.nat6 : undefined,
          ),
        ),
      },
      {
        key: "firewall",
        short: "FW",
        label: t("topology.panel.open_firewall"),
        status: section(current.firewall.enable, status?.firewall),
      },
    );
  }
  if (routeIface.value)
    items.push({
      key: "route_wan",
      short: "WR",
      label: t("topology.panel.open_route_wan"),
      status: wanRoute.GET_STATUS_BY_IFACE_NAME(routeIface.value).value,
    });
  if (!linkId && show.value.wifi)
    items.push({
      key: "wifi",
      short: "WF",
      label: t("topology.panel.open_wifi"),
      status: wifi.GET_STATUS_BY_IFACE_NAME(node.name).value,
    });
  return items;
});

interface Setting {
  key: ServiceEditorKey;
  label: string;
  summary: string;
  disabled?: boolean;
  attention?: boolean;
}

const settings = computed(() => {
  const linkSettings: Setting[] = [];
  const ifaceSettings: Setting[] = [];
  const current = link.value;
  const toggle = (enabled: boolean) =>
    t(enabled ? "common.enabled" : "common.disabled");
  if (current) {
    const families = [
      current.session.v4.enable && "IPv4",
      current.session.pd.enable && "IPv6-PD",
    ].filter(Boolean);
    linkSettings.push(
      {
        key: "ip_config",
        label: t("topology.panel.open_ip_config"),
        summary: wanLinkEnabled(current) ? families.join(" + ") : toggle(false),
      },
      {
        key: "portal",
        label: t("network.portal.title"),
        summary: toggle(current.portal.enable ?? false),
      },
      {
        key: "health_check",
        label: t("topology.panel.open_health_check"),
        summary: toggle(current.health_check.enable),
      },
      {
        key: "mss_clamp",
        label: t("topology.panel.open_mss_clamp"),
        summary: current.mss.enable
          ? String(current.mss.clamp_size)
          : toggle(false),
      },
      {
        key: "nat",
        label: t("topology.panel.open_nat"),
        summary: toggle(current.nat.enable),
      },
      {
        key: "firewall",
        label: t("topology.panel.open_firewall"),
        summary: toggle(current.firewall.enable),
      },
    );
  }
  if (routeIface.value) {
    const status = wanRoute.GET_STATUS_BY_IFACE_NAME(routeIface.value).value;
    ifaceSettings.push({
      key: "route_wan",
      label: t("topology.panel.open_route_wan"),
      summary: node.virtual
        ? t("pppoe.service_locked_hint")
        : get_service_status_label(status, t),
      disabled: node.virtual,
      attention: routeWanNeedsAttention(status),
    });
  }
  if (!linkId && show.value.wifi)
    ifaceSettings.push({
      key: "wifi",
      label: t("topology.panel.open_wifi"),
      summary: get_service_status_label(
        wifi.GET_STATUS_BY_IFACE_NAME(node.name).value,
        t,
      ),
    });
  return [
    {
      key: "link",
      label: t("topology.panel.link_settings"),
      items: linkSettings,
    },
    { key: "iface", label: t("topology.panel.services"), items: ifaceSettings },
  ].filter((group) => group.items.length);
});

function isLocked(item: Badge) {
  return item.key === "route_wan" && node.virtual;
}

function routeWanNeedsAttention(status?: ServiceStatus) {
  if (!status) return wanRoute.loadState === "ready";
  return (
    status.t === "disabled" || status.t === "stop" || status.t === "failed"
  );
}

function badgeLabel(item: Badge) {
  return [item.label, get_service_status_label(item.status, t), item.verdict]
    .filter(Boolean)
    .join(" · ");
}
function pillStyle(item: Badge) {
  const attention =
    item.key === "route_wan" && routeWanNeedsAttention(item.status);
  const color = attention
    ? theme.value.errorColor
    : get_service_status_color(item.status, theme.value);
  const solid = attention || Boolean(item.status);
  return {
    borderColor: changeColor(color, { alpha: solid ? 0.45 : 0.22 }),
    backgroundColor: changeColor(color, { alpha: solid ? 0.12 : 0.06 }),
    color,
  };
}
</script>
<template>
  <template v-if="list">
    <section
      v-for="group in settings"
      :key="group.key"
      class="service-list"
      :aria-label="group.label"
    >
      <h4>{{ group.label }}</h4>
      <button
        v-for="item in group.items"
        :key="item.key"
        type="button"
        class="service-row"
        :class="{ 'service-row--attention': item.attention }"
        :aria-label="item.label"
        :disabled="item.disabled"
        @click="editing = item.key"
      >
        <span>{{ item.label }}</span>
        <span class="service-state">{{ item.summary }}</span>
        <n-icon :component="ChevronRightIcon" aria-hidden="true" />
      </button>
    </section>
  </template>
  <div v-else-if="badges.length" class="service-pills">
    <n-tooltip v-for="item in badges" :key="item.key" trigger="hover">
      <template #trigger>
        <button
          type="button"
          class="service-pill nodrag"
          :aria-disabled="isLocked(item)"
          @click.stop="
            !isLocked(item) &&
            (editing = item.key === 'ipv4' ? 'ip_config' : item.key)
          "
          @keydown.enter.stop
          @keydown.space.stop
          :aria-label="badgeLabel(item)"
          :data-testid="`topology-node-${linkId ?? node.index}-service-${item.key}`"
          :style="pillStyle(item)"
        >
          {{ item.short }}
        </button>
      </template>
      {{ badgeLabel(item) }} ·
      {{
        t(
          isLocked(item)
            ? "pppoe.service_locked_hint"
            : "topology.panel.click_configure",
        )
      }}
    </n-tooltip>
  </div>
  <ServiceEditor
    v-if="editing"
    :service="editing"
    :link="link"
    :zone="node.zone_type"
    :iface-name="routeIface ?? node.name"
    @close="editing = undefined"
    @refresh="emit('refresh')"
  />
</template>
<style scoped>
.service-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.service-pill:not([aria-disabled="true"]):is(:hover, :focus-visible) {
  outline: 1px solid currentColor;
  outline-offset: 1px;
}
.service-pill[aria-disabled="true"] {
  cursor: not-allowed;
}
.service-pill {
  cursor: pointer;
  font-family: inherit;
  font-size: 11px;
  font-weight: 600;
  line-height: 1;
  padding: 3px 7px;
  border: 1px solid;
  border-radius: 4px;
}
.service-row:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.service-list {
  padding: 0 12px;
  border: 1px solid v-bind("theme.dividerColor");
  border-radius: 6px;
}
.service-list h4 {
  margin: 0;
  padding: 10px 0 5px;
  color: v-bind("theme.textColor2");
  font-size: 13px;
}
.service-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto auto;
  align-items: center;
  gap: 8px;
  width: 100%;
  min-height: 44px;
  padding: 6px 0;
  text-align: start;
  font: inherit;
  color: inherit;
  background: transparent;
  border: 0;
  cursor: pointer;
}
.service-row + .service-row {
  border-top: 1px solid v-bind("theme.dividerColor");
}
.service-row:not(:disabled):hover {
  color: v-bind("theme.primaryColor");
}
.service-state {
  color: v-bind("theme.textColor2");
  font-size: 12px;
}
.service-row--attention .service-state {
  color: v-bind("theme.errorColor");
}
.service-row .n-icon {
  color: v-bind("theme.textColor3");
}
</style>
