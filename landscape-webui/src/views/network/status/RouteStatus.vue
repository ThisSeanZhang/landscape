<script lang="ts" setup>
import { useListFocus, useRouteFocus } from "@/composables/useRouteFocus";
import type {
  ContainerDetail,
  LanRouteMode,
  RouteOwner,
  RouteStatusView,
  Ipv4LanRouteEntry,
  Ipv6LanRouteEntry,
  WanRouteEntry,
} from "@landscape-router/types/api/schemas";
import { list_containers } from "@/api/container/native";
import { get_route_status } from "@/api/network/route/status";
import { containerDisplayName } from "@/lib/container/actions";
import { link_label } from "@/lib/network/wan/wan_link";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { NTag, type DataTableColumns } from "naive-ui";
import { computed, h, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const frontEndStore = useFrontEndStore();
const wanLinkStore = useWanLinkStore();

const loading = ref(false);
const nativeContainers = ref<ContainerDetail[]>([]);
const status = ref<RouteStatusView>({
  ipv4_wan: [],
  ipv6_wan: [],
  ipv4_lan: [],
  ipv6_lan: [],
});

const activeTab = ref("wan");
const keys = ["wan4", "wan6", "lan4", "lan6"];
const focus = useRouteFocus(keys);
function switchTab(tab: string) {
  activeTab.value = tab;
  focus.clear();
}
function routeList<K extends keyof RouteStatusView>(
  key: K,
  param: string,
  id: (row: RouteStatusView[K][number]) => string,
) {
  return useListFocus(
    computed(() => status.value[key]),
    id,
    param,
    {
      focus,
      reveal: () => {
        activeTab.value = param.slice(0, 3);
      },
    },
  );
}
function wanId(row: WanRouteEntry) {
  if ("Link" in row.owner) {
    return row.owner.Link;
  }
  if ("NativeContainer" in row.owner) {
    return "native:" + row.owner.NativeContainer;
  }
  return "netns:" + row.owner.Netns;
}
const wan4 = routeList("ipv4_wan", "wan4", wanId);
const wan6 = routeList("ipv6_wan", "wan6", wanId);
const lan4 = routeList("ipv4_lan", "lan4", (row) => row.owner);
const lan6 = routeList(
  "ipv6_lan",
  "lan6",
  (row) => row.key.iface_name + "/" + row.key.subnet + "/" + row.key.prefix_len,
);
function owner_label(owner: RouteOwner): string {
  if ("Link" in owner) {
    return link_label(wanLinkStore.links, owner.Link) || owner.Link;
  }
  if ("NativeContainer" in owner) {
    const found = nativeContainers.value.find(
      (c) => c.container.id === owner.NativeContainer,
    );
    const label = found
      ? containerDisplayName(found.container)
      : `native:${owner.NativeContainer.slice(0, 8)}`;
    return frontEndStore.MASK_INFO(label);
  }
  return `netns:${owner.Netns}`;
}

function mode_label(mode: LanRouteMode): string {
  if (mode === "Reachable") {
    return t("route_status.mode_reachable");
  }
  if (mode === "WanReachable") {
    return t("route_status.mode_wan_reachable");
  }
  return t("route_status.mode_next_hop", {
    ip: mode.NextHop.next_hop_ip,
  });
}

const wan_columns = computed<DataTableColumns<WanRouteEntry>>(() => [
  {
    title: t("route_status.owner"),
    key: "owner",
    minWidth: 160,
    render: (row) => owner_label(row.owner),
  },
  {
    title: t("route_status.iface"),
    key: "iface_name",
    render: (row) => row.info.iface_name,
  },
  {
    title: t("route_status.iface_ip"),
    key: "iface_ip",
    render: (row) => row.info.iface_ip,
  },
  {
    title: t("route_status.gateway_ip"),
    key: "gateway_ip",
    render: (row) => row.info.gateway_ip,
  },
  {
    title: t("route_status.weight"),
    key: "weight",
    width: 90,
    render: (row) => row.info.weight,
  },
  {
    title: t("route_status.health"),
    key: "health",
    width: 100,
    render: (row) => {
      switch (row.health) {
        case "healthy":
          return h(NTag, { size: "small", type: "success" }, () =>
            t("route_status.health_healthy"),
          );
        case "unhealthy":
          return h(NTag, { size: "small", type: "error" }, () =>
            t("route_status.health_unhealthy"),
          );
        case "unknown":
          return h(NTag, { size: "small" }, () =>
            t("route_status.health_unknown"),
          );
        default:
          return "-";
      }
    },
  },
  {
    title: t("route_status.default_route"),
    key: "default_route",
    width: 110,
    render: (row) =>
      row.info.default_route
        ? h(NTag, { size: "small", type: "success" }, () =>
            t("route_status.default_route"),
          )
        : "-",
  },
  {
    title: t("route_status.source"),
    key: "kind",
    width: 160,
    render: (row) => {
      if (row.info.kind === "third_party_container") {
        return h(NTag, { size: "small", type: "info" }, () =>
          t("route_status.third_party_container"),
        );
      }
      if (row.info.kind === "native_container") {
        return h(NTag, { size: "small", type: "success" }, () =>
          t("route_status.native_container"),
        );
      }
      return "-";
    },
  },
]);

const lan_v4_columns = computed<DataTableColumns<Ipv4LanRouteEntry>>(() => [
  {
    title: t("route_status.owner"),
    key: "owner",
    minWidth: 140,
  },
  {
    title: t("route_status.iface"),
    key: "iface_name",
    render: (row) => row.info.iface_name,
  },
  {
    title: t("route_status.subnet"),
    key: "subnet",
    render: (row) => `${row.info.iface_ip}/${row.info.prefix}`,
  },
  {
    title: t("route_status.mode"),
    key: "mode",
    render: (row) => mode_label(row.info.mode),
  },
]);

const lan_v6_columns = computed<DataTableColumns<Ipv6LanRouteEntry>>(() => [
  {
    title: t("route_status.iface"),
    key: "iface_name",
    render: (row) => row.key.iface_name,
  },
  {
    title: t("route_status.subnet"),
    key: "subnet",
    render: (row) => `${row.key.subnet}/${row.key.prefix_len}`,
  },
  {
    title: t("route_status.iface_ip"),
    key: "iface_ip",
    render: (row) => row.info.iface_ip,
  },
  {
    title: t("route_status.mode"),
    key: "mode",
    render: (row) => mode_label(row.info.mode),
  },
]);

async function refresh() {
  try {
    loading.value = true;
    await wanLinkStore.UPDATE_INFO();
    status.value = await get_route_status();
    const hasNative = [...status.value.ipv4_wan, ...status.value.ipv6_wan].some(
      (entry) => "NativeContainer" in entry.owner,
    );
    if (hasNative) {
      nativeContainers.value = await list_containers().catch(() => []);
    }
  } finally {
    loading.value = false;
  }
}

onMounted(refresh);
</script>

<template>
  <div class="page-stack">
    <n-flex>
      <n-button :loading="loading" @click="refresh">{{
        t("common.refresh")
      }}</n-button>
    </n-flex>
    <n-tabs
      :value="activeTab"
      @update:value="switchTab"
      type="line"
      display-directive="show"
    >
      <n-tab-pane name="wan" :tab="t('route_status.tab_wan')">
        <n-flex vertical>
          <n-h3 prefix="bar" style="margin: 4px 0">
            {{ t("route_status.ipv4_wan") }}
          </n-h3>
          <n-data-table
            :columns="wan_columns"
            :data="status.ipv4_wan"
            :row-props="wan4.props"
            :bordered="false"
            size="small"
          />
          <n-h3 prefix="bar" style="margin: 4px 0">
            {{ t("route_status.ipv6_wan") }}
          </n-h3>
          <n-data-table
            :columns="wan_columns"
            :data="status.ipv6_wan"
            :row-props="wan6.props"
            :bordered="false"
            size="small"
          />
        </n-flex>
      </n-tab-pane>
      <n-tab-pane name="lan" :tab="t('route_status.tab_lan')">
        <n-flex vertical>
          <n-h3 prefix="bar" style="margin: 4px 0">
            {{ t("route_status.ipv4_lan") }}
          </n-h3>
          <n-data-table
            :columns="lan_v4_columns"
            :data="status.ipv4_lan"
            :row-props="lan4.props"
            :bordered="false"
            size="small"
          />
          <n-h3 prefix="bar" style="margin: 4px 0">
            {{ t("route_status.ipv6_lan") }}
          </n-h3>
          <n-data-table
            :columns="lan_v6_columns"
            :data="status.ipv6_lan"
            :row-props="lan6.props"
            :bordered="false"
            size="small"
          />
        </n-flex>
      </n-tab-pane>
    </n-tabs>
  </div>
</template>
