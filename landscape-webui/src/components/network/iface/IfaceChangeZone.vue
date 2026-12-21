<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import {
  IfaceZoneType,
  type LanTopology,
} from "@landscape-router/types/api/schemas";
import { getLanTopology } from "@landscape-router/types/api/lan-network/lan-network";
import { isDockerBridge } from "@/lib/network/dev";
import { change_zone } from "@/api/network";
import { get_all_wan_links } from "@/api/network/services/wan_link";
import { ifaceMemberships, lanIface } from "@/lib/network/lan";
import type { WanLink } from "@/lib/network/wan/wan_link";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { useRouteWanConfigStore } from "@/stores/network/status_route_wan";
import { useWifiConfigStore } from "@/stores/network/status_wifi";
import IfaceDisableGuardModal from "./IfaceDisableGuardModal.vue";
import WanImpact from "./WanImpact.vue";

const { t } = useI18n();
const show = defineModel<boolean>("show", { required: true });
const emit = defineEmits(["refresh"]);
const props = defineProps<{ iface_name: string; zone: IfaceZoneType }>();
const devices = useIfaceNodeStore();
const wan = useWanLinkStore();
const routes = useRouteWanConfigStore();
const wifi = useWifiConfigStore();
const target = ref(props.zone);
const loading = ref(false);
const saving = ref(false);
const failed = ref(false);
const blocked = ref(false);
const retry = ref(0);
const topology = ref<LanTopology>({ networks: [], members: [] });
const links = ref<WanLink[]>([]);
const guard = ref<InstanceType<typeof IfaceDisableGuardModal> | null>(null);

watch(
  [show, () => props.iface_name, () => props.zone, retry],
  async ([open, name, zone], _, onCleanup) => {
    if (!open) return;
    let cancelled = false;
    onCleanup(() => {
      cancelled = true;
    });
    target.value = zone;
    loading.value = true;
    failed.value = false;
    blocked.value = false;
    links.value = [];
    try {
      const [lan, current] = await Promise.all([
        getLanTopology(),
        get_all_wan_links(),
      ]);
      if (cancelled) return;
      topology.value = lan;
      links.value = current.filter((link) => link.attach_iface_name === name);
    } catch {
      if (!cancelled) failed.value = true;
    } finally {
      if (!cancelled) loading.value = false;
    }
  },
  { immediate: true },
);

function bindings(name: string) {
  const memberships = ifaceMemberships(topology.value, name);
  return topology.value.networks.flatMap((n) => {
    const direct = lanIface(n) === name;
    if (!direct && (!n.id || !(n.id in memberships))) return [];
    const mode = direct
      ? t("interface.direct")
      : t(memberships[n.id!] ? "lan.tagged_mode" : "lan.native_mode");
    return [
      {
        id: n.id,
        label: [
          n.name || lanIface(n),
          n.mode.t === "vlan_filtering" ? "VLAN " + n.mode.vid : "",
          mode,
        ]
          .filter(Boolean)
          .join(" · "),
      },
    ];
  });
}
const attached = computed(() => bindings(props.iface_name));
const children = computed(() => {
  const parent = devices.net_devs.find((d) => d.name === props.iface_name);
  return devices.net_devs
    .filter(
      (d) =>
        d.vlan_parent_name === props.iface_name ||
        (parent && d.dev_kind === "vlan" && d.peer_link_id === parent.index),
    )
    .map((d) => [d.name, ...bindings(d.name).map((l) => l.label)].join(" · "));
});
const changed = computed(() => target.value !== props.zone);
const lanConflict = computed(
  () => target.value !== IfaceZoneType.lan && attached.value.length > 0,
);
const vlanConflict = computed(
  () => target.value === IfaceZoneType.wan && children.value.length > 0,
);
const externalMaster = computed(() => {
  if (target.value !== IfaceZoneType.wan || attached.value.length) return;
  const dev = devices.net_devs.find((d) => d.name === props.iface_name);
  if (dev?.controller_id === undefined) return;
  const name = devices.net_devs.find(
    (d) => d.index === dev.controller_id,
  )?.name;
  if (!name || dev.controller_name !== name)
    return name ?? "#" + dev.controller_id;
});
const canSave = computed(
  () =>
    changed.value &&
    !loading.value &&
    !failed.value &&
    !saving.value &&
    !lanConflict.value &&
    !vlanConflict.value &&
    !externalMaster.value &&
    !blocked.value,
);

async function confirm() {
  if (!canSave.value) return;
  const name = props.iface_name;
  const zone = target.value;
  const action = async () => {
    if (
      !show.value ||
      !canSave.value ||
      props.iface_name !== name ||
      target.value !== zone
    )
      return;
    saving.value = true;
    try {
      await change_zone({ iface_name: name, zone });
      show.value = false;
      emit("refresh");
      await Promise.allSettled([
        wan.UPDATE_INFO(),
        routes.UPDATE_INFO(),
        wifi.UPDATE_INFO(),
      ]);
    } finally {
      saving.value = false;
    }
  };
  await guard.value?.check_and_execute(action);
}
</script>

<template>
  <n-modal :auto-focus="false" v-model:show="show" :mask-closable="!saving">
    <n-card
      style="width: min(560px, calc(100vw - 24px))"
      :title="t('interface.change_zone_title') + ' · ' + iface_name"
      :bordered="false"
      role="dialog"
      aria-modal="true"
    >
      <n-flex vertical :size="14" class="preview">
        <n-flex align="center" justify="space-between">
          <n-radio-group
            v-model:value="target"
            :disabled="loading || saving || failed"
          >
            <n-radio-button
              :value="IfaceZoneType.wan"
              :disabled="isDockerBridge(iface_name)"
              label="WAN"
            />
            <n-radio-button :value="IfaceZoneType.lan" label="LAN" />
            <n-radio-button
              :value="IfaceZoneType.undefined"
              :label="t('interface.zone_undefined')"
            />
          </n-radio-group>
          <n-text depth="3">{{
            t("interface.current_zone", {
              name:
                zone === IfaceZoneType.undefined
                  ? t("interface.zone_undefined")
                  : zone.toUpperCase(),
            })
          }}</n-text>
        </n-flex>
        <n-spin v-if="loading" size="small" />
        <n-alert v-else-if="failed" type="error">
          {{ t("interface.preview_failed") }}
          <n-button size="small" @click="retry++">{{
            t("common.retry")
          }}</n-button>
        </n-alert>
        <template v-else-if="changed">
          <n-alert
            v-if="attached.length"
            :type="lanConflict ? 'error' : 'info'"
            :show-icon="false"
          >
            {{
              t(lanConflict ? "interface.lan_conflict" : "interface.keep_lan")
            }}
            <div v-for="item in attached" :key="item.id">
              <router-link
                :to="{
                  name: 'routes.topology-physical',
                  query: { lan: item.id },
                }"
                @click="show = false"
                >{{ item.label }}</router-link
              >
            </div>
          </n-alert>
          <WanImpact
            v-if="links.length"
            :links="links"
            :networks="topology.networks"
            @navigate="show = false"
            v-model:blocked="blocked"
          />
          <n-alert v-if="vlanConflict" type="error" :show-icon="false">
            {{ t("interface.vlan_parent_conflict") }}
            <div v-for="child in children" :key="child">{{ child }}</div>
          </n-alert>
          <div v-else-if="children.length">
            <n-text strong>{{ t("interface.keep_children") }}</n-text>
            <div v-for="child in children" :key="child">{{ child }}</div>
          </div>
          <n-alert v-if="externalMaster" type="error" :show-icon="false">{{
            t("interface.external_master", { name: externalMaster })
          }}</n-alert>
          <n-alert
            v-if="!lanConflict && !vlanConflict && !externalMaster"
            type="warning"
            >{{ t("interface.change_zone_warning_1") }}</n-alert
          >
        </template>
        <n-text depth="3">{{ t("interface.change_zone_warning_2") }}</n-text>
      </n-flex>
      <template #action>
        <n-flex justify="end">
          <n-button :disabled="saving" @click="show = false">{{
            t("common.cancel")
          }}</n-button>
          <n-button
            :disabled="!canSave"
            :loading="saving"
            @click="confirm"
            type="primary"
            >{{ t("common.confirm") }}</n-button
          >
        </n-flex>
      </template>
    </n-card>
  </n-modal>
  <IfaceDisableGuardModal
    ref="guard"
    :iface_name="iface_name"
    @refresh="emit('refresh')"
  />
</template>
<style scoped>
.preview {
  max-height: calc(100dvh - 190px);
  overflow: auto;
  overflow-wrap: anywhere;
}
a {
  color: inherit;
  text-decoration: underline;
  text-underline-offset: 3px;
}
</style>
