<script setup lang="ts">
import { computed, ref, shallowRef } from "vue";
import { useI18n } from "vue-i18n";
import type { LanTopology } from "@landscape-router/types/api/schemas";
import type { NetDev } from "@/lib/network/dev";
import {
  nativeOnly,
  lanIface,
  lanVid,
  maxTagged,
  ifaceMemberships,
  isLanIface,
} from "@/lib/network/lan";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useLanEditor } from "./useLanEditor";
import IfaceStatus from "./IfaceStatus.vue";
import LanServices from "./LanServices.vue";

const props = defineProps<{ dev: NetDev }>();
const { t } = useI18n();
const store = useLanTopologyStore();
const {
  base,
  topology,
  dirty,
  selected,
  busy,
  saveMemberships,
  add,
  refresh,
  canCreateBridgeLan,
  canAdd,
  directByIface,
  isLanBridge,
  hasVlanChildren,
} = useLanEditor();
const isDockerBridge = computed(() => props.dev.name === "docker0");
const showCreateLan = computed(() => canCreateBridgeLan(props.dev));
const direct = computed(() => directByIface.value.get(props.dev.name));
const rows = computed(() => {
  const modes = ifaceMemberships(topology.value, props.dev.name);
  return topology.value.networks
    .filter((n) => n.id && n.id in modes)
    .map((n) => ({
      id: n.id!,
      label: n.name || lanIface(n),
      iface: lanIface(n),
      vid: lanVid(n),
      tagged: modes[n.id!],
    }))
    .sort((a, b) => Number(a.tagged) - Number(b.tagged));
});
const snapshot = shallowRef<LanTopology>();
const conflict = ref(false);
const native = ref<string | null>(null);
const tagged = ref<string[]>([]);
const choices = computed(() =>
  (snapshot.value?.networks ?? []).flatMap((n) => {
    if (!n.id || (n.mode.t === "interface" && !n.mode.create_bridge)) return [];
    const vid = lanVid(n);
    const label = vid
      ? [n.name, "VID " + vid].filter(Boolean).join(" · ")
      : n.name || lanIface(n);
    return [{ value: n.id, label, bridge: !vid }];
  }),
);
const exclusive = computed(() =>
  choices.value.some((o) => o.value === native.value && o.bridge),
);
const nativeOptions = computed(() =>
  choices.value.map((o) => ({
    ...o,
    disabled:
      tagged.value.includes(o.value) ||
      (o.bridge && (!!tagged.value.length || hasVlanChildren(props.dev))),
  })),
);
const taggedOptions = computed(() =>
  choices.value
    .filter((o) => !o.bridge)
    .map((o) => ({
      ...o,
      disabled:
        o.value === native.value ||
        (tagged.value.length >= maxTagged && !tagged.value.includes(o.value)),
    })),
);
const changed = computed(() => {
  const original = ifaceMemberships(
    snapshot.value ?? topology.value,
    props.dev.name,
  );
  return (
    Object.keys(original).length !==
      tagged.value.length + Number(!!native.value) ||
    (!!native.value && original[native.value] !== false) ||
    tagged.value.some((id) => !original[id])
  );
});
function open() {
  conflict.value = false;
  native.value = rows.value.find((row) => !row.tagged)?.id ?? null;
  tagged.value = rows.value.filter((row) => row.tagged).map((row) => row.id);
  snapshot.value = topology.value;
}
async function save() {
  if (conflict.value || !snapshot.value || !changed.value) return;
  const modes = Object.fromEntries(tagged.value.map((id) => [id, true]));
  if (native.value) modes[native.value] = false;
  const result = await saveMemberships(snapshot.value, props.dev.name, modes);
  if (result === "saved") snapshot.value = undefined;
  conflict.value = result === "conflict";
}
</script>
<template>
  <section
    v-if="base && (direct || rows.length || showCreateLan || isLanIface(dev))"
    class="memberships"
  >
    <n-flex align="center" justify="space-between">
      <strong>{{ t("lan.assigned") }}</strong>
      <n-button
        v-if="direct"
        text
        type="primary"
        @click="selected = direct.id"
        >{{ direct.name || lanIface(direct) }}</n-button
      >
      <n-button
        v-else-if="showCreateLan"
        size="small"
        secondary
        type="primary"
        :disabled="!canAdd"
        @click="add(dev.name)"
      >
        {{ t("lan.create_network") }}
      </n-button>
      <n-button
        v-else-if="isLanIface(dev)"
        size="small"
        secondary
        type="primary"
        :disabled="dirty || busy || store.failed"
        @click="open"
      >
        {{ t("lan.manage_networks") }}
      </n-button>
    </n-flex>
    <template v-if="direct?.id">
      <n-flex align="center" justify="space-between">
        <n-text depth="3">{{ t("lan.mode") }}</n-text>
        <span>{{
          t(isLanBridge(dev.name) ? "lan.bridge" : "lan.direct")
        }}</span>
      </n-flex>
      <n-flex align="center" justify="space-between">
        <n-text depth="3">{{ t("lan.routing_state") }}</n-text>
        <span>{{
          t(direct.enable_routing ? "common.enabled" : "common.disabled")
        }}</span>
      </n-flex>
      <strong>{{ t("lan.services") }}</strong>
      <LanServices
        :key="direct.id"
        :network-id="direct.id"
        :iface="dev.name"
        @refresh="refresh"
      />
    </template>
    <n-text v-else-if="showCreateLan && isDockerBridge" depth="3">{{
      t("lan.docker_hint")
    }}</n-text>
    <n-text v-else-if="showCreateLan && !dev.managed" depth="3">{{
      t("lan.external_bridge_hint")
    }}</n-text>
    <n-text v-else-if="!direct && !rows.length" depth="3">{{
      t("lan.unassigned")
    }}</n-text>
    <div v-for="row in rows" :key="row.id" class="membership">
      <n-flex align="center" justify="space-between">
        <n-button text type="primary" @click="selected = row.id"
          >{{ row.label }}{{ row.vid ? " · VID " + row.vid : "" }}</n-button
        >
        <n-tag size="small">{{ row.tagged ? "Tagged" : "Native" }}</n-tag>
      </n-flex>
      <IfaceStatus v-if="row.vid" :name="dev.name" :vid="row.vid" />
      <LanServices :network-id="row.id" :iface="row.iface" @refresh="refresh" />
    </div>
    <n-modal
      :show="!!snapshot"
      preset="card"
      class="network-dialog"
      :title="t('lan.manage_networks') + ' · ' + dev.name"
      style="width: min(460px, 94vw)"
      :closable="!busy"
      :mask-closable="false"
      :close-on-esc="!busy"
      @update:show="!$event && (snapshot = undefined)"
    >
      <n-alert v-if="conflict" type="warning">{{
        t("lan.membership_conflict")
      }}</n-alert>
      <n-text v-else-if="!choices.length" depth="3">{{
        t("lan.no_networks")
      }}</n-text>
      <n-form v-else label-placement="top">
        <n-form-item :label="t('lan.native')" :show-feedback="false">
          <n-select
            v-model:value="native"
            clearable
            filterable
            :disabled="busy"
            :placeholder="t('lan.none')"
            :options="nativeOptions"
          />
        </n-form-item>
        <n-form-item
          v-if="!nativeOnly(dev) && !exclusive"
          style="margin-top: 16px"
          :label="t('lan.tagged') + ' · ' + tagged.length + ' / ' + maxTagged"
          :show-feedback="false"
        >
          <n-select
            v-model:value="tagged"
            clearable
            multiple
            filterable
            :disabled="busy"
            :placeholder="t('lan.none')"
            :options="taggedOptions"
          />
        </n-form-item>
        <n-text v-else depth="3">{{
          t(exclusive ? "lan.exclusive" : "lan.native_only")
        }}</n-text>
      </n-form>
      <template #footer>
        <n-flex justify="end">
          <n-button :disabled="busy" @click="snapshot = undefined">{{
            t("common.cancel")
          }}</n-button>
          <n-button
            type="primary"
            :disabled="store.failed || conflict || !changed"
            :loading="busy"
            @click="save"
            >{{ t("common.save") }}</n-button
          >
        </n-flex>
      </template>
    </n-modal>
  </section>
</template>
<style scoped>
.memberships,
.membership {
  display: grid;
  gap: 10px;
  min-width: 0;
}
.membership {
  padding-top: 10px;
  border-top: 1px solid var(--topology-panel-border);
}
.memberships :deep(.n-button__content) {
  white-space: normal;
  overflow-wrap: anywhere;
}
</style>
