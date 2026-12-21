<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import {
  ifaceMemberships,
  membershipOptions,
  nativeOnly,
  lanIface,
} from "@/lib/network/lan";
import { useLanEditor } from "./useLanEditor";
import type { LanNetworkConfig } from "@landscape-router/types/api/schemas";

const props = defineProps<{
  network: LanNetworkConfig;
  action: "add" | "edit" | "remove";
  name?: string;
}>();
const emit = defineEmits<{ close: [] }>();
const { t } = useI18n();
const { topology, ifaces, busy, saveMemberships, hasVlanChildren } =
  useLanEditor();
const snapshot = topology.value;
const conflict = ref(false);
const id = props.network.id!;
const name = ref(props.name);
const current = props.name
  ? ifaceMemberships(snapshot, props.name)[id]
  : undefined;
const tagged = ref(current ?? false);
const title = computed(() => t("lan." + props.action + "_member"));
const networkLabel = props.network.name || lanIface(props.network);
const options = computed(() =>
  ifaces.value.flatMap((dev) => {
    if (id in ifaceMemberships(snapshot, dev.name) && props.name !== dev.name)
      return [];
    const modes = membershipOptions(snapshot, id, dev.name);
    const allowTagged = modes.tagged && !nativeOnly(dev);
    return [
      {
        value: dev.name,
        label: dev.name,
        native: modes.native,
        tagged: allowTagged,
        disabled:
          (!modes.native && !allowTagged) ||
          (props.network.mode.t === "interface" && hasVlanChildren(dev)),
      },
    ];
  }),
);
const choice = computed(() =>
  options.value.find((o) => o.value === name.value),
);
function choose(value: string) {
  name.value = value;
  tagged.value = !choice.value?.native;
}
const canSave = computed(
  () =>
    props.action === "remove" ||
    (tagged.value !== current &&
      (tagged.value ? choice.value?.tagged : choice.value?.native)),
);
async function save() {
  if (conflict.value || !name.value || !canSave.value) return;
  const modes = ifaceMemberships(snapshot, name.value);
  if (props.action === "remove") delete modes[id];
  else modes[id] = tagged.value;
  const result = await saveMemberships(snapshot, name.value, modes);
  if (result === "saved") emit("close");
  conflict.value = result === "conflict";
}
</script>
<template>
  <n-modal
    show
    preset="card"
    style="width: min(420px, 94vw)"
    class="member-dialog"
    :title="title + ' · ' + networkLabel"
    :mask-closable="false"
    :close-on-esc="!busy"
    :closable="!busy"
    @update:show="!$event && emit('close')"
  >
    <n-alert v-if="conflict" type="warning">{{
      t("lan.membership_conflict")
    }}</n-alert>
    <template v-else-if="action === 'remove'">{{
      t("lan.remove_confirm", { name, network: networkLabel })
    }}</template>
    <n-form v-else label-placement="top">
      <n-form-item :label="t('lan.linked_iface')" :show-feedback="false">
        <n-select
          v-if="action === 'add'"
          filterable
          :value="name"
          :options="options"
          :disabled="busy"
          :placeholder="t('lan.choose_iface')"
          @update:value="choose"
        />
        <strong v-else>{{ name }}</strong>
      </n-form-item>
      <n-text
        v-if="action === 'add' && !options.some((o) => !o.disabled)"
        depth="3"
        >{{ t("lan.no_ifaces") }}</n-text
      >
      <n-form-item
        v-if="choice && network.mode.t === 'vlan_filtering'"
        style="margin-top: 16px"
        :label="t('lan.member_mode')"
        :show-feedback="false"
      >
        <n-radio-group v-model:value="tagged" :disabled="busy">
          <n-radio-button :value="false" :disabled="!choice.native"
            >Native</n-radio-button
          >
          <n-radio-button :value="true" :disabled="!choice.tagged"
            >Tagged</n-radio-button
          >
        </n-radio-group>
      </n-form-item>
    </n-form>
    <template #footer
      ><n-flex justify="end">
        <n-button :disabled="busy" @click="emit('close')">{{
          t("common.cancel")
        }}</n-button>
        <n-button
          :type="action === 'remove' ? 'error' : 'primary'"
          :loading="busy"
          :disabled="conflict || !canSave"
          @click="save"
        >
          {{ action === "remove" ? title : t("common.save") }}
        </n-button>
      </n-flex></template
    >
  </n-modal>
</template>
