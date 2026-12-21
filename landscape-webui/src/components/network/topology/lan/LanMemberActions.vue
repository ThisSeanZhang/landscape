<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import type { LanNetworkConfig } from "@landscape-router/types/api/schemas";
import { AddIcon } from "@/icons";
import type { NetDev } from "@/lib/network/dev";
import { membershipOptions, nativeOnly } from "@/lib/network/lan";
import { useLanEditor } from "./useLanEditor";
import LanMemberDialog from "./LanMemberDialog.vue";

const props = defineProps<{
  network: LanNetworkConfig;
  name?: string;
  dev?: NetDev;
}>();
const emit = defineEmits<{ select: [dev: NetDev]; expand: [] }>();
const { t } = useI18n();
const { topology, dirty, stale, canAdd } = useLanEditor();
const disabled = computed(() => dirty.value || stale.value || !canAdd.value);
const action = ref<"add" | "edit" | "remove">();

const menu = computed(() => {
  const options = [
    { key: "view", label: t("lan.view_iface"), disabled: !props.dev },
  ];
  if (props.network.mode.t === "vlan_filtering") {
    const modes = membershipOptions(
      topology.value,
      props.network.id!,
      props.name!,
    );
    options.push({
      key: "edit",
      label: t("lan.edit_member"),
      disabled:
        !props.dev || nativeOnly(props.dev) || !modes.native || !modes.tagged,
    });
  }
  options.push({
    key: "remove",
    label: t("lan.remove_member"),
    disabled: false,
  });
  return options;
});
function select(key: string) {
  if (key === "view" && props.dev) emit("select", props.dev);
  if (key === "edit" || key === "remove") action.value = key;
}
</script>
<template>
  <n-button
    v-if="!name"
    size="small"
    secondary
    circle
    type="primary"
    :title="t('lan.add_member')"
    :aria-label="t('lan.add_member')"
    :disabled="disabled"
    @click.stop="
      emit('expand');
      action = 'add';
    "
  >
    <template #icon><n-icon :component="AddIcon" /></template>
  </n-button>
  <n-dropdown v-else trigger="click" :options="menu" @select="select">
    <n-button
      size="small"
      quaternary
      circle
      :disabled="disabled"
      :aria-label="t('common.actions') + ' · ' + name"
      @click.stop
    >
      <svg
        width="18"
        height="18"
        viewBox="0 0 18 18"
        fill="currentColor"
        aria-hidden="true"
      >
        <circle v-for="x in [3, 9, 15]" :key="x" :cx="x" cy="9" r="1.6" />
      </svg>
    </n-button>
  </n-dropdown>
  <LanMemberDialog
    v-if="action"
    :network="network"
    :action="action"
    :name="name"
    @close="action = undefined"
  />
</template>
