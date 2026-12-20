<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { create_vlan } from "@/api/network";

const showModal = defineModel<boolean>("show", { required: true });

const props = defineProps<{
  parent_iface_name: string;
}>();

const emit = defineEmits<{
  refresh: [];
}>();

const { t } = useI18n();

const topology = useLanTopologyStore();
const devices = useIfaceNodeStore();
const conflict = computed(
  () =>
    devices.net_devs.find(
      (d) =>
        d.vlan_id === vlanId.value &&
        (d.vlan_parent_name === props.parent_iface_name ||
          (d.peer_link_id !== undefined &&
            devices.net_devs.some(
              (p) =>
                p.name === props.parent_iface_name &&
                p.index === d.peer_link_id,
            ))),
    ) ??
    topology.snapshot?.networks.find(
      (n) => n.mode.t === "vlan_filtering" && n.mode.vid === vlanId.value,
    ),
);
const loading = ref(false);
const vlanId = ref<number | null>(100);
const customName = ref<string>("");

watch(
  showModal,
  (visible) => {
    if (visible) {
      void topology.refresh();
      vlanId.value = 100;
      customName.value = "";
    }
  },
  { immediate: true },
);

const defaultName = computed(() =>
  vlanId.value != null
    ? `${props.parent_iface_name}.${vlanId.value}`
    : props.parent_iface_name,
);

const effectiveName = computed(() => {
  const trimmed = customName.value.trim();
  return trimmed.length > 0 ? trimmed : defaultName.value;
});

const nameTooLong = computed(() => effectiveName.value.length > 15);

const canSubmit = computed(
  () =>
    vlanId.value !== null &&
    vlanId.value >= 1 &&
    vlanId.value <= 4094 &&
    !conflict.value &&
    !nameTooLong.value &&
    !loading.value,
);

async function submit() {
  if (!canSubmit.value || vlanId.value === null) return;
  try {
    loading.value = true;
    const trimmed = customName.value.trim();
    await create_vlan({
      parent_iface_name: props.parent_iface_name,
      vlan_id: vlanId.value,
      name: trimmed.length > 0 ? trimmed : null,
    });
    showModal.value = false;
  } finally {
    emit("refresh");
    loading.value = false;
  }
}
</script>

<template>
  <n-modal v-model:show="showModal">
    <n-card
      style="width: 480px"
      :title="t('topology.physical.create_vlan_title')"
      :bordered="false"
      role="dialog"
      aria-modal="true"
    >
      <n-form label-placement="top" size="small">
        <n-form-item :label="t('topology.physical.vlan_parent_label')">
          <n-input :value="parent_iface_name" disabled />
        </n-form-item>

        <n-form-item
          :label="t('topology.physical.vlan_id_label')"
          :validation-status="conflict ? 'error' : undefined"
          :feedback="
            conflict
              ? t('lan.issue.conflict', {
                  vid: vlanId,
                  owner: conflict.name || 'LAN',
                })
              : undefined
          "
        >
          <n-input-number
            v-model:value="vlanId"
            :min="1"
            :max="4094"
            :precision="0"
            style="width: 100%"
          />
        </n-form-item>

        <n-form-item
          :label="t('topology.physical.vlan_name_label')"
          :validation-status="nameTooLong ? 'error' : undefined"
          :feedback="
            nameTooLong
              ? t('topology.physical.vlan_name_too_long', {
                  name: effectiveName,
                })
              : t('topology.physical.vlan_name_hint', {
                  defaultName,
                })
          "
        >
          <n-input
            v-model:value="customName"
            :placeholder="defaultName"
            :maxlength="15"
            clearable
          />
        </n-form-item>
      </n-form>

      <template #footer>
        <n-flex justify="end">
          <n-button size="small" @click="showModal = false">
            {{ t("common.cancel") }}
          </n-button>
          <n-button
            size="small"
            type="primary"
            :loading="loading"
            :disabled="!canSubmit"
            @click="submit"
          >
            {{ t("common.create") }}
          </n-button>
        </n-flex>
      </template>
    </n-card>
  </n-modal>
</template>
