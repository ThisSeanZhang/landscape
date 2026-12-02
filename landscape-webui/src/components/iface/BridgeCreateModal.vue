<script setup lang="ts">
import { create_bridge, create_vlan } from "@/api/network";
import {
  isEligibleVlanParent,
  MAX_LINUX_IFNAME_BYTES,
  MAX_VLAN_ID,
  MIN_VLAN_ID,
  suggestVlanIfname,
  validateVlanCreateInput,
} from "@/lib/network/vlan";
import { useIfaceNodeStore } from "@/stores/iface_node";
import { VlanProto } from "@landscape-router/types/api/schemas";
import { useMessage } from "naive-ui";
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const showModal = defineModel<boolean>("show", { required: true });
const { t } = useI18n();
const message = useMessage();
const ifaceNodeStore = useIfaceNodeStore();

const active_tab = ref<"bridge" | "vlan">("bridge");
const loading = ref(false);
const bridge_name = ref<string>("");

const parent_dev_name = ref<string | null>(null);
const vlan_id = ref<number | null>(100);
const vlan_protocol = ref<VlanProto>(VlanProto.ieee8021_q);
const vlan_name = ref<string>("");
const vlan_name_manually_edited = ref<boolean>(false);

const parent_options = computed(() =>
  ifaceNodeStore.net_devs
    .filter((dev) => isEligibleVlanParent(dev))
    .map((dev) => ({
      label: dev.name,
      value: dev.name,
    })),
);

const protocol_options = [
  { label: "802.1Q (0x8100)", value: VlanProto.ieee8021_q },
  { label: "802.1ad QinQ (0x88A8)", value: VlanProto.ieee8021_ad },
];

watch(
  [parent_dev_name, vlan_id],
  ([parent, id]) => {
    if (!vlan_name_manually_edited.value) {
      vlan_name.value = parent ? suggestVlanIfname(parent, id) : "";
    }
  },
  { immediate: true },
);

watch(showModal, (open) => {
  if (open && ifaceNodeStore.net_devs.length === 0) {
    void ifaceNodeStore.UPDATE_INFO().catch(() => {});
  }
});

function handleVlanNameInput(val: string) {
  vlan_name.value = val;
  vlan_name_manually_edited.value = val.trim() !== "";
}

function resetVlanForm() {
  parent_dev_name.value = null;
  vlan_id.value = 100;
  vlan_protocol.value = VlanProto.ieee8021_q;
  vlan_name.value = "";
  vlan_name_manually_edited.value = false;
}

async function add_bridge() {
  if (bridge_name.value !== "") {
    try {
      loading.value = true;
      await create_bridge(bridge_name.value);
      await ifaceNodeStore.UPDATE_INFO();
      showModal.value = false;
      bridge_name.value = "";
    } finally {
      loading.value = false;
    }
  }
}

async function add_vlan() {
  const issue = validateVlanCreateInput({
    name: vlan_name.value,
    parent_dev_name: parent_dev_name.value ?? "",
    vlan_id: vlan_id.value,
  });
  if (issue) {
    message.warning(t(`topology.vlan.error_${issue}`));
    return;
  }

  try {
    loading.value = true;
    await create_vlan({
      name: vlan_name.value.trim(),
      parent_dev_name: parent_dev_name.value!.trim(),
      vlan_id: vlan_id.value!,
      protocol: vlan_protocol.value,
    });
    await ifaceNodeStore.UPDATE_INFO();
    showModal.value = false;
    resetVlanForm();
  } finally {
    loading.value = false;
  }
}
</script>

<template>
  <n-modal v-model:show="showModal">
    <n-card
      style="width: 600px; display: flex"
      :title="
        active_tab === 'bridge'
          ? t('common.create_bridge_device')
          : t('common.create_vlan_device')
      "
      :bordered="false"
      role="dialog"
      aria-modal="true"
    >
      <n-tabs v-model:value="active_tab" type="segment" animated>
        <n-tab-pane name="bridge" :tab="t('topology.vlan.tab_bridge')">
          <n-input-group style="margin-top: 12px">
            <n-input
              v-model:value="bridge_name"
              :style="{ width: '50%', flex: '1' }"
              placeholder="bridge name"
            />
            <n-button
              :loading="loading"
              type="primary"
              ghost
              @click="add_bridge"
            >
              {{ t("common.add_bridge") }}
            </n-button>
          </n-input-group>
        </n-tab-pane>

        <n-tab-pane name="vlan" :tab="t('topology.vlan.tab_vlan')">
          <n-form
            label-placement="left"
            label-width="120"
            style="margin-top: 12px"
          >
            <n-form-item :label="t('topology.vlan.parent')">
              <n-select
                v-model:value="parent_dev_name"
                :options="parent_options"
                filterable
                clearable
                :placeholder="t('topology.vlan.parent_placeholder')"
                data-testid="vlan-parent-select"
              />
            </n-form-item>
            <n-form-item :label="t('topology.vlan.vlan_id')">
              <n-input-number
                v-model:value="vlan_id"
                :min="MIN_VLAN_ID"
                :max="MAX_VLAN_ID"
                :precision="0"
                style="width: 100%"
                data-testid="vlan-id-input"
              />
            </n-form-item>
            <n-form-item :label="t('topology.vlan.protocol')">
              <n-select
                v-model:value="vlan_protocol"
                :options="protocol_options"
                data-testid="vlan-proto-select"
              />
            </n-form-item>
            <n-form-item :label="t('topology.vlan.iface_name')">
              <n-input
                :value="vlan_name"
                :maxlength="MAX_LINUX_IFNAME_BYTES"
                show-count
                :placeholder="t('topology.vlan.name_placeholder')"
                data-testid="vlan-name-input"
                @update:value="handleVlanNameInput"
              />
            </n-form-item>
            <n-flex justify="end">
              <n-button
                :loading="loading"
                type="primary"
                ghost
                data-testid="vlan-submit-btn"
                @click="add_vlan"
              >
                {{ t("common.add_vlan") }}
              </n-button>
            </n-flex>
          </n-form>
        </n-tab-pane>
      </n-tabs>
    </n-card>
  </n-modal>
</template>
