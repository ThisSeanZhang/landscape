<script setup lang="ts">
import { useWanLinkStore } from "@/stores/network/wan_link";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import {
  create_wan_link,
  update_wan_link,
} from "@/api/network/services/wan_link";
import {
  apply_pppd_form,
  pdConfigError,
  default_pppd_link,
  pppd_form_from_link,
  WanLink,
} from "@/lib/network/wan/wan_link";
import { computed, ref, watch } from "vue";
import type { SelectOption } from "naive-ui";
import WanIpSections from "../ipconfig/WanIpSections.vue";
import ConfigModal from "@/components/common/ConfigModal.vue";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useI18n } from "vue-i18n";

const pluginOptions: SelectOption[] = [
  { label: "rp-pppoe.so", value: "rp_pppoe" },
  { label: "pppoe.so", value: "pppoe" },
];

const frontEndStore = useFrontEndStore();
const { t } = useI18n();
const show = defineModel<boolean>("show", { required: true });
const props = defineProps<{
  focusPd?: boolean;
  attach_iface_name: string;
  origin_value: WanLink | undefined;
}>();

const emit = defineEmits(["refresh"]);
const interfaces = useIfaceNodeStore();
const wan = useWanLinkStore();
const isEditing = computed(() => props.origin_value !== undefined);
const PPP_IFACE_NAME_PATTERN = /^[A-Za-z0-9_-]{1,15}$/;

function currentLink() {
  return props.origin_value
    ? new WanLink(props.origin_value)
    : default_pppd_link(props.attach_iface_name);
}

// Some callers mount the modal already open, without an enter transition.
// Keep the original version while background polling refreshes the selected link.
let draft = currentLink();
const value = ref(pppd_form_from_link(draft));
const initial_snapshot = ref(JSON.stringify(value.value));
const isModified = computed(
  () => JSON.stringify(value.value) !== initial_snapshot.value,
);

watch(show, (open) => {
  if (!open) return;
  draft = currentLink();
  value.value = pppd_form_from_link(draft);
  initial_snapshot.value = JSON.stringify(value.value);
});

async function confirm_config() {
  if (isModified.value) {
    const error = pdConfigError(value.value.pd);
    if (error) {
      window.$message.error(t(error));
      return;
    }
    if (!value.value.iface_name || value.value.iface_name.trim() === "") {
      window.$message.error(t("pppoe.editor.iface_required"));
      return;
    }

    if (
      value.value.iface_name !== value.value.iface_name.trim() ||
      !PPP_IFACE_NAME_PATTERN.test(value.value.iface_name)
    ) {
      window.$message.error(t("pppoe.editor.iface_invalid_format"));
      return;
    }

    if (value.value.iface_name === value.value.attach_iface_name) {
      window.$message.error(t("pppoe.editor.iface_same_as_attach"));
      return;
    }

    if (
      !isEditing.value &&
      interfaces.net_devs.some((dev) => dev.name === value.value.iface_name)
    ) {
      window.$message.error(t("pppoe.editor.iface_conflict_existing"));
      return;
    }

    const link = new WanLink(draft);
    apply_pppd_form(link, value.value);
    if (link.is_new()) {
      await create_wan_link(link);
    } else {
      await update_wan_link(link);
      await wan.UPDATE_INFO();
    }
    show.value = false;
    emit("refresh");
  }
}
</script>
<template>
  <ConfigModal
    hide-switch
    v-model:show="show"
    :title="
      isEditing ? t('pppoe.editor.title') : t('pppoe.editor.create_title')
    "
    width="600px"
    max-height="calc(100dvh - 48px)"
  >
    <div
      style="
        max-height: calc(100dvh - 200px);
        overflow-y: auto;
        padding-inline: 2px 10px;
      "
    >
      <n-form style="flex: 1" ref="formRef" :model="value" :cols="4">
        <n-form-item :label="t('pppoe.editor.attach_iface')">
          <n-input :value="attach_iface_name" disabled />
        </n-form-item>

        <n-form-item :label="t('pppoe.editor.ppp_iface_name')">
          <n-input
            v-model:value="value.iface_name"
            clearable
            :disabled="isEditing"
          />
        </n-form-item>

        <n-form-item :label="t('pppoe.editor.username')">
          <n-input
            :type="frontEndStore.presentation_mode ? 'password' : 'text'"
            show-password-on="click"
            v-model:value="value.pppd_config.peer_id"
          />
        </n-form-item>

        <n-form-item :label="t('pppoe.editor.password')">
          <n-input
            :type="frontEndStore.presentation_mode ? 'password' : 'text'"
            show-password-on="click"
            v-model:value="value.pppd_config.password"
          />
        </n-form-item>

        <n-form-item>
          <template #label>
            <Notice>
              {{ t("pppoe.editor.ac_name") }}
              <template #msg> {{ t("pppoe.editor.ac_name_tip") }} </template>
            </Notice>
          </template>
          <n-input
            :type="frontEndStore.presentation_mode ? 'password' : 'text'"
            show-password-on="click"
            v-model:value="value.pppd_config.ac"
          />
        </n-form-item>

        <n-form-item :label="t('pppoe.editor.plugin')">
          <n-select
            v-model:value="value.pppd_config.plugin"
            :options="pluginOptions"
          />
        </n-form-item>
      </n-form>
      <WanIpSections
        :focus-pd="focusPd"
        v-model:ipv4="value.enable"
        v-model:default4="value.pppd_config.default_route"
        v-model:pd="value.pd"
        ppp
      />
    </div>
    <template #footer>
      <n-flex justify="space-between">
        <n-button @click="show = false">{{ t("common.cancel") }}</n-button>
        <n-button
          @click="confirm_config()"
          type="success"
          :disabled="!isModified"
        >
          {{ t("common.save") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
</template>
