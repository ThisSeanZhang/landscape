<script setup lang="ts">
import { ifaces } from "@/api/network/iface";
import {
  create_wan_link,
  update_wan_link,
} from "@/api/network/services/wan_link";
import {
  apply_pppd_form,
  pdConfigError,
  default_pppd_link,
  PppdLinkForm,
  pppd_form_from_link,
  WanLink,
} from "@/lib/network/wan/wan_link";
import { computed, ref } from "vue";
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
  attach_iface_name: string;
  origin_value: WanLink | undefined;
}>();

const emit = defineEmits(["refresh"]);
const value = ref<PppdLinkForm>(
  pppd_form_from_link(default_pppd_link(props.attach_iface_name)),
);
const isEditing = computed(() => props.origin_value !== undefined);
const existingIfaceNames = ref<string[]>([]);
const PPP_IFACE_NAME_PATTERN = /^[A-Za-z0-9_-]{1,15}$/;
const initial_snapshot = ref("");

const isModified = computed(
  () =>
    initial_snapshot.value !== "" &&
    JSON.stringify(value.value) !== initial_snapshot.value,
);

async function init_conf_value() {
  const iface_infos = await ifaces();
  existingIfaceNames.value = [
    ...iface_infos.managed.map((iface) => iface.config.name),
    ...iface_infos.unmanaged.map((iface) => iface.status.iface_name),
  ];
  value.value = pppd_form_from_link(
    props.origin_value ?? default_pppd_link(props.attach_iface_name),
  );
  initial_snapshot.value = JSON.stringify(value.value);
}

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

    const hasIfaceConflict = existingIfaceNames.value.includes(
      value.value.iface_name,
    );
    if (
      hasIfaceConflict &&
      value.value.iface_name !== props.origin_value?.ppp_iface_name
    ) {
      window.$message.error(t("pppoe.editor.iface_conflict_existing"));
      return;
    }

    const link = props.origin_value
      ? new WanLink(props.origin_value)
      : default_pppd_link(value.value.attach_iface_name);
    apply_pppd_form(link, value.value);
    if (link.is_new()) {
      await create_wan_link(link);
    } else {
      await update_wan_link(link);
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
    @after-leave="initial_snapshot = ''"
    @after-enter="init_conf_value"
  >
    <n-spin :show="!initial_snapshot">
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
          v-model:ipv4="value.enable"
          v-model:default4="value.pppd_config.default_route"
          v-model:pd="value.pd"
          ppp
        />
      </div>
    </n-spin>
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
