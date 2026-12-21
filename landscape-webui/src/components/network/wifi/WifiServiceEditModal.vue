<script setup lang="ts">
import { useServiceConfigEditor } from "@/composables/useServiceConfigEditor";
import { ref } from "vue";
import { useMessage } from "naive-ui";
import { useI18n } from "vue-i18n";
import ConfigModal from "@/components/common/ConfigModal.vue";
import { createWifiConfig } from "@/lib/network/wifi";
import { useWifiConfigStore } from "@/stores/network/status_wifi";
import {
  get_iface_wifi_config,
  create_wifi_config,
  update_wifi_config,
} from "@/api/network/services/wifi";
import { IfaceZoneType } from "@landscape-router/types/api/schemas";

const message = useMessage();
const { t } = useI18n();
const wifiConfigStore = useWifiConfigStore();
const show_model = defineModel<boolean>("show", { required: true });
const emit = defineEmits(["refresh"]);

const iface_info = defineProps<{
  iface_name: string;
  zone: IfaceZoneType;
}>();

const { load, save, ready } = useServiceConfigEditor(
  show_model,
  get_iface_wifi_config,
  create_wifi_config,
  update_wifi_config,
  "service.config_not_found",
);
const service_config = ref(createWifiConfig(iface_info.iface_name));

async function on_modal_enter() {
  try {
    const result = await load(iface_info.iface_name);
    if (!result) return;
    const { config } = result;
    service_config.value = createWifiConfig(iface_info.iface_name, config);
  } catch {
    message.error(t("config.load_failed"));
    show_model.value = false;
    return;
  }
}

async function save_config() {
  if (!(await save(service_config.value))) return;
  await wifiConfigStore.UPDATE_INFO();
  show_model.value = false;
}
</script>

<template>
  <ConfigModal
    v-model:show="show_model"
    v-model:enabled="service_config.enable"
    :title="t('wifi.title')"
    width="600px"
    @after-enter="on_modal_enter"
  >
    <n-form :model="service_config">
      <n-form-item :label="t('wifi.config')">
        <n-input
          v-model:value="service_config.config"
          type="textarea"
          rows="10"
          :placeholder="t('wifi.hostapd_config')"
        />
      </n-form-item>
    </n-form>

    <template #footer>
      <n-flex justify="end">
        <n-button round type="primary" :disabled="!ready" @click="save_config">
          {{ t("common.update") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
</template>
