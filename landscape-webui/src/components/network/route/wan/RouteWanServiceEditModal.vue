<script setup lang="ts">
import { useServiceConfigEditor } from "@/composables/useServiceConfigEditor";
import { computed, ref } from "vue";
import { useMessage } from "naive-ui";
import { useI18n } from "vue-i18n";

import ConfigModal from "@/components/common/ConfigModal.vue";
import { IfaceZoneType } from "@landscape-router/types/api/schemas";
import type { RouteWanServiceConfig } from "@landscape-router/types/api/schemas";
import { useRouteWanConfigStore } from "@/stores/network/status_route_wan";
import {
  get_route_wan_config,
  create_route_wans_config,
  update_route_wans_config,
} from "@/api/network/route/wan";

const message = useMessage();
const { t } = useI18n();
let routeWanConfigStore = useRouteWanConfigStore();
const show_model = defineModel<boolean>("show", { required: true });
const emit = defineEmits(["refresh"]);

const iface_info = defineProps<{
  iface_name: string;
  zone: IfaceZoneType;
}>();

const { load, save, ready } = useServiceConfigEditor(
  show_model,
  get_route_wan_config,
  create_route_wans_config,
  update_route_wans_config,
  "service.config_not_found",
);
const service_config = ref<RouteWanServiceConfig | null>(null);

const service_enabled = computed({
  get() {
    return service_config.value?.enable ?? false;
  },
  set(value: boolean) {
    if (service_config.value) {
      service_config.value.enable = value;
    }
  },
});

async function on_modal_enter() {
  try {
    const result = await load(iface_info.iface_name);
    if (!result) return;
    const { config } = result;
    service_config.value = config ?? {
      iface_name: iface_info.iface_name,
      enable: true,
    };
  } catch {
    message.error(t("config.load_failed"));
    show_model.value = false;
    return;
  }
}

async function save_config() {
  if (service_config.value != null) {
    if (!(await save(service_config.value))) return;
    await routeWanConfigStore.UPDATE_INFO();
    show_model.value = false;
  }
}
</script>

<template>
  <ConfigModal
    v-model:show="show_model"
    v-model:enabled="service_enabled"
    :title="t('network.route_wan.title')"
    :switch-disabled="service_config === null"
    width="600px"
    @after-enter="on_modal_enter"
  >
    <template #footer>
      <n-flex justify="end">
        <n-button round type="primary" :disabled="!ready" @click="save_config">
          {{ t("common.update") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
</template>
