<script setup lang="ts">
import { useWanLinkDraft } from "@/composables/useWanLinkDraft";
import ConfigModal from "@/components/common/ConfigModal.vue";
import {
  create_wan_link,
  update_wan_link,
} from "@/api/network/services/wan_link";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { IfaceZoneType } from "@landscape-router/types/api/schemas";
import { useI18n } from "vue-i18n";

const wanLinkStore = useWanLinkStore();
const { t } = useI18n();
const show_model = defineModel<boolean>("show", { required: true });
const emit = defineEmits(["refresh"]);

const iface_info = defineProps<{
  iface_name: string;
  linkId?: string;
  zone: IfaceZoneType;
}>();

const { link, ready } = useWanLinkDraft(iface_info, show_model);

async function save_config() {
  if (!ready.value) return;
  if (link.value.is_new()) {
    await create_wan_link(link.value);
  } else {
    await update_wan_link(link.value);
  }
  await wanLinkStore.UPDATE_INFO();
  emit("refresh");
  show_model.value = false;
}
</script>

<template>
  <ConfigModal
    v-model:show="show_model"
    v-model:enabled="link.firewall.enable"
    :title="t('firewall.service_edit.title')"
    width="600px"
    :switch-disabled="!ready"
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
