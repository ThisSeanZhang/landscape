<script setup lang="ts">
import { useWanLinkDraft } from "@/composables/useWanLinkDraft";
import { useI18n } from "vue-i18n";
import ConfigModal from "@/components/common/ConfigModal.vue";
import {
  create_wan_link,
  update_wan_link,
} from "@/api/network/services/wan_link";
import { useWanLinkStore } from "@/stores/network/wan_link";

const wanLinkStore = useWanLinkStore();
const { t } = useI18n();
const show_model = defineModel<boolean>("show", { required: true });
const emit = defineEmits(["refresh"]);

const iface_info = defineProps<{
  iface_name: string;
  linkId?: string;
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
    v-model:enabled="link.mss.enable"
    :title="t('network.mss_clamp.title')"
    width="600px"
    :switch-disabled="!ready"
  >
    <n-form :model="link.mss">
      <n-form-item :label="t('network.mss_clamp.clamp_value')">
        <n-input-number
          v-model:value="link.mss.clamp_size"
          :show-button="false"
          style="flex: 1"
          min="0"
          max="65535"
          placeholder=""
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
