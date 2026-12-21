<script setup lang="ts">
import { useWanLinkDraft } from "@/composables/useWanLinkDraft";
import { useMessage } from "naive-ui";
import { useI18n } from "vue-i18n";
import ConfigModal from "@/components/common/ConfigModal.vue";
import {
  create_wan_link,
  update_wan_link,
} from "@/api/network/services/wan_link";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { generateValidMAC, formatMacAddress } from "@/lib/util";
import { IfaceZoneType } from "@landscape-router/types/api/schemas";

const wanLinkStore = useWanLinkStore();
const message = useMessage();
const { t } = useI18n();

const show_model = defineModel<boolean>("show", { required: true });
const emit = defineEmits(["refresh"]);

const iface_info = defineProps<{
  iface_name: string;
  linkId?: string;
  mac: string | null;
  zone: IfaceZoneType;
}>();

const { link, ready } = useWanLinkDraft(iface_info, show_model, (draft) => {
  if (!draft.session.pd.mac || draft.session.pd.mac === "00:00:00:00:00:00")
    draft.session.pd.mac = iface_info.mac ?? generateValidMAC();
});

async function save_config() {
  if (!ready.value) return;
  if (
    link.value.session.pd.mac === "" ||
    link.value.session.pd.mac === undefined
  ) {
    message.warning(t("lan_ipv6.mac_required"));
  } else if (
    !Number.isInteger(link.value.session.pd.expected_pd_len) ||
    link.value.session.pd.expected_pd_len < 56 ||
    link.value.session.pd.expected_pd_len > 64
  ) {
    message.warning(t("lan_ipv6.expected_pd_len_invalid"));
  } else {
    if (link.value.is_new()) {
      await create_wan_link(link.value);
    } else {
      await update_wan_link(link.value);
    }
    await wanLinkStore.UPDATE_INFO();
    emit("refresh");
    show_model.value = false;
  }
}
</script>

<template>
  <ConfigModal
    v-model:show="show_model"
    v-model:enabled="link.session.pd.enable"
    :title="t('lan_ipv6.ipv6_pd_config')"
    width="600px"
    :switch-disabled="!ready"
  >
    <n-form :model="link.session.pd">
      <n-form-item :label="t('lan_ipv6.mac_hint')">
        <n-input
          :value="link.session.pd.mac"
          @update:value="
            (v: string) => (link.session.pd.mac = formatMacAddress(v))
          "
        ></n-input>
      </n-form-item>
      <n-form-item :label="t('lan_ipv6.expected_pd_len')">
        <n-input-number
          v-model:value="link.session.pd.expected_pd_len"
          style="flex: 1"
          :min="56"
          :max="64"
          :step="1"
          :precision="0"
        />
      </n-form-item>
      <n-form-item :label="t('lan_ipv6.default_router')">
        <n-flex align="center" :size="12">
          <n-switch v-model:value="link.session.pd.default_router" />
          <n-text depth="3">{{ t("lan_ipv6.default_router_desc") }}</n-text>
        </n-flex>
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
