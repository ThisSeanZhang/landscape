<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { type InputInst, useMessage } from "naive-ui";
import {
  getWanLink,
  updateWanLink,
} from "@landscape-router/types/api/wan-link/wan-link";
import ConfigModal from "@/components/common/ConfigModal.vue";
import { EditIcon } from "@/icons";
import type { WanLink } from "@/lib/network/wan/wan_link";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { useIfaceNodeStore } from "@/stores/network/iface_node";

const props = defineProps<{ link: WanLink }>();
const { t } = useI18n();
const message = useMessage();
const links = useWanLinkStore();
const ifaces = useIfaceNodeStore();
const show = ref(false);
const saving = ref(false);
const input = ref<InputInst>();
const name = ref("");
const original = ref("");
const version = ref<number>();
const unchanged = computed(() => name.value.trim() === original.value);

function open() {
  original.value = name.value = props.link.name;
  version.value = props.link.update_at;
  show.value = true;
}

async function save() {
  if (saving.value || unchanged.value) return;
  const id = props.link.id;
  const nextName = name.value.trim();
  saving.value = true;
  try {
    // PUT replaces the full config. Preserve optional fields exactly as stored,
    // without applying the defaults used by the access and IP form.
    const current = await getWanLink(id);
    if (
      current.id !== id ||
      version.value === undefined ||
      current.update_at !== version.value
    ) {
      message.error(t("config.conflict"));
      await links.UPDATE_INFO();
      return;
    }
    await updateWanLink(id, {
      ...current,
      id,
      update_at: version.value,
      name: nextName,
    });
    show.value = false;
    message.success(t("config.save_success"));
    await Promise.all([links.UPDATE_INFO(), ifaces.UPDATE_INFO()]);
  } catch {
    // The API interceptor reports errors. Keep the draft open on write failures.
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <n-button
    size="small"
    quaternary
    circle
    :aria-label="t('interface.rename_link')"
    :title="t('interface.rename_link')"
    @click="open"
  >
    <template #icon><n-icon :component="EditIcon" /></template>
  </n-button>
  <ConfigModal
    v-model:show="show"
    :title="t('interface.rename_link')"
    :width="380"
    hide-switch
    @after-enter="input?.focus()"
    :closable="!saving"
    :mask-closable="!saving"
    :close-on-esc="!saving"
  >
    <form @submit.prevent="save">
      <label>
        {{ t("interface.link_name") }}
        <n-input
          ref="input"
          v-model:value="name"
          :input-props="{ 'aria-label': t('interface.link_name') }"
          :placeholder="link.ppp_iface_name || link.attach_iface_name"
          :disabled="saving"
          clearable
        />
      </label>
    </form>
    <template #footer>
      <n-flex justify="end">
        <n-button :disabled="saving" @click="show = false">{{
          t("common.cancel")
        }}</n-button>
        <n-button
          type="primary"
          :loading="saving"
          :disabled="unchanged"
          @click="save"
          >{{ t("common.save") }}</n-button
        >
      </n-flex>
    </template>
  </ConfigModal>
</template>
