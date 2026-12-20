<script setup lang="ts">
import { ref } from "vue";
import { useI18n } from "vue-i18n";
import { TrashIcon } from "@/icons";
import { wanLinkName, type WanLink } from "@/lib/network/wan/wan_link";
import WanImpact from "./WanImpact.vue";
const { link, orphan } = defineProps<{ link: WanLink; orphan?: boolean }>();
const emit = defineEmits<{ confirm: [link: WanLink] }>();
const { t } = useI18n();
const open = ref(false);
const blocked = ref(true);
function confirm() {
  if (blocked.value) return false;
  emit("confirm", link);
}
</script>
<template>
  <n-popconfirm
    v-model:show="open"
    :positive-button-props="{ disabled: blocked, type: 'error' }"
    @positive-click="confirm"
    @update:show="blocked = true"
  >
    <template #trigger>
      <n-button v-if="orphan" secondary type="error" size="tiny">
        <template #icon><n-icon :component="TrashIcon" /></template
        >{{ t("topology.physical.delete_orphan_link") }}
      </n-button>
      <n-button
        v-else
        quaternary
        circle
        size="small"
        type="error"
        :title="t('common.delete')"
        :aria-label="t('common.delete')"
      >
        <template #icon><n-icon :component="TrashIcon" /></template>
      </n-button>
    </template>
    <n-flex
      v-if="open"
      vertical
      style="width: min(330px, 65vw); max-height: 50dvh; overflow: auto"
    >
      {{
        t("interface.remove_wan", {
          name: wanLinkName(link),
        })
      }}
      <WanImpact :links="[link]" v-model:blocked="blocked" />
    </n-flex>
  </n-popconfirm>
</template>
