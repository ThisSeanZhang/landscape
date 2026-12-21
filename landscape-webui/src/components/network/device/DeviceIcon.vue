<script setup lang="ts">
import type { EnrolledDeviceIcon } from "@landscape-router/types/api/schemas";
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { presetIcon } from "./deviceIcons";

const props = defineProps<{
  icon?: EnrolledDeviceIcon;
  size: number;
  color?: string;
  editing?: boolean;
  showTitle?: boolean;
}>();
const frontEndStore = useFrontEndStore();
const { t } = useI18n();
const displayIcon = computed(() =>
  frontEndStore.presentation_mode && !props.editing ? undefined : props.icon,
);
const title = computed(() => {
  if (!props.showTitle) return undefined;
  return displayIcon.value?.t === "uploaded"
    ? t("device.uploaded_icon")
    : t(`device.icons.${displayIcon.value?.name ?? "generic"}`);
});
</script>

<template>
  <n-icon :size="size" :color="color" :title="title">
    <img
      v-if="displayIcon?.t === 'uploaded'"
      alt=""
      :src="'data:image/png;base64,' + displayIcon.png_base64"
      :width="size"
      :height="size"
      style="display: block; object-fit: contain"
    />
    <component v-else :is="presetIcon(displayIcon?.name)" />
  </n-icon>
</template>
