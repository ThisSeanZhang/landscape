<script setup lang="ts">
import type { EnrolledDeviceIcon } from "@landscape-router/types/api/schemas";
import { presetIcon } from "./deviceIcons";

defineProps<{ icon?: EnrolledDeviceIcon; size: number; color?: string }>();
</script>

<template>
  <n-icon :size="size" :color="color">
    <img
      v-if="icon?.t === 'uploaded'"
      alt=""
      :src="'data:image/png;base64,' + icon.png_base64"
      :width="size"
      :height="size"
      style="display: block; object-fit: contain"
    />
    <component v-else :is="presetIcon(icon?.name)" />
  </n-icon>
</template>
