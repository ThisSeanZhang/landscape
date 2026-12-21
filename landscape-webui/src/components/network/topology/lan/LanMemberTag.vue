<script setup lang="ts">
import { useI18n } from "vue-i18n";

defineProps<{ tagged: boolean; size: "tiny" | "small" }>();
const { t } = useI18n();
</script>

<template>
  <n-tooltip style="max-width: min(308px, 62vw); box-sizing: border-box">
    <template #trigger>
      <n-tag :size="size">{{
        t(tagged ? "lan.tagged_short" : "lan.native_short")
      }}</n-tag>
    </template>
    {{ t(tagged ? "lan.tagged_hint" : "lan.native_hint") }}
  </n-tooltip>
</template>
