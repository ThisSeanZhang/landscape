<script setup lang="ts">
import { ref } from "vue";
import { useMediaQuery } from "@vueuse/core";
import { useI18n } from "vue-i18n";
import { HelpIcon } from "@/icons";

defineProps<{ label: string; hint: string; iconOnly?: boolean }>();
const { t } = useI18n();
const canHover = useMediaQuery("(hover: hover)");
const open = ref(false);
</script>

<template>
  <span class="field-label">
    <template v-if="!iconOnly">{{ label }}</template>
    <n-tooltip
      v-model:show="open"
      :trigger="canHover ? 'hover' : 'click'"
      style="
        max-width: min(308px, 62vw);
        box-sizing: border-box;
        white-space: pre-line;
      "
    >
      <template #trigger>
        <button
          type="button"
          :aria-label="t('lan.field_help', { label })"
          :aria-description="hint"
          @focus="open = canHover"
          @blur="open = false"
          @keydown.esc.stop="open = false"
        >
          <HelpIcon />
        </button>
      </template>
      {{ hint }}
    </n-tooltip>
  </span>
</template>

<style scoped>
.field-label {
  display: inline-flex;
  align-items: center;
  gap: 1px;
}
button {
  display: grid;
  place-items: center;
  background: none;
  border: none;
  border-radius: 4px;
  padding: 0;
  width: 24px;
  height: 24px;
  font-size: 15px;
  color: var(--hint, currentColor);
  cursor: help;
}
button:hover,
button:focus-visible {
  color: inherit;
}
</style>
