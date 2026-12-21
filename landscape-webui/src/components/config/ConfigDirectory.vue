<script setup lang="ts">
import { computed, onMounted, ref, useTemplateRef, watch } from "vue";
import { useEventListener, useResizeObserver } from "@vueuse/core";
import { useThemeVars } from "naive-ui";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const theme = useThemeVars();
const props = defineProps<{ sections: string[]; target: string }>();
const emit = defineEmits<{ select: [] }>();
const directory = useTemplateRef("directory");
const scroller = computed(() =>
  directory.value?.closest<HTMLElement>(".settings-scroll"),
);

const current = ref(props.sections[0]);
function card(id: string) {
  return document.getElementById(id + "-config");
}

// Several cards can reach the same scroll limit on tall screens. Keep the
// selected item active until the reader actually scrolls away.
let selection: { top: number; width: number; height: number } | undefined;

function selectSection(id: string) {
  const el = scroller.value;
  const target = card(id);
  if (!el || !target || !props.sections.includes(id)) return;
  target.scrollIntoView();
  current.value = id;
  selection = {
    top: el.scrollTop,
    width: el.clientWidth,
    height: el.clientHeight,
  };
}

function syncSection() {
  const el = scroller.value;
  if (!el) return;
  if (selection) {
    // Docking the terminal can change the scroll offset before the resize event.
    if (
      selection.width !== el.clientWidth ||
      selection.height !== el.clientHeight
    ) {
      selectSection(current.value);
      return;
    }
    if (el.scrollTop === selection.top) return;
    selection = undefined;
  }
  if (
    el.scrollTop > 0 &&
    el.scrollHeight - el.clientHeight - el.scrollTop <= 1
  ) {
    current.value = props.sections[props.sections.length - 1];
    return;
  }

  const top = el.getBoundingClientRect().top + 1;
  let active = props.sections[0];
  for (const id of props.sections) {
    const element = card(id);
    if (element && element.getBoundingClientRect().top <= top) active = id;
  }
  current.value = active;
}

useEventListener(scroller, "scroll", syncSection);
useResizeObserver([scroller, directory], syncSection);
onMounted(() => selectSection(props.target));
watch(() => props.target, selectSection, { flush: "post" });
</script>

<template>
  <nav ref="directory" :aria-label="t('config.directory')">
    <n-card
      :title="t('config.directory')"
      size="small"
      :segmented="{ content: true }"
      class="anchor-card"
    >
      <button
        v-for="id in sections"
        :key="id"
        type="button"
        :aria-current="current === id ? 'location' : undefined"
        :aria-controls="id + '-config'"
        @click="
          emit('select');
          selectSection(id);
        "
      >
        {{ t("config." + id.replace("-", "_") + "_title") }}
      </button>
    </n-card>
  </nav>
</template>

<style scoped>
.anchor-card {
  box-shadow: 0 4px 16px rgba(0, 0, 0, 0.15);
  border-radius: 8px;
}

button {
  background: none;
  border: 0;
  padding: 4px 0;
  width: 100%;
  font: inherit;
  cursor: pointer;
  text-align: start;
  display: block;
  line-height: 1.5;
  color: v-bind("theme.textColor2");
  overflow-wrap: anywhere;
}

button:hover,
button[aria-current] {
  color: v-bind("theme.primaryColor");
}

button[aria-current] {
  position: relative;
}

button[aria-current]::before {
  content: "";
  position: absolute;
  inset: 0 auto 0 -16px;
  width: 3px;
  background: currentColor;
}
</style>
