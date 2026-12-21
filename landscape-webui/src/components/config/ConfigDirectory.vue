<script setup lang="ts">
import { computed, onMounted, ref, useTemplateRef, watch } from "vue";
import { useEventListener, useResizeObserver } from "@vueuse/core";
import { useRoute } from "vue-router";
import { useThemeVars } from "naive-ui";
import { useI18n } from "vue-i18n";
import { useCapabilityStore } from "@/stores/system/capability";

const { t } = useI18n();
const theme = useThemeVars();
const capabilities = useCapabilityStore();
const directory = useTemplateRef("directory");
const scroller = computed(() =>
  directory.value?.closest<HTMLElement>(".main-body"),
);

const sections = computed(() => [
  { id: "ui-config", title: t("config.ui_title") },
  { id: "dns-config", title: t("config.dns_title") },
  { id: "doh-config", title: t("config.doh_title") },
  { id: "time-config", title: t("config.time_title") },
  { id: "lan-hostname-config", title: t("config.lan_hostname_title") },
  { id: "connect-metric-config", title: t("config.connect_metric_title") },
  { id: "dns-metric-config", title: t("config.dns_metric_title") },
  ...(capabilities.HAS("mem_track")
    ? [{ id: "self-monitor-config", title: t("config.self_monitor_title") }]
    : []),
  { id: "password-config", title: t("config.password_title") },
  { id: "backup-config", title: t("config.backup_title") },
]);

const current = ref("ui-config");
// Several links can reach the same scroll limit on tall screens. Keep the
// selected link active until the reader actually scrolls away.
let selection: { top: number; width: number; height: number } | undefined;

function selectSection(id: string) {
  const el = scroller.value;
  const target = document.getElementById(id);
  if (!el || !target || !sections.value.some((section) => section.id === id))
    return;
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
    current.value = "backup-config";
    return;
  }

  const nav = directory.value;
  if (!nav || !nav.offsetHeight) return;
  const top = nav.getBoundingClientRect().top + 1;
  let active = "ui-config";
  for (const { id } of sections.value) {
    const card = document.getElementById(id);
    if (card && card.getBoundingClientRect().top <= top) active = id;
  }
  current.value = active;
}

useEventListener(scroller, "scroll", syncSection);
useResizeObserver([scroller, directory], syncSection);
const route = useRoute();
onMounted(() => selectSection(route.hash.slice(1)));
watch(
  () => route.hash,
  (hash) => selectSection(hash.slice(1) || "ui-config"),
  { flush: "post" },
);
</script>

<template>
  <nav ref="directory" :aria-label="t('config.directory')">
    <n-card
      :title="t('config.directory')"
      size="small"
      :segmented="{ content: true }"
      class="anchor-card"
    >
      <RouterLink
        v-for="{ id, title } in sections"
        :key="id"
        :to="{ query: route.query, hash: '#' + id }"
        :aria-current="current === id ? 'location' : undefined"
        @click.exact="selectSection(id)"
        >{{ title }}</RouterLink
      >
    </n-card>
  </nav>
</template>

<style scoped>
.anchor-card {
  box-shadow: 0 4px 16px rgba(0, 0, 0, 0.15);
  border-radius: 8px;
}

a {
  display: block;
  line-height: 1.5;
  color: v-bind("theme.textColor2");
  text-decoration: none;
  overflow-wrap: anywhere;
}

a + a {
  margin-top: 0.5em;
}

a:hover,
a[aria-current] {
  color: v-bind("theme.primaryColor");
}

a[aria-current] {
  position: relative;
}

a[aria-current]::before {
  content: "";
  position: absolute;
  inset: 0 auto 0 -16px;
  width: 3px;
  background: currentColor;
}
</style>
