<script setup lang="ts">
import { get_container_logs } from "@/api/container/native";
import { useTimeoutPoll } from "@vueuse/core";
import { CopyIcon, RefreshIcon } from "@/icons";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useMessage } from "naive-ui";
import { nextTick, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const props = defineProps<{
  containerId?: string;
  containerName?: string;
}>();

const show = defineModel<boolean>("show", { required: true });

const { t } = useI18n();
const message = useMessage();
const frontEndStore = useFrontEndStore();

const logs = ref("");
const loading = ref(false);
const autoRefresh = ref(true);
const tailBytes = ref<number>(256 * 1024);
const logContainerRef = ref<HTMLElement | null>(null);

const tailOptions = [
  { label: "64 KiB", value: 64 * 1024 },
  { label: "256 KiB", value: 256 * 1024 },
  { label: "512 KiB", value: 512 * 1024 },
  { label: "1 MiB", value: 1024 * 1024 },
  { label: "2 MiB", value: 2 * 1024 * 1024 },
];

async function fetchLogs(silent = false) {
  if (!props.containerId) return;
  if (!silent) loading.value = true;
  try {
    const resp = await get_container_logs(props.containerId, tailBytes.value);
    logs.value = resp.logs ?? "";
    await nextTick();
    if (logContainerRef.value) {
      logContainerRef.value.scrollTop = logContainerRef.value.scrollHeight;
    }
  } finally {
    if (!silent) loading.value = false;
  }
}

const poll = useTimeoutPoll(() => fetchLogs(true).catch(() => {}), 3000, {
  immediate: false,
});

watch(
  [show, () => props.containerId],
  ([visible, id]) => {
    if (visible && id) {
      logs.value = "";
      void fetchLogs();
      if (autoRefresh.value) {
        poll.resume();
      }
    } else {
      poll.pause();
    }
  },
  { immediate: true },
);

watch(autoRefresh, (enabled) => {
  if (show.value && enabled) {
    poll.resume();
  } else {
    poll.pause();
  }
});

watch(tailBytes, () => {
  if (show.value) {
    void fetchLogs();
  }
});

async function copyLogs() {
  if (!logs.value) return;
  try {
    await navigator.clipboard.writeText(logs.value);
    message.success(t("container.logs.copied"));
  } catch (e) {
    console.error("Failed to copy logs", e);
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    style="width: 900px; max-width: 95vw"
    :title="
      t('container.logs.title', {
        name: frontEndStore.MASK_INFO(containerName || containerId || ''),
      })
    "
    :bordered="false"
  >
    <template #header-extra>
      <n-flex align="center" :size="10">
        <n-select
          v-model:value="tailBytes"
          :options="tailOptions"
          size="small"
          style="width: 110px"
        />
        <n-flex align="center" :size="6">
          <n-text depth="3" style="font-size: 12px">
            {{ t("container.logs.auto_refresh") }}
          </n-text>
          <n-switch v-model:value="autoRefresh" size="small" />
        </n-flex>
        <n-button
          size="small"
          secondary
          :loading="loading"
          @click="fetchLogs()"
        >
          <template #icon><n-icon :component="RefreshIcon" /></template>
          {{ t("container.actions.refresh") }}
        </n-button>
        <n-button size="small" secondary :disabled="!logs" @click="copyLogs">
          <template #icon><n-icon :component="CopyIcon" /></template>
          {{ t("container.actions.copy_logs") }}
        </n-button>
      </n-flex>
    </template>

    <div ref="logContainerRef" class="log-viewer">
      <pre v-if="logs" class="log-content">{{ logs }}</pre>
      <n-empty v-else :description="t('container.logs.empty')" />
    </div>
  </n-modal>
</template>

<style scoped>
.log-viewer {
  height: 60vh;
  overflow: auto;
  background-color: #101418;
  color: #e6edf3;
  border-radius: 6px;
  padding: 12px;
  display: flex;
  flex-direction: column;
}

.log-content {
  margin: 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>
