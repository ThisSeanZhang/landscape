<script setup lang="ts">
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useContainerShellStore } from "@/stores/container/container_shell";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { useResizeObserver } from "@vueuse/core";
import { computed, nextTick, onBeforeUnmount, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const frontEndStore = useFrontEndStore();
const shellStore = useContainerShellStore();

const termHostRef = ref<HTMLDivElement | null>(null);
let term: Terminal | null = null;
let fitAddon: FitAddon | null = null;
let attachedId: string | null = null;

const shellOptions = [
  { label: "/bin/sh", value: "/bin/sh" },
  { label: "/bin/bash", value: "/bin/bash" },
  { label: "/bin/ash", value: "/bin/ash" },
];

const activeSession = computed(() => shellStore.activeSession);
const selectedShell = ref("/bin/sh");

watch(
  activeSession,
  (session) => {
    if (session) {
      selectedShell.value = session.shell;
    }
  },
  { immediate: true },
);

function mountTerminal(containerId: string) {
  unmountTerminal();
  const host = termHostRef.value;
  if (!host) return;

  term = new Terminal({
    cursorBlink: true,
    fontSize: 13,
    fontFamily: 'Menlo, Monaco, "Courier New", monospace',
    theme: {
      background: "#121417",
      foreground: "#e5e7eb",
    },
    allowProposedApi: true,
  });
  fitAddon = new FitAddon();
  term.loadAddon(fitAddon);
  term.open(host);
  fitAddon.fit();

  attachedId = containerId;
  shellStore.attachTerminal(containerId, term, fitAddon);
  term.focus();
}

function unmountTerminal() {
  if (term && attachedId) {
    shellStore.detachTerminal(attachedId, term);
  }
  term?.dispose();
  term = null;
  fitAddon = null;
  attachedId = null;
}

watch(
  [() => shellStore.modalOpen, () => shellStore.activeContainerId],
  async ([open, id]) => {
    if (open && id) {
      await nextTick();
      mountTerminal(id);
    } else {
      unmountTerminal();
    }
  },
);

useResizeObserver(termHostRef, () => {
  if (fitAddon && term && shellStore.modalOpen) {
    fitAddon.fit();
  }
});

onBeforeUnmount(() => {
  unmountTerminal();
});

function handleUpdateShow(val: boolean) {
  if (!val) {
    shellStore.closeModal();
  }
}

function handleReconnect() {
  const id = shellStore.activeContainerId;
  if (!id) return;
  shellStore.reconnectSession(id, selectedShell.value);
  term?.focus();
}

function handleClear() {
  const id = shellStore.activeContainerId;
  if (!id) return;
  shellStore.clearTerminal(id);
  term?.focus();
}

function handleDisconnect() {
  const id = shellStore.activeContainerId;
  if (!id) return;
  shellStore.closeSession(id);
}
</script>

<template>
  <n-modal
    :show="shellStore.modalOpen"
    preset="card"
    style="width: 880px; max-width: 96vw"
    :bordered="false"
    :close-on-esc="false"
    :title="
      t('container.shell.title', {
        name: frontEndStore.MASK_INFO(activeSession?.containerName ?? ''),
      })
    "
    @update:show="handleUpdateShow"
  >
    <template #header-extra>
      <n-flex
        v-if="activeSession"
        align="center"
        :size="10"
        style="margin-right: 12px"
      >
        <n-tag
          size="small"
          :bordered="false"
          :type="activeSession.connected ? 'success' : 'default'"
        >
          {{
            activeSession.connected
              ? t("container.shell.connected")
              : t("container.shell.disconnected")
          }}
        </n-tag>

        <n-tooltip trigger="hover">
          <template #trigger>
            <n-flex align="center" :size="6">
              <span style="font-size: 12px; opacity: 0.85">
                {{ t("container.shell.keep_alive") }}
              </span>
              <n-switch v-model:value="activeSession.keepAlive" size="small" />
            </n-flex>
          </template>
          {{ t("container.shell.keep_alive_hint") }}
        </n-tooltip>
      </n-flex>
    </template>

    <n-flex vertical :size="10">
      <n-flex align="center" justify="space-between" :size="8" wrap>
        <n-flex align="center" :size="8">
          <n-select
            v-model:value="selectedShell"
            size="small"
            filterable
            tag
            :options="shellOptions"
            style="width: 160px"
          />
          <n-button size="small" secondary @click="handleReconnect">
            {{ t("container.shell.reconnect") }}
          </n-button>
          <n-button size="small" quaternary @click="handleClear">
            {{ t("container.shell.clear") }}
          </n-button>
        </n-flex>
        <n-button
          size="small"
          type="error"
          quaternary
          @click="handleDisconnect"
        >
          {{ t("container.shell.disconnect") }}
        </n-button>
      </n-flex>

      <div ref="termHostRef" class="container-shell-host" />
    </n-flex>
  </n-modal>
</template>

<style scoped>
.container-shell-host {
  width: 100%;
  height: 60vh;
  min-height: 340px;
  padding: 6px;
  border-radius: 6px;
  background: #121417;
  box-sizing: border-box;
  overflow: hidden;
}
</style>
