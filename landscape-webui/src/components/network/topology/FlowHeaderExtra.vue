<script setup lang="ts">
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { EyeIcon, EyeOffIcon, FitIcon, LockIcon, UnlockIcon } from "@/icons";
import { useI18n } from "vue-i18n";

const emit = defineEmits(["fit-view"]);

const { t } = useI18n();
const ifaceNodeStore = useIfaceNodeStore();

function toggle_down_devices() {
  ifaceNodeStore.HIDE_DOWN(!ifaceNodeStore.hide_down_dev);
}
</script>

<template>
  <n-float-button-group
    shape="square"
    :left="20"
    :top="20"
    class="topology-tools"
    position="absolute"
    style="z-index: 6"
  >
    <n-float-button
      data-testid="topology-fit-view"
      :aria-label="t('topology.fit_view')"
      :title="t('topology.fit_view')"
      @click="emit('fit-view')"
    >
      <n-icon><FitIcon /></n-icon>
    </n-float-button>
    <n-float-button
      data-testid="topology-toggle-down"
      @click="toggle_down_devices"
    >
      <n-icon>
        <EyeIcon v-if="ifaceNodeStore.hide_down_dev" />
        <EyeOffIcon v-else />
      </n-icon>
    </n-float-button>
    <n-float-button
      data-testid="topology-toggle-lock"
      @click="ifaceNodeStore.TOGGLE_VIEW_LOCK"
    >
      <n-icon>
        <LockIcon v-if="ifaceNodeStore.view_locked" />
        <UnlockIcon v-else />
      </n-icon>
    </n-float-button>
  </n-float-button-group>
</template>

<style scoped>
@media (max-width: 768px) {
  .topology-tools {
    flex-direction: row;
  }
  .topology-tools :deep(.n-float-button:not(:last-child)) {
    border-bottom: 0;
    border-inline-end: 1px solid var(--n-button-border-color);
  }
}
</style>
