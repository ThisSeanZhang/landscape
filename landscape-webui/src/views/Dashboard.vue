<script setup lang="ts">
import { nextTick, computed, onBeforeUnmount, ref, watch } from "vue";
import { useElementSize, useEventListener } from "@vueuse/core";
import { onBeforeRouteLeave } from "vue-router";
import { useI18n } from "vue-i18n";
import { useMessage, useThemeVars } from "naive-ui";
import { AddIcon, RestartIcon } from "@/icons";
import { useDashboardStore } from "@/stores/app/dashboard";
import DashboardGrid from "@/components/dashboard/DashboardGrid.vue";
import MobileOverview from "@/components/dashboard/MobileOverview.vue";
import WidgetDrawer from "@/components/dashboard/WidgetDrawer.vue";

const { t } = useI18n();
const theme = useThemeVars();
const message = useMessage();
const dashboard = useDashboardStore();
const root = ref<HTMLElement>();
const grid = ref<InstanceType<typeof DashboardGrid>>();
const drawer = ref<InstanceType<typeof WidgetDrawer>>();
const toolbar = ref<HTMLElement>();
const { height: toolbarHeight } = useElementSize(toolbar, undefined, {
  box: "border-box",
});
const { width } = useElementSize(root);
const { height } = useElementSize(
  computed(() => root.value?.closest<HTMLElement>(".main-body")),
);
const columns = computed(() =>
  width.value >= 1200 ? 12 : width.value >= 750 ? 6 : 4,
);
// Fit four overview rows and ten map rows into the available desktop height.
const rowHeight = computed(() => {
  if (dashboard.columns !== 12) return 76.5;
  const gap = 12;
  // Editing exposes the lower half-gutter for resize handles.
  const available = dashboard.editing
    ? height.value - toolbarHeight.value - gap / 2
    : height.value + gap;
  return Math.max(45, Math.min(82, available / 14));
});
watch(
  [columns, () => dashboard.editing, () => width.value > 0],
  () => {
    if (width.value && !dashboard.editing) dashboard.open(columns.value);
  },
  { immediate: true },
);

function save() {
  try {
    dashboard.finish(true);
  } catch {
    message.error(t("dashboard.saveFailed"));
  }
}
onBeforeRouteLeave(
  () => !dashboard.dirty || window.confirm(t("dashboard.leave")),
);
useEventListener(window, "beforeunload", (event) => {
  if (dashboard.dirty) {
    event.preventDefault();
    event.returnValue = true;
  }
});
const menu = ref<{ x: number; y: number }>();
let press: ReturnType<typeof setTimeout> | undefined;
function clearPress() {
  clearTimeout(press);
  press = undefined;
}
function canEdit(event: MouseEvent) {
  return (
    !dashboard.editing &&
    event.target instanceof Element &&
    !event.target.closest(
      'button,a,input,select,textarea,[role="button"],.vue-flow,.n-dropdown-menu',
    ) &&
    !window.getSelection()?.toString()
  );
}
function context(event: MouseEvent) {
  if (press !== undefined) {
    event.preventDefault();
    return;
  }
  if (!canEdit(event)) return;
  event.preventDefault();
  menu.value = { x: event.clientX, y: event.clientY };
}
function longPress(event: PointerEvent) {
  clearPress();
  if (event.pointerType !== "touch" || !event.isPrimary || !canEdit(event))
    return;
  press = setTimeout(() => {
    menu.value = undefined;
    dashboard.edit();
  }, 550);
}
onBeforeUnmount(() => {
  clearPress();
  dashboard.finish();
});
</script>

<template>
  <div
    ref="root"
    class="page-stack dashboard"
    @contextmenu="context"
    @pointerdown="longPress"
    @pointermove="clearPress"
    @pointerup="clearPress"
    @pointercancel="clearPress"
  >
    <div v-if="dashboard.editing" ref="toolbar" class="toolbar">
      <n-button type="primary" secondary size="small" @click="drawer?.open()">
        <template #icon><n-icon :component="AddIcon" /></template>
        {{ t("dashboard.add") }}
      </n-button>
      <n-button
        v-for="act in ['undo', 'redo'] as const"
        :key="act"
        size="small"
        quaternary
        :title="t('dashboard.' + act)"
        :aria-label="t('dashboard.' + act)"
        :disabled="act === 'undo' ? !dashboard.cursor : !dashboard.canRedo"
        @click="dashboard[act]()"
      >
        <template #icon
          ><n-icon
            :component="RestartIcon"
            :style="{ transform: act === 'redo' ? 'scaleX(-1)' : 'none' }"
        /></template>
      </n-button>
      <n-text v-if="width > 940" depth="3" class="hint">{{
        t("dashboard.editHint")
      }}</n-text>
      <div class="actions">
        <n-button
          size="small"
          quaternary
          :aria-label="t('dashboard.reset')"
          @click="dashboard.change(null)"
        >
          {{ t(width < 600 ? "dashboard.resetShort" : "dashboard.reset") }}
        </n-button>
        <n-button size="small" @click="dashboard.finish()">{{
          t("common.cancel")
        }}</n-button>
        <n-button size="small" type="primary" @click="save">{{
          t("common.save")
        }}</n-button>
      </div>
    </div>
    <template v-if="width">
      <MobileOverview
        v-if="
          dashboard.columns === 4 &&
          dashboard.layout === null &&
          !dashboard.editing
        "
      />
      <div v-else class="grid-frame" :class="{ active: dashboard.editing }">
        <DashboardGrid
          ref="grid"
          :key="dashboard.columns"
          :row-height="rowHeight"
          @settings="(item) => drawer?.open(item)"
        />
      </div>
      <n-empty
        v-if="!dashboard.items.length"
        class="empty"
        :description="t('dashboard.empty')"
      >
        <template #extra
          ><n-button
            @click="
              dashboard.edit();
              drawer?.open();
            "
            >{{ t("dashboard.add") }}</n-button
          ></template
        >
      </n-empty>
    </template>
    <WidgetDrawer
      ref="drawer"
      @added="(id) => nextTick(() => grid?.reveal(id))"
      @update="(item) => grid?.update(item)"
    />
    <n-dropdown
      v-if="menu"
      trigger="manual"
      :show="!!menu"
      :x="menu?.x"
      :y="menu?.y"
      :options="[{ key: 'edit', label: t('dashboard.edit') }]"
      :on-clickoutside="() => (menu = undefined)"
      @select="
        menu = undefined;
        dashboard.edit();
      "
    />
  </div>
</template>

<style scoped>
.dashboard {
  container-type: inline-size;
  position: relative;
  align-self: flex-start;
  min-height: 100%;
}
.grid-frame {
  flex: none;
  display: flow-root;
  overflow: clip;
}
.grid-frame.active {
  overflow: visible;
}
.toolbar,
.actions {
  display: flex;
  align-items: center;
  gap: 6px;
}
.toolbar {
  position: sticky;
  top: 0;
  z-index: 110;
  flex: none;
  flex-wrap: wrap;
  padding: 6px;
  border: 1px solid v-bind("theme.dividerColor");
  background: v-bind("theme.cardColor");
  border-radius: 6px;
}
.actions {
  margin-inline-start: auto;
}
.hint {
  font-size: 13px;
  margin-inline-start: 12px;
}
.empty {
  position: absolute;
  top: 40%;
  align-self: center;
}
@container (max-width:500px) {
  .toolbar,
  .actions {
    gap: 2px;
  }
  .toolbar :deep(.n-button) {
    padding: 0 6px;
  }
}
</style>
