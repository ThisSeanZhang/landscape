<script setup lang="ts">
import { onMounted, onBeforeUnmount, ref, watch } from "vue";
import { GridStack } from "gridstack";
import "gridstack/dist/gridstack.min.css";
import { useThemeVars } from "naive-ui";
import { useI18n } from "vue-i18n";
import { SettingsIcon, CloseIcon } from "@/icons";
import { useDashboardStore } from "@/stores/app/dashboard";
import { definition, limits, type Widget } from "./layout";
import WidgetContent from "./WidgetContent.vue";

const props = defineProps<{ rowHeight: number }>();
const emit = defineEmits<{ settings: [item: Widget] }>();
const dashboard = useDashboardStore();
const theme = useThemeVars();
const { t } = useI18n();
const root = ref<HTMLElement>();
const ready = ref(false);
let grid: GridStack;
let syncing = false;

function title(item: Widget) {
  const key = definition(item.type)?.title;
  return key ? t(key) : item.type;
}

function snapshot() {
  return dashboard.items.map((item) => {
    const node = grid.engine.nodes.find((n) => n.id === item.id);
    if (!node) return item;
    return { ...item, x: node.x!, y: node.y!, w: node.w!, h: node.h! };
  });
}

// Vue owns the elements. Reconcile the engine after undo, reset or a catalog change.
function sync() {
  if (!grid) return;
  const positions = new Map(grid.engine.nodes.map((n) => [n.id, n]));
  if (
    positions.size === dashboard.items.length &&
    dashboard.items.every(({ id, x, y, w, h }) => {
      const node = positions.get(id);
      return (
        node && node.x === x && node.y === y && node.w === w && node.h === h
      );
    })
  )
    return;
  syncing = true;
  grid.batchUpdate();
  grid.removeAll(false, false);
  // GridStack sorts the DOM spatially, independently of the Vue list order.
  const elements = new Map(
    grid.getGridItems().map((el) => [el.dataset.widgetId, el]),
  );
  dashboard.items.forEach((item) => {
    const { id, x, y, w, h } = item;
    grid.makeWidget(elements.get(id)!, {
      id,
      x,
      y,
      w,
      h,
      ...limits(item.type, dashboard.columns),
    });
  });
  grid.batchUpdate(false);
  syncing = false;
}

function update(item: Widget) {
  const node = grid.engine.nodes.find((n) => n.id === item.id);
  if (!node?.el) return;
  syncing = true;
  const { x, y, w, h } = item;
  grid.update(node.el, { x, y, w, h });
  syncing = false;
  dashboard.change(
    snapshot().map((i) =>
      i.id === item.id ? { ...i, config: item.config } : i,
    ),
  );
}
function reveal(id: string) {
  grid.engine.nodes
    .find((n) => n.id === id)
    ?.el?.scrollIntoView({ block: "nearest", inline: "nearest" });
}
defineExpose({ update, reveal });

onMounted(() => {
  grid = GridStack.init(
    {
      auto: false,
      column: dashboard.columns,
      mode: "float",
      margin: 6,
      cellHeight: props.rowHeight,
      staticGrid: !dashboard.editing,
      animate: false,
      handle: ".widget-grip",
      alwaysShowResizeHandle: true,
      resizable: { handles: "se,sw" },
    },
    root.value,
  )!;
  sync();
  ready.value = true;
  grid.on("change", () => {
    if (!syncing && dashboard.editing) dashboard.change(snapshot());
  });
});
watch(() => dashboard.items, sync, { flush: "post" });
watch(
  () => dashboard.editing,
  (editing) => grid.setStatic(!editing),
  { flush: "post" },
);
watch(
  () => props.rowHeight,
  (height) => grid.cellHeight(height),
);
onBeforeUnmount(() => grid?.destroy(false));
</script>

<template>
  <div ref="root" class="grid-stack" :class="{ editing: dashboard.editing }">
    <div
      v-for="item in dashboard.items"
      :key="item.id"
      class="grid-stack-item widget"
      :data-widget="item.type"
      :data-widget-id="item.id"
    >
      <div class="grid-stack-item-content">
        <WidgetContent
          v-if="ready"
          :inert="dashboard.editing"
          :item="item"
          :mobile="dashboard.columns === 4"
        />
        <div v-if="dashboard.editing" class="widget-controls">
          <div class="widget-grip" :title="t('dashboard.move')">
            <svg
              width="16"
              height="20"
              viewBox="0 0 16 20"
              fill="currentColor"
              aria-hidden="true"
            >
              <g v-for="y in [5, 10, 15]" :key="y">
                <circle cx="5" :cy="y" r="1.5" />
                <circle cx="11" :cy="y" r="1.5" />
              </g>
            </svg>
            <span>{{ item.config?.interface || title(item) }}</span>
            <small>{{ item.w }} × {{ item.h }}</small>
          </div>
          <n-button
            quaternary
            size="small"
            :title="t('dashboard.settings')"
            :aria-label="t('dashboard.settings') + ' ' + title(item)"
            @click="emit('settings', item)"
          >
            <template #icon><n-icon :component="SettingsIcon" /></template>
          </n-button>
          <n-button
            quaternary
            size="small"
            :title="t('dashboard.remove')"
            :aria-label="t('dashboard.remove') + ' ' + title(item)"
            @click="
              dashboard.change(dashboard.items.filter((i) => i.id !== item.id))
            "
          >
            <template #icon><n-icon :component="CloseIcon" /></template>
          </n-button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.grid-stack {
  margin: -6px;
  flex: none;
}
.widget {
  scroll-margin-top: 96px;
}
.grid-stack.editing {
  background-image: radial-gradient(
    v-bind("theme.textColor3") 1px,
    transparent 1.3px
  );
  background-size: var(--gs-column-width) var(--gs-cell-height);
  background-position: calc(var(--gs-column-width) / 2)
    calc(var(--gs-cell-height) / 2);
}
.editing .grid-stack-item-content {
  outline: 1px solid v-bind("theme.primaryColor");
  outline-offset: -1px;
  border-radius: 6px;
  overflow: hidden;
}
.editing .widget-body {
  pointer-events: none;
  opacity: 0.85;
  position: absolute;
  inset: 35px 0 0;
  height: auto;
  overflow: hidden;
  background: v-bind("theme.cardColor");
}
/* Card controls replace the header without reducing the measured tile height. */
.editing .widget-body.detailed,
.editing .widget-body.compact {
  inset: 0;
}
.editing .widget-body :deep(.n-card-header) {
  visibility: hidden;
  min-height: 35px;
}
.editing .widget-body :deep(.host-summary) {
  padding-top: 35px;
}

.editing .widget-body :deep(.topology-widget .section-heading) {
  padding-inline: 10px;
}
.widget-controls {
  position: absolute;
  inset: 0 0 auto;
  display: flex;
  align-items: center;
  padding: 2px 4px;
  background: v-bind("theme.actionColor");
  border-bottom: 1px solid v-bind("theme.dividerColor");
}
.widget-grip {
  cursor: grab;
  touch-action: none;
  user-select: none;
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1;
  min-width: 0;
  height: 30px;
  padding-inline: 6px;
}
.widget-grip:active {
  cursor: grabbing;
}
.widget-grip svg {
  color: v-bind("theme.primaryColor");
  flex: none;
}
.widget-grip small {
  color: v-bind("theme.textColor2");
  white-space: nowrap;
}
.widget-grip span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.editing :deep(.placeholder-content) {
  background: v-bind("theme.actionColor");
  border: 1px dashed v-bind("theme.primaryColor");
}
.editing :deep(.ui-resizable-handle) {
  background: none;
  transform: none;
  width: 30px;
  height: 30px;
}
.editing :deep(.ui-resizable-handle)::after {
  content: "";
  position: absolute;
  inset: 0;
  background: v-bind("theme.primaryColor");
  clip-path: polygon(
    28% 88%,
    88% 28%,
    88% 40%,
    40% 88%,
    57% 88%,
    88% 57%,
    88% 73%,
    73% 88%
  );
}
.editing :deep(.ui-resizable-sw) {
  transform: scaleX(-1);
}
@media (max-width: 768px) {
  .widget-grip small {
    display: none;
  }
  .widget-grip {
    gap: 3px;
    padding: 0;
  }
}
</style>
