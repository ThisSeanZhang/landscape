<script setup lang="ts">
import { computed, ref, type Component } from "vue";
import { useI18n } from "vue-i18n";
import { useThemeVars } from "naive-ui";
import {
  AddIcon,
  CheckIcon,
  RouterIcon,
  GaugeIcon,
  ThermometerIcon,
  LayersIcon,
  TopologyIcon,
  DnsServerIcon,
  EthernetIcon,
  SearchIcon,
} from "@/icons";
import {
  get_visible_devices,
  useIfaceNodeStore,
} from "@/stores/network/iface_node";
import { useDashboardStore } from "@/stores/app/dashboard";
import {
  definitions,
  definition,
  createWidget,
  limits,
  place,
  type Widget,
} from "./layout";

const dashboard = useDashboardStore();
const { t } = useI18n();
const theme = useThemeVars();
const devices = useIfaceNodeStore();
const interfaces = computed(() =>
  get_visible_devices(devices.net_devs, false)
    .filter((d) => !d.virtual)
    .map((d) => ({ label: d.name, value: d.name })),
);
const emit = defineEmits<{ update: [item: Widget]; added: [id: string] }>();
const icons: Record<string, Component> = {
  system: RouterIcon,
  cpu: GaugeIcon,
  temperature: ThermometerIcon,
  memory: LayersIcon,
  topology: TopologyIcon,
  traffic: EthernetIcon,
  dns: DnsServerIcon,
};
const show = ref(false);
const query = ref("");
const selected = ref<Widget>();
const adding = ref(false);
const fields = ["x", "y", "w", "h"] as const;
const bounds = computed(() => {
  const { minW, minH } = limits(selected.value?.type ?? "", dashboard.columns);
  return {
    x: [0, dashboard.columns - (selected.value?.w ?? minW)],
    y: [0, 10000 - (selected.value?.h ?? minH)],
    w: [minW, dashboard.columns],
    h: [minH, 100],
  };
});
const groups = computed(() =>
  ["system", "network", "service"]
    .map((group) => ({
      group,
      entries: definitions
        .filter(
          (d) =>
            d.group === group &&
            t(d.title).toLowerCase().includes(query.value.trim().toLowerCase()),
        )
        .map((d) => ({
          ...d,
          disabled:
            !d.multiple && dashboard.items.some((i) => i.type === d.type),
        })),
    }))
    .filter((g) => g.entries.length),
);

function open(item?: Widget) {
  query.value = "";
  selected.value = item ? { ...item, config: { ...item.config } } : undefined;
  adding.value = !item;
  show.value = true;
}
function add(type: string) {
  const item = createWidget(
    type,
    dashboard.columns,
    crypto.getRandomValues(new Uint32Array(4)).join("-"),
  );
  if (type === "traffic") {
    item.config = { interface: interfaces.value[0]?.value };
    selected.value = item;
  } else submit(item);
}
function submit(item: Widget) {
  if (adding.value) {
    const next = place(dashboard.items, item, dashboard.columns);
    dashboard.change([...dashboard.items, next]);
    emit("added", next.id);
  } else {
    emit("update", {
      ...item,
      x: Math.min(item.x, bounds.value.x[1]),
      y: Math.min(item.y, bounds.value.y[1]),
    });
  }
  show.value = false;
}
defineExpose({ open });
</script>

<template>
  <n-drawer v-model:show="show" :width="376" placement="right">
    <n-drawer-content
      :title="t(adding ? 'dashboard.add' : 'dashboard.settings')"
      closable
    >
      <template v-if="!selected">
        <n-input
          v-model:value="query"
          clearable
          :placeholder="t('dashboard.search')"
          :aria-label="t('dashboard.search')"
        >
          <template #prefix><n-icon :component="SearchIcon" /></template>
        </n-input>
        <section v-for="group in groups" :key="group.group">
          <h3>{{ t("dashboard." + group.group) }}</h3>
          <button
            v-for="d in group.entries"
            :key="d.type"
            class="entry"
            type="button"
            :disabled="d.disabled"
            @click="add(d.type)"
          >
            <n-icon :component="icons[d.type]" :size="22" />
            <span>{{ t(d.title) }}</span>
            <small v-if="d.disabled">{{ t("dashboard.added") }}</small>
            <n-icon :component="d.disabled ? CheckIcon : AddIcon" :size="18" />
          </button>
        </section>
        <n-empty v-if="!groups.length" style="margin-top: 32px" />
      </template>
      <n-form v-else label-placement="top">
        <h3>
          {{
            definition(selected.type)
              ? t(definition(selected.type)!.title)
              : selected.type
          }}
        </h3>
        <n-form-item
          v-if="selected.type === 'traffic' && selected.config"
          :label="t('dashboard.interface')"
        >
          <n-select
            v-model:value="selected.config.interface"
            filterable
            :options="interfaces"
          />
        </n-form-item>
        <n-text
          v-if="selected.type === 'traffic' && !interfaces.length"
          depth="3"
          >{{ t("dashboard.noDevices") }}</n-text
        >
        <div v-if="!adding" class="dimensions">
          <n-form-item
            v-for="field in fields"
            :key="field"
            :label="t('dashboard.' + field)"
          >
            <n-input-number
              :value="selected[field]"
              :min="bounds[field][0]"
              :max="bounds[field][1]"
              :precision="0"
              :input-props="{ 'aria-label': t('dashboard.' + field) }"
              @update:value="
                (value: number | null) => {
                  if (selected && value !== null) selected[field] = value;
                }
              "
            />
          </n-form-item>
        </div>
      </n-form>
      <template v-if="selected" #footer>
        <n-flex>
          <n-button @click="adding ? (selected = undefined) : (show = false)">{{
            t("common.cancel")
          }}</n-button>
          <n-button
            type="primary"
            :disabled="
              selected.type === 'traffic' && !selected.config?.interface
            "
            @click="submit(selected)"
            >{{ t(adding ? "dashboard.add" : "dashboard.apply") }}</n-button
          >
        </n-flex>
      </template>
    </n-drawer-content>
  </n-drawer>
</template>

<style scoped>
h3 {
  font-size: 14px;
  color: v-bind("theme.textColor2");
  margin: 24px 0 10px;
}
.entry {
  background: none;
  border: 1px solid v-bind("theme.dividerColor");
  border-radius: 8px;
  color: v-bind("theme.textColor1");
  width: 100%;
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 16px;
  margin-bottom: 8px;
  font: inherit;
  text-align: left;
  cursor: pointer;
}
.entry span {
  flex: 1;
}
.entry:not(:disabled):hover,
.entry:focus-visible {
  background: v-bind("theme.hoverColor");
  border-color: v-bind("theme.primaryColor");
}
.entry:not(:disabled) .n-icon {
  color: v-bind("theme.primaryColor");
}
.entry:disabled {
  color: v-bind("theme.textColor3");
  cursor: default;
}
.dimensions {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(125px, 1fr));
  gap: 0 12px;
}
</style>
