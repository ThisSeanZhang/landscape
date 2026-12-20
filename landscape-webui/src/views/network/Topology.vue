<script setup lang="ts">
import { PortSettingsIcon, RefreshIcon, TopologyIcon } from "@/icons";
import { useThemeVars } from "naive-ui";
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";

import LogicalTopologyView from "@/components/network/topology/logical/LogicalTopologyView.vue";
import PhysicalInterfaceManager from "@/components/network/topology/physical/PhysicalInterfaceManager.vue";
import { useTopologyData } from "@/composables/useTopologyData";

type TopologyMode = "logical" | "physical";

const props = withDefaults(
  defineProps<{
    mode?: TopologyMode;
  }>(),
  {
    mode: "logical",
  },
);

const { t } = useI18n();
const route = useRoute();
const router = useRouter();
const themeVars = useThemeVars();

const { refreshing, refreshAll } = useTopologyData();
const mode = computed<TopologyMode>(() => props.mode);
const focusIfaceName = computed(() =>
  typeof route.query.iface === "string" && route.query.iface.length > 0
    ? route.query.iface
    : null,
);

function setMode(next: TopologyMode) {
  const targetName = `routes.topology-${next}`;
  if (route.name !== targetName) {
    void router.push({ name: targetName });
  }
}

function clearFocusQuery() {
  if (route.query.iface !== undefined || route.query.lan !== undefined) {
    const rest = { ...route.query };
    delete rest.iface;
    delete rest.link;
    delete rest.lan;
    void router.replace({ name: route.name as string, query: rest });
  }
}
</script>

<template>
  <div class="page-stack topology-page">
    <header class="topology-page__header">
      <div class="topology-page__heading">
        <h2>{{ t("routes.topology") }}</h2>
        <span class="topology-page__desc">
          {{
            mode === "logical"
              ? t("topology.mode_logical_desc")
              : t("topology.mode_physical_desc")
          }}
        </span>
      </div>

      <div class="topology-page__controls">
        <n-button-group
          class="mode-switch"
          role="tablist"
          :aria-label="t('routes.topology')"
        >
          <n-button
            v-for="option in ['logical', 'physical'] as const"
            :key="option"
            size="small"
            role="tab"
            :aria-selected="mode === option"
            :type="mode === option ? 'primary' : 'default'"
            :secondary="mode === option"
            @click="setMode(option)"
          >
            <template #icon>
              <n-icon
                :component="
                  option === 'logical' ? TopologyIcon : PortSettingsIcon
                "
              />
            </template>
            {{ t("topology.mode_" + option) }}
          </n-button>
        </n-button-group>

        <n-button
          size="small"
          secondary
          :aria-label="t('common.refresh')"
          :loading="refreshing"
          @click="refreshAll"
        >
          <template #icon><n-icon :component="RefreshIcon" /></template>
        </n-button>
      </div>
    </header>

    <div class="topology-page__content">
      <LogicalTopologyView v-if="mode === 'logical'" />
      <PhysicalInterfaceManager
        v-else
        :focus-iface-name="focusIfaceName"
        @refresh="refreshAll"
        @focus-consumed="clearFocusQuery"
      />
    </div>
  </div>
</template>

<style scoped>
.topology-page {
  --topology-detail-width: 420px;
  min-height: 0;
}

.topology-page__header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-shrink: 0;
}

.topology-page__heading {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.topology-page__heading h2 {
  margin: 0;
  font-size: 18px;
  font-weight: 650;
  color: v-bind("themeVars.textColor1");
}

.topology-page__desc {
  font-size: 12.5px;
  color: v-bind("themeVars.textColor3");
}

.topology-page__controls {
  display: flex;
  align-items: center;
  gap: 10px;
}

.topology-page__content {
  flex: 1;
  display: flex;
  min-height: 0;
  min-width: 0;
}
@media (max-width: 640px) {
  .topology-page__controls {
    width: 100%;
    gap: 4px;
  }
  .mode-switch {
    flex: 1;
  }
  .mode-switch :deep(button) {
    flex: 1;
    justify-content: center;
    padding: 6px 4px;
    font-size: 12px;
  }
  .mode-switch :deep(.n-button__icon),
  .topology-page__desc {
    display: none;
  }
}
</style>
