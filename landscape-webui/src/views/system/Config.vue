<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useRoute } from "vue-router";
import { usePreferenceStore } from "@/stores/app/preference";
import { useMetricConfigStore } from "@/stores/system/metric_config";
import { useDnsConfigStore } from "@/stores/system/dns_config";
import { useLanHostnameConfigStore } from "@/stores/system/lan_hostname_config";
import { NTab, useMessage, type ScrollbarInst } from "naive-ui";
import { useI18n } from "vue-i18n";

import { useTimeConfigStore } from "@/stores/system/time_config";
import ConfigDirectory from "@/components/config/ConfigDirectory.vue";
import TimeConfigCard from "@/components/config/TimeConfigCard.vue";
import UIConfigCard from "@/components/config/UIConfigCard.vue";
import DNSConfigCard from "@/components/config/DNSConfigCard.vue";
import LanHostnameConfigCard from "@/components/config/LanHostnameConfigCard.vue";
import SelfMonitorConfigCard from "@/components/config/SelfMonitorConfigCard.vue";
import { useCapabilityStore } from "@/stores/system/capability";
import MetricConfigCard from "@/components/config/MetricConfigCard.vue";
import BackupConfigCard from "@/components/config/BackupConfigCard.vue";
import PasswordConfigCard from "@/components/config/PasswordConfigCard.vue";
import {
  CONFIG_SECTION_TITLE_KEYS,
  createConfigSectionsController,
  formatFailedSectionsMessage,
  isAuthRedirectError,
  selectToastFailedSectionIds,
  type ConfigSectionId,
} from "@/lib/system/config_sections";

const { t } = useI18n();
const prefStore = usePreferenceStore();
const timeStore = useTimeConfigStore();
const capabilities = useCapabilityStore();
const metricStore = useMetricConfigStore();
const dnsStore = useDnsConfigStore();
const lanHostnameStore = useLanHostnameConfigStore();
const message = useMessage();

const tabs = [
  { name: "general", sections: ["ui", "time"] },
  { name: "dns", sections: ["dns", "doh", "lan-hostname"] },
  {
    name: "monitoring",
    sections: ["connect-metric", "dns-metric", "self-monitor"],
  },
  { name: "maintenance", sections: ["password", "backup"] },
];
const route = useRoute();
const scroller = ref<ScrollbarInst>();
const activeTab = ref("general");
const linkedSection = ref("");
const sections = computed(() => {
  const tab = tabs.find(({ name }) => name === activeTab.value)!;
  return tab.sections.filter(
    (id) => id !== "self-monitor" || capabilities.HAS("mem_track"),
  );
});

function switchTab(name: string) {
  linkedSection.value = "";
  activeTab.value = name;
  scroller.value?.scrollTo({ top: 0 });
}

function navigateTabs(event: KeyboardEvent, index: number) {
  const next = {
    ArrowRight: (index + 1) % tabs.length,
    ArrowLeft: (index + tabs.length - 1) % tabs.length,
    Home: 0,
    End: tabs.length - 1,
  }[event.key];
  if (next === undefined) return;
  event.preventDefault();
  const name = tabs[next].name;
  switchTab(name);
  document.getElementById("tab-" + name)?.focus();
}

watch(
  [() => route.query.section, () => route.query.tab],
  ([section, tab]) => {
    const id = typeof section === "string" ? section : "";
    const target = tabs.find(({ sections }) => sections.includes(id));
    switchTab(
      target?.name ?? tabs.find(({ name }) => name === tab)?.name ?? "general",
    );
    if (target) linkedSection.value = id;
  },
  { immediate: true },
);

// The preceding cards can change height while their settings load.
const loaded = ref(false);
const sectionController = createConfigSectionsController(
  [
    {
      id: "ui",
      titleKey: CONFIG_SECTION_TITLE_KEYS.ui,
      tasks: [
        {
          id: "ui",
          run: () => prefStore.loadPreferenceForEdit({ silent: true }),
        },
      ],
    },
    {
      id: "dns_cache",
      titleKey: CONFIG_SECTION_TITLE_KEYS.dns_cache,
      tasks: [
        {
          id: "dns_cache",
          run: () => dnsStore.loadCache({ silent: true }),
        },
      ],
    },
    {
      id: "doh",
      titleKey: CONFIG_SECTION_TITLE_KEYS.doh,
      tasks: [
        {
          id: "doh",
          run: () => dnsStore.loadDoh({ silent: true }),
        },
      ],
    },
    {
      id: "time",
      titleKey: CONFIG_SECTION_TITLE_KEYS.time,
      tasks: [
        {
          id: "time",
          run: () => timeStore.loadTimeConfig({ silent: true }),
        },
      ],
    },
    {
      id: "lan_hostname",
      titleKey: CONFIG_SECTION_TITLE_KEYS.lan_hostname,
      tasks: [
        {
          id: "lan_hostname",
          run: () => lanHostnameStore.loadLanHostnameConfig({ silent: true }),
        },
      ],
    },
    {
      id: "connect_metric",
      titleKey: CONFIG_SECTION_TITLE_KEYS.connect_metric,
      tasks: [
        {
          id: "connect_metric",
          run: () => metricStore.connect.load({ silent: true }),
        },
      ],
    },
    {
      id: "dns_metric",
      titleKey: CONFIG_SECTION_TITLE_KEYS.dns_metric,
      tasks: [
        {
          id: "dns_metric",
          run: () => metricStore.dns.load({ silent: true }),
        },
      ],
    },
  ],
  {
    nonFatalTasks: [() => capabilities.LOAD()],
  },
);

const { states: sectionStates } = sectionController;
let active = true;

async function handleRetrySection(id: ConfigSectionId) {
  if (sectionStates[id].retrying || sectionStates[id].status === "loading") {
    return;
  }
  const ok = await sectionController.retrySection(id);
  if (!ok) {
    const err = sectionStates[id].error;
    console.error(`Failed to reload config section "${id}"`, err);
    if (active && !isAuthRedirectError(err)) {
      message.error(
        formatFailedSectionsMessage([id], CONFIG_SECTION_TITLE_KEYS, t),
      );
    }
  }
}

onMounted(async () => {
  const failed = await sectionController.loadAll();
  loaded.value = true;
  if (failed.length > 0) {
    for (const id of failed) {
      console.error(
        `Failed to load config section "${id}"`,
        sectionStates[id].error,
      );
    }
    const toastIds = selectToastFailedSectionIds(
      failed,
      (id) => sectionStates[id].error,
    );
    if (active && toastIds.length > 0) {
      message.error(
        formatFailedSectionsMessage(toastIds, CONFIG_SECTION_TITLE_KEYS, t),
      );
    }
  }
});

onBeforeUnmount(() => {
  active = false;
});
</script>

<template>
  <div class="page-stack config-container">
    <n-tabs
      type="line"
      role="tablist"
      :aria-label="t('routes.config')"
      :value="activeTab"
      @update:value="switchTab"
    >
      <n-tab
        v-for="({ name }, index) in tabs"
        :key="name"
        :name="name"
        :id="'tab-' + name"
        role="tab"
        :aria-selected="activeTab === name"
        :aria-controls="'panel-' + name"
        :tabindex="activeTab === name ? 0 : -1"
        @keydown="navigateTabs($event, index)"
      >
        {{ t("config.tab_" + name) }}
      </n-tab>
    </n-tabs>
    <n-scrollbar
      ref="scroller"
      container-class="settings-scroll"
      style="min-height: 0"
    >
      <div class="settings-body">
        <section
          v-show="activeTab === 'general'"
          role="tabpanel"
          id="panel-general"
          aria-labelledby="tab-general"
        >
          <UIConfigCard
            :load-error="sectionStates.ui.error"
            :retrying="sectionStates.ui.retrying"
            @retry="handleRetrySection('ui')"
          />
          <TimeConfigCard
            :load-error="sectionStates.time.error"
            :retrying="sectionStates.time.retrying"
            @retry="handleRetrySection('time')"
          />
        </section>
        <section
          v-show="activeTab === 'dns'"
          role="tabpanel"
          id="panel-dns"
          aria-labelledby="tab-dns"
        >
          <DNSConfigCard
            :cache-load-error="sectionStates.dns_cache.error"
            :cache-retrying="sectionStates.dns_cache.retrying"
            :doh-load-error="sectionStates.doh.error"
            :doh-retrying="sectionStates.doh.retrying"
            @retry-cache="handleRetrySection('dns_cache')"
            @retry-doh="handleRetrySection('doh')"
          />
          <LanHostnameConfigCard
            :load-error="sectionStates.lan_hostname.error"
            :retrying="sectionStates.lan_hostname.retrying"
            @retry="handleRetrySection('lan_hostname')"
          />
        </section>
        <section
          v-show="activeTab === 'monitoring'"
          role="tabpanel"
          id="panel-monitoring"
          aria-labelledby="tab-monitoring"
        >
          <MetricConfigCard
            kind="connect"
            :load-error="sectionStates.connect_metric.error"
            :retrying="sectionStates.connect_metric.retrying"
            @retry="handleRetrySection('connect_metric')"
          />
          <MetricConfigCard
            kind="dns"
            :load-error="sectionStates.dns_metric.error"
            :retrying="sectionStates.dns_metric.retrying"
            @retry="handleRetrySection('dns_metric')"
          />
          <SelfMonitorConfigCard v-if="capabilities.HAS('mem_track')" />
        </section>
        <section
          v-show="activeTab === 'maintenance'"
          role="tabpanel"
          id="panel-maintenance"
          aria-labelledby="tab-maintenance"
        >
          <PasswordConfigCard />
          <BackupConfigCard />
        </section>
        <ConfigDirectory
          :key="activeTab"
          class="side-nav"
          :sections="sections"
          :target="loaded ? linkedSection : ''"
          @select="linkedSection = ''"
        />
      </div>
    </n-scrollbar>
  </div>
</template>

<style scoped>
.config-container {
  container-type: inline-size;
}

.config-container > .n-tabs {
  flex-shrink: 0;
}

.settings-body {
  display: flex;
  align-items: flex-start;
  gap: var(--page-gap);
}

.side-nav {
  position: sticky;
  top: 0;
  width: 224px;
  flex-shrink: 0;
}

@container (max-width: 840px) {
  .side-nav {
    display: none;
  }
}

[role="tabpanel"] {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

[role="tab"]:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: -2px;
}

@container (max-width: 480px) {
  .config-container :deep(.n-tabs-nav) {
    --n-tab-gap: var(--page-gap);
  }

  .settings-body :deep(.n-card-header) {
    flex-wrap: wrap;
    gap: var(--page-gap);
  }

  .settings-body :deep(.n-card-header__main) {
    flex-basis: max-content;
  }

  .settings-body :deep(.n-form-item--left-labelled) {
    grid-template-areas: "label" "blank" "feedback";
    grid-template-columns: minmax(0, 1fr);
    grid-template-rows: auto auto auto;
  }

  .settings-body :deep(.n-form-item-label) {
    min-width: 100%;
    text-align: start;
  }
}
</style>
