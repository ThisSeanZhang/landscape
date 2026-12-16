<script setup lang="ts">
import { onBeforeUnmount, onMounted } from "vue";
import { usePreferenceStore } from "@/stores/app/preference";
import { useMetricConfigStore } from "@/stores/system/metric_config";
import { useDnsConfigStore } from "@/stores/system/dns_config";
import { useLanHostnameConfigStore } from "@/stores/system/lan_hostname_config";
import { useMessage } from "naive-ui";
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
  <div class="config-container">
    <div class="main-content">
      <n-space vertical size="large">
        <UIConfigCard
          :load-error="sectionStates.ui.error"
          :retrying="sectionStates.ui.retrying"
          @retry="handleRetrySection('ui')"
        />
        <DNSConfigCard
          :cache-load-error="sectionStates.dns_cache.error"
          :cache-retrying="sectionStates.dns_cache.retrying"
          :doh-load-error="sectionStates.doh.error"
          :doh-retrying="sectionStates.doh.retrying"
          @retry-cache="handleRetrySection('dns_cache')"
          @retry-doh="handleRetrySection('doh')"
        />
        <TimeConfigCard
          :load-error="sectionStates.time.error"
          :retrying="sectionStates.time.retrying"
          @retry="handleRetrySection('time')"
        />
        <LanHostnameConfigCard
          :load-error="sectionStates.lan_hostname.error"
          :retrying="sectionStates.lan_hostname.retrying"
          @retry="handleRetrySection('lan_hostname')"
        />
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
        <PasswordConfigCard />
        <BackupConfigCard />
      </n-space>
    </div>

    <ConfigDirectory class="side-nav" />
  </div>
</template>

<style scoped>
.config-container {
  --config-spacing: 24px;
  container-type: inline-size;
  box-sizing: border-box;
  align-self: flex-start;
  padding: var(--config-spacing);
  width: 100%;
  display: flex;
  flex-direction: row;
  align-items: flex-start;
  gap: var(--config-spacing);
}

.main-content {
  flex: 1;
  min-width: 0; /* 防止内容撑破 flex 容器 */
}

.main-content :deep([id$="-config"]) {
  scroll-margin-top: var(--config-spacing);
}

.side-nav {
  position: sticky;
  top: var(--config-spacing);
  width: 224px;
  flex-shrink: 0;
}

/* The sidebar and a docked terminal both reduce the space for settings. */
@container (max-width: 840px) {
  .side-nav {
    display: none;
  }
}
</style>
