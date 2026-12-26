<script setup lang="ts">
import { computed, ref } from "vue";
import { useMessage } from "naive-ui";
import { AlertIcon, SwitchModeIcon } from "@/icons";

import {
  clearGeoIpOptions,
  hasUnsupportedGeoIpOptions,
} from "@/lib/geo/ipOptions";
import ConfigModal from "@/components/common/ConfigModal.vue";
import IpEdit from "@/components/common/IpEdit.vue";
import GeoIpKeySelect from "@/components/geo/ip/GeoIpKeySelect.vue";

import {
  create_firewall_blacklist,
  update_firewall_blacklist,
  get_firewall_blacklist,
} from "@/api/firewall/blacklist";
import type {
  FirewallBlacklistConfig,
  FirewallBlacklistSource,
} from "@landscape-router/types/api/schemas";
import { useI18n } from "vue-i18n";

interface Props {
  id: string | null;
}

const props = defineProps<Props>();

const message = useMessage();
const { t } = useI18n();
const emit = defineEmits(["refresh"]);
const show = defineModel<boolean>("show", { required: true });

const config = ref<FirewallBlacklistConfig>();
const origin_json = ref("");
const commit_spin = ref(false);

const needsGeoIpCleanup = computed(() =>
  config.value?.source.some(hasUnsupportedGeoIpOptions),
);
const isModified = computed(() => {
  return origin_json.value !== JSON.stringify(config.value);
});

const config_enabled = computed({
  get() {
    return config.value?.enable ?? false;
  },
  set(value: boolean) {
    if (config.value) {
      config.value.enable = value;
    }
  },
});

async function enter() {
  if (props.id !== null) {
    config.value = await get_firewall_blacklist(props.id);
  } else {
    config.value = {
      name: null,
      enable: true,
      source: [],
      remark: "",
    };
  }
  origin_json.value = JSON.stringify(config.value);
}

function onCreate(): FirewallBlacklistSource {
  return { t: "config", ip: "0.0.0.0", prefix: 32 };
}

function changeCurrentSourceType(
  value: FirewallBlacklistSource,
  index: number,
) {
  if (config.value) {
    if (value.t === "config") {
      config.value.source[index] = {
        t: "geo_key",
        name: "",
        key: "",
        inverse: false,
        attribute_key: null,
      };
    } else {
      config.value.source[index] = {
        t: "config",
        ip: "0.0.0.0",
        prefix: 32,
      };
    }
  }
}

function validateSources(): boolean {
  if (!config.value) return false;
  for (let i = 0; i < config.value.source.length; i++) {
    const s = config.value.source[i];
    if (s.t === "geo_key" && (!s.key || !s.name)) {
      message.warning(
        t("firewall.blacklist_edit.geo_key_required", { index: i + 1 }),
      );
      return false;
    }
    if (s.t === "config" && !s.ip) {
      message.warning(
        t("firewall.blacklist_edit.ip_required", { index: i + 1 }),
      );
      return false;
    }
  }
  return true;
}

async function saveConfig() {
  if (config.value) {
    if (!validateSources()) return;
    try {
      commit_spin.value = true;
      if (props.id) {
        await update_firewall_blacklist(props.id, config.value);
      } else {
        await create_firewall_blacklist(config.value);
      }
      show.value = false;
      emit("refresh");
    } catch {
      // The API interceptor reports the error. Keep the draft mounted.
    } finally {
      commit_spin.value = false;
    }
  }
}
</script>

<template>
  <ConfigModal
    v-model:show="show"
    v-model:enabled="config_enabled"
    :title="t('firewall.blacklist_edit.title')"
    :switch-disabled="!config"
    width="700px"
    @after-enter="enter"
  >
    <n-form v-if="config" style="flex: 1" :model="config">
      <n-form-item :label="t('common.name')">
        <n-input v-model:value="config.name" type="text" />
      </n-form-item>
      <n-form-item :label="t('firewall.blacklist_edit.remark')">
        <n-input v-model:value="config.remark" type="text" />
      </n-form-item>
      <n-alert v-if="needsGeoIpCleanup" type="warning">
        {{ t("geo.geo_ip.unsupported_options") }}
        <n-button size="small" @click="clearGeoIpOptions(config.source)">
          {{ t("geo.geo_ip.clear_options") }}
        </n-button>
      </n-alert>
      <n-form-item :label="t('firewall.blacklist_edit.source')">
        <n-dynamic-input v-model:value="config.source" :on-create="onCreate">
          <template #create-button-default>
            {{ t("firewall.blacklist_edit.add_source") }}
          </template>
          <template #default="{ value, index }">
            <n-flex style="flex: 1" :wrap="false">
              <n-button @click="changeCurrentSourceType(value, index)">
                <n-icon>
                  <SwitchModeIcon />
                </n-icon>
              </n-button>
              <GeoIpKeySelect
                v-model:geo_key="value.key"
                v-model:geo_name="value.name"
                v-if="value.t === 'geo_key'"
              />
              <n-flex v-else style="flex: 1" align="center" :wrap="false">
                <IpEdit v-model:ip="value.ip" v-model:mask="value.prefix" />
                <n-tooltip
                  v-if="
                    (value.ip === '0.0.0.0' || value.ip === '::') &&
                    value.prefix === 0
                  "
                >
                  <template #trigger>
                    <n-icon color="#d03050" :size="20">
                      <AlertIcon />
                    </n-icon>
                  </template>
                  {{ t("firewall.blacklist_edit.block_all_tip") }}
                </n-tooltip>
              </n-flex>
            </n-flex>
          </template>
        </n-dynamic-input>
      </n-form-item>
    </n-form>
    <template #footer>
      <n-flex justify="space-between">
        <n-button @click="show = false">{{ t("common.cancel") }}</n-button>
        <n-button
          :loading="commit_spin"
          @click="saveConfig"
          :disabled="!isModified || needsGeoIpCleanup"
        >
          {{ t("common.save") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
</template>
