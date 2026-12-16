import { defineStore } from "pinia";
import { ref } from "vue";
import type { LandscapeApiOptions } from "@landscape-router/types/mutator";
import type { LandscapeLanHostnameConfig } from "@landscape-router/types/api/schemas";
import {
  get_lan_hostname_config_edit,
  update_lan_hostname_config,
} from "@/api/system/config";

export const useLanHostnameConfigStore = defineStore(
  "lan_hostname_config",
  () => {
    const enabled = ref(true);
    const lanSuffix = ref<string | undefined>(undefined);
    const expectedHash = ref<string>("");

    async function loadLanHostnameConfig(options?: LandscapeApiOptions) {
      expectedHash.value = "";
      const { lan_hostname, hash } = await (options
        ? get_lan_hostname_config_edit(options)
        : get_lan_hostname_config_edit());
      enabled.value = lan_hostname.enable ?? true;
      lanSuffix.value = lan_hostname.lan_suffix ?? undefined;
      expectedHash.value = hash;
    }

    async function saveLanHostnameConfig() {
      const new_lan_hostname: LandscapeLanHostnameConfig = {
        enable: enabled.value,
        lan_suffix: lanSuffix.value?.trim() || undefined,
      };
      await update_lan_hostname_config({
        new_lan_hostname,
        expected_hash: expectedHash.value,
      });

      await loadLanHostnameConfig();
    }

    return {
      enabled,
      lanSuffix,
      expectedHash,
      loadLanHostnameConfig,
      saveLanHostnameConfig,
    };
  },
);
