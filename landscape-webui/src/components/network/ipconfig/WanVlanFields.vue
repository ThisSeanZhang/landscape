<script setup lang="ts">
import type { WanLinkVlanConfig } from "@landscape-router/types/api/schemas";
import { useI18n } from "vue-i18n";
import LanFieldLabel from "../topology/lan/LanFieldLabel.vue";

const vlan = defineModel<WanLinkVlanConfig>();
const { t } = useI18n();

function changeMode(mode: WanLinkVlanConfig["t"]) {
  const previous = vlan.value;
  if (previous?.t === mode) return;
  const vid =
    previous?.t === "single"
      ? previous.vid
      : previous?.t === "qinq"
        ? previous.c_vid
        : 1;
  const pcp =
    previous?.t === "single"
      ? previous.pcp
      : previous?.t === "qinq"
        ? previous.c_pcp
        : 0;
  vlan.value =
    mode === "none"
      ? { t: mode }
      : mode === "single"
        ? { t: mode, vid, pcp }
        : {
            t: mode,
            outer_tpid: 0x88a8,
            s_vid: 1,
            s_pcp: 0,
            c_vid: vid,
            c_pcp: pcp,
          };
}
</script>
<template>
  <div class="tags">
    <div class="wide">
      <LanFieldLabel
        :label="t('interface.encapsulation')"
        :hint="t('interface.vlan_help')"
      />
      <n-select
        :value="vlan?.t ?? 'none'"
        data-testid="wan-vlan-mode"
        :options="[
          { label: t('interface.untagged'), value: 'none' },
          { label: '802.1Q', value: 'single' },
          { label: 'QinQ', value: 'qinq' },
        ]"
        @update:value="changeMode"
      />
    </div>
    <template v-if="vlan?.t === 'qinq'">
      <div class="wide">
        <LanFieldLabel
          :label="t('interface.outer') + ' TPID'"
          :hint="t('interface.tpid_help')"
        />
        <n-select
          :value="vlan.outer_tpid ?? 0x88a8"
          :options="[
            { label: '0x88A8 (802.1ad)', value: 0x88a8 },
            { label: '0x8100 (802.1Q)', value: 0x8100 },
          ]"
          @update:value="vlan.outer_tpid = $event"
        />
      </div>
      <div>
        <LanFieldLabel
          :label="t('interface.outer') + ' S-VID'"
          :hint="t('lan.vid_hint')"
        />
        <n-input-number
          v-model:value="vlan.s_vid"
          :input-props="{ 'aria-label': 'S-VID' }"
          :show-button="false"
        />
      </div>
      <div>
        <LanFieldLabel label="S-PCP" :hint="t('interface.pcp_help')" />
        <n-input-number
          :value="vlan.s_pcp ?? 0"
          :input-props="{ 'aria-label': 'S-PCP' }"
          :min="0"
          :max="7"
          @update:value="vlan.s_pcp = $event ?? 0"
        />
      </div>
    </template>
    <template v-if="vlan && vlan.t !== 'none'">
      <div>
        <LanFieldLabel
          :label="
            vlan.t === 'single' ? 'VLAN ID' : t('interface.inner') + ' C-VID'
          "
          :hint="t('lan.vid_hint')"
        />
        <n-input-number
          v-if="vlan.t === 'single'"
          v-model:value="vlan.vid"
          :input-props="{ 'aria-label': 'VLAN ID' }"
          :show-button="false"
        />
        <n-input-number
          v-else
          v-model:value="vlan.c_vid"
          :input-props="{ 'aria-label': 'C-VID' }"
          :show-button="false"
        />
      </div>
      <div>
        <LanFieldLabel
          :label="vlan.t === 'single' ? t('lan.pcp') : 'C-PCP'"
          :hint="t('interface.pcp_help')"
        />
        <n-input-number
          v-if="vlan.t === 'single'"
          :value="vlan.pcp ?? 0"
          :input-props="{ 'aria-label': 'PCP' }"
          :min="0"
          :max="7"
          @update:value="vlan.pcp = $event ?? 0"
        />
        <n-input-number
          v-else
          :value="vlan.c_pcp ?? 0"
          :input-props="{ 'aria-label': 'C-PCP' }"
          :min="0"
          :max="7"
          @update:value="vlan.c_pcp = $event ?? 0"
        />
      </div>
    </template>
  </div>
</template>
<style scoped>
.tags {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}
.wide {
  grid-column: 1 / -1;
}
.tags > div {
  display: grid;
  gap: 4px;
  min-width: 0;
  grid-template-columns: minmax(0, 1fr);
}
</style>
