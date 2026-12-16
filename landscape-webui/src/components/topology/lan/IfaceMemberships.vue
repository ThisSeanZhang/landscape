<script setup lang="ts">
import { computed } from "vue";
import { useLanEditor } from "./useLanEditor";
import { useI18n } from "vue-i18n";
import { isLanIface } from "@/lib/network/lan";
import type { NetDev } from "@/lib/network/dev";
const { t } = useI18n();
const props = defineProps<{ dev: NetDev }>();
const { base, topology, selected } = useLanEditor();
const emit = defineEmits<{ select: [] }>();
const rows = computed(() => {
  const data = topology.value;
  const direct = data.networks.find(
    (n) => n.mode.t === "interface" && n.mode.iface_name === props.dev.name,
  );
  if (direct?.id)
    return [{ lan_network_id: direct.id, lan: direct, tagged: false }];
  return data.members
    .filter((m) => m.iface_name === props.dev.name)
    .map((m) => ({
      ...m,
      lan: data.networks.find((n) => n.id === m.lan_network_id),
    }));
});
function open(lan?: string) {
  if (lan) selected.value = lan;
  else emit("select");
}
</script>
<template>
  <template v-if="base && (rows.length || isLanIface(dev))">
    <button
      v-for="m in rows"
      :key="m.lan_network_id"
      type="button"
      class="tree-bridge-pill"
      :title="m.lan?.name"
      @click.stop="open(m.lan_network_id)"
    >
      {{
        m.lan?.mode.t === "interface"
          ? m.lan.name || m.lan.mode.iface_name
          : (m.tagged ? "Tagged " : "Native ") + m.lan?.mode.vid
      }}
    </button>
    <button
      v-if="!rows.length"
      type="button"
      class="tree-bridge-pill"
      @click.stop="open()"
    >
      {{ t("lan.unassigned") }}
    </button>
  </template>
</template>
