<script setup lang="ts">
import { computed } from "vue";
import { useLanEditor } from "./useLanEditor";
import { useI18n } from "vue-i18n";
import { isLanIface } from "@/lib/network/lan";
import type { NetDev } from "@/lib/network/dev";
const { t } = useI18n();
const props = defineProps<{ dev: NetDev }>();
const { base, topology, selected, directByIface } = useLanEditor();
const emit = defineEmits<{ select: [] }>();
const rows = computed(() => {
  const data = topology.value;
  const direct = directByIface.value.get(props.dev.name);
  if (direct?.id)
    return [{ lan_network_id: direct.id, lan: direct, tagged: false }];
  return data.members
    .filter((m) => m.iface_name === props.dev.name)
    .sort((a, b) => Number(!!a.tagged) - Number(!!b.tagged))
    .map((m) => ({
      ...m,
      lan: data.networks.find((n) => n.id === m.lan_network_id),
    }));
});
function membershipLabel({ lan, tagged }: (typeof rows.value)[number]) {
  if (lan?.mode.t === "interface") {
    const name = lan.name || lan.mode.iface_name;
    return name === props.dev.name && lan.mode.iface_name === props.dev.name
      ? t("lan.linked")
      : name;
  }
  return [
    lan?.name,
    t("lan.membership", {
      mode: t(tagged ? "lan.tagged_short" : "lan.native_short"),
      vid: lan?.mode.vid,
    }),
  ]
    .filter(Boolean)
    .join(" · ");
}
function open(lan?: string) {
  if (lan) selected.value = lan;
  else emit("select");
}
</script>
<template>
  <template v-if="base && (rows.length || isLanIface(dev))">
    <button
      v-for="m in rows.slice(0, 1)"
      :key="m.lan_network_id"
      type="button"
      class="tree-bridge-pill"
      :title="m.lan?.name"
      @click.stop="open(m.lan_network_id)"
    >
      {{ membershipLabel(m) }}
    </button>
    <button
      v-if="rows.length > 1"
      type="button"
      class="tree-bridge-pill"
      :title="
        rows
          .slice(1)
          .map((m) => m.lan?.name || m.lan_network_id)
          .join(', ')
      "
      @click.stop="emit('select')"
    >
      +{{ rows.length - 1 }}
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
