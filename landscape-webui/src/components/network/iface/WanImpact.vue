<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { getFlowRules } from "@landscape-router/types/api/flow-rules/flow-rules";
import { listDdnsJobs } from "@landscape-router/types/api/ddns/ddns";
import {
  getStaticNatMappingsV4,
  getStaticNatMappingsV6,
} from "@landscape-router/types/api/static-nat-mappings/static-nat-mappings";
import { listWanShapers } from "@landscape-router/types/api/wan-shaper/wan-shaper";
import {
  wanCaption,
  wanLinkName,
  type WanLink,
} from "@/lib/network/wan/wan_link";

const { links } = defineProps<{ links: WanLink[] }>();
const blocked = defineModel<boolean>("blocked", { required: true });
const { t } = useI18n();
const loading = ref(false);
const incomplete = ref(false);
const shaped = ref(new Set<string>());
type Dependency = { route: string; label: string };
const references = ref<Dependency[]>([]);
const ids = computed(() => links.map((l) => l.id));

watch(
  () => ids.value.join(","),
  async (_, __, onCleanup) => {
    const keys = ids.value;
    let cancelled = false;
    onCleanup(() => {
      cancelled = true;
    });
    blocked.value = loading.value = keys.length > 0;
    references.value = [];
    shaped.value = new Set();
    incomplete.value = false;
    if (!keys.length) return;
    // This preview is advisory. The database rechecks references inside the deletion transaction.
    const opts = { silent: true };
    const [flows, jobs, v4, v6, shapers] = await Promise.allSettled([
      getFlowRules(opts),
      listDdnsJobs(opts),
      getStaticNatMappingsV4(opts),
      getStaticNatMappingsV6(opts),
      listWanShapers(opts),
    ]);
    if (cancelled) return;
    const refs: Dependency[] = [];
    incomplete.value = [flows, jobs, v4, v6, shapers].some(
      (result) => result.status === "rejected",
    );
    function addReference(route: string, label: string, targets: string[]) {
      const matching = links.filter((l) => targets.includes(l.id));
      if (!matching.length) return;
      const names =
        links.length > 1 ? matching.map(wanLinkName).join(", ") : "";
      refs.push({ route, label: names ? names + " → " + label : label });
    }
    if (flows.status === "fulfilled")
      for (const flow of flows.value ?? []) {
        addReference(
          "routes.flow",
          t("routes.flow") + " · " + (flow.name || "#" + flow.flow_id),
          flow.flow_targets.flatMap(({ target }) =>
            target.t === "interface" ? [target.link_id] : [],
          ),
        );
      }
    if (jobs.status === "fulfilled")
      for (const job of jobs.value ?? []) {
        addReference(
          "routes.ddns",
          "DDNS · " + job.name,
          job.sources.map((s) =>
            s.t === "local_wan" ? s.link_id : s.wan_pd_link_id,
          ),
        );
      }
    for (const [result, version] of [
      [v4, "4"],
      [v6, "6"],
    ] as const) {
      if (result.status === "fulfilled")
        for (const nat of result.value ?? []) {
          if (nat.wan_link_id)
            addReference(
              "routes.nat-v" + version,
              "NAT IPv" + version + " · " + (nat.name || nat.id),
              [nat.wan_link_id],
            );
        }
    }
    if (shapers.status === "fulfilled")
      shaped.value = new Set((shapers.value ?? []).map((s) => s.link_id));
    references.value = refs;
    blocked.value = refs.length > 0;
    loading.value = false;
  },
  { immediate: true },
);
</script>
<template>
  <n-flex vertical size="small" class="impact">
    <n-text strong>{{ t("interface.removed_links") }}</n-text>
    <ul>
      <li v-for="link in links" :key="link.id">
        {{ link.name || link.section_iface_name() }} ·
        {{ link.kind.t === "pppd" ? "PPPD" : wanCaption(link, t) }}
        <n-text v-if="shaped.has(link.id)" type="warning">
          · {{ t("interface.shaping") }}</n-text
        >
      </li>
    </ul>
    <n-spin v-if="loading" size="small" />
    <n-alert v-else-if="references.length" type="error" :show-icon="false">
      {{ t("interface.references") }}
      <ul>
        <li v-for="(item, i) in references" :key="i">
          <router-link :to="{ name: item.route }">{{ item.label }}</router-link>
        </li>
      </ul>
    </n-alert>
    <n-text v-if="incomplete" type="warning">{{
      t("interface.partial_check")
    }}</n-text>
  </n-flex>
</template>
<style scoped>
.impact {
  overflow-wrap: anywhere;
}
ul {
  margin: 0;
  padding-inline-start: 20px;
}
a {
  color: inherit;
  text-decoration: underline;
  text-underline-offset: 3px;
}
</style>
