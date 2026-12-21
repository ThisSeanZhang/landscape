import { computed, ref, shallowRef, watch } from "vue";
import { useRouteFocus } from "./useRouteFocus";
import { useRoute, useRouter } from "vue-router";
import type {
  GeoFileCacheKey,
  GeoSiteLookupResult,
  GeoIpLookupResult,
} from "@landscape-router/types/api/schemas";
import { geoDatabases, type GeoKind } from "@/api/geo";
import { sortGeoKeys } from "@/lib/geo/keys";

export function useGeoCachePage(kind: GeoKind) {
  const database = geoDatabases[kind];
  const route = useRoute();
  const router = useRouter();
  const name = computed(() =>
    typeof route.query.name === "string" ? route.query.name : null,
  );
  const key = computed(() =>
    typeof route.query.key === "string" ? route.query.key : null,
  );
  const lookupValue = computed(() => {
    const value = route.query[database.lookupParam];
    return typeof value === "string" ? value.trim() : "";
  });
  const filter = ref({ name: name.value, key: key.value });
  const keys = shallowRef<GeoFileCacheKey[]>([]);
  const hits = shallowRef<(GeoSiteLookupResult | GeoIpLookupResult)[]>([]);
  const lookupKeys = computed(() =>
    lookupValue.value ? hits.value.map((hit) => hit.key) : undefined,
  );
  const rules = computed(() => {
    if (!lookupKeys.value) return keys.value;
    const term = key.value?.toUpperCase() ?? "";
    const matching = lookupKeys.value.filter(
      (entry) =>
        (!name.value || entry.name === name.value) &&
        entry.key.toUpperCase().includes(term),
    );
    return sortGeoKeys(matching, term);
  });
  const focus = useRouteFocus(["detail", "detail_name", "detail_key"]);
  const loading = ref(false);
  const failed = ref(false);
  let latestSearch = 0;

  // A reverse lookup returns every matching key. Narrow that result locally.
  const query = computed(() =>
    lookupValue.value
      ? { lookup: lookupValue.value }
      : { name: name.value, key: key.value },
  );
  async function refresh() {
    const request = ++latestSearch;
    loading.value = true;
    failed.value = false;
    try {
      const params = query.value;
      if (params.lookup) {
        const result = await database.lookup(params.lookup);
        if (request === latestSearch) hits.value = result;
      } else {
        const result = await database.search({
          name: params.name,
          key: params.key,
        });
        if (request === latestSearch)
          keys.value = sortGeoKeys(result, params.key ?? "");
      }
    } catch {
      if (request === latestSearch) failed.value = true;
    } finally {
      if (request === latestSearch) loading.value = false;
    }
  }

  watch(
    query,
    () => {
      keys.value = [];
      hits.value = [];
      return refresh();
    },
    { immediate: true },
  );
  watch([name, key, lookupValue], () => {
    filter.value = { name: name.value, key: key.value };
    if (!route.query.detail) focus.clear();
  });

  function applyFilter(nextValue = lookupValue.value) {
    return router.replace({
      hash: route.hash,
      query: {
        ...route.query,
        [database.lookupParam]: nextValue || undefined,
        name: filter.value.name || undefined,
        key: filter.value.key || undefined,
        detail: undefined,
        detail_name: undefined,
        detail_key: undefined,
      },
    });
  }

  // Preserve the search results when selecting a row. Existing external
  // links use the name and key filters as the detail target.
  function openDetail(entry: GeoFileCacheKey) {
    focus.set({ detail: "1", detail_name: entry.name, detail_key: entry.key });
  }
  const detailKey = computed(() => {
    if (focus.params.value.detail !== "1") return;
    const source = focus.params.value.detail_name ?? name.value;
    const target = focus.params.value.detail_key ?? key.value;
    if (typeof source !== "string" || typeof target !== "string") return;
    const upper = target.toUpperCase();
    return rules.value.find(
      (entry) => entry.name === source && entry.key.toUpperCase() === upper,
    );
  });
  const showDetail = computed(() => !!detailKey.value);
  const closeDetail = focus.clear;

  const matchedValues = computed(
    () =>
      hits.value.find(
        (hit) =>
          hit.key.name === detailKey.value?.name &&
          hit.key.key === detailKey.value?.key,
      )?.values,
  );
  return {
    filter,
    rules,
    lookupValue,
    lookupKeys,
    matchedValues,
    loading,
    failed,
    refresh,
    applyFilter,
    detailKey,
    showDetail,
    openDetail,
    closeDetail,
  };
}
