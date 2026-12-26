import { computed, ref } from "vue";
import type { DnsRuleConfig } from "@landscape-router/types/api/schemas";
import {
  addDnsRules,
  getDnsRule,
  getFlowDnsRules,
  updateDnsRule,
} from "@landscape-router/types/api/dns-rules/dns-rules";
import {
  cloneRuleSources,
  createDnsRule,
  hasDnsRuleIndexConflict,
  isUnreportedNetworkError,
  mergeFlowRule,
  type DnsRulePosition,
} from "@/lib/dns/rules";

interface DraftTarget {
  flow_id: number;
  rule_id?: string | null;
  flowRules?: DnsRuleConfig[];
}

export type DraftSubmitResult =
  | { status: "saved" }
  | { status: "stale_saved" }
  | { status: "stale_failed"; networkError: boolean }
  | { status: "blocked" }
  | { status: "failed"; networkError: boolean };

export type NeighborRefreshStatus = "ok" | "failed" | "stale";

export function useDnsRuleDraft(target: DraftTarget) {
  const rule = ref(createDnsRule());
  const currentFlowRules = ref<DnsRuleConfig[]>([]);
  const flowRulesKnown = ref(false);
  const original = ref<DnsRulePosition>();
  const originallyEnabled = ref(false);
  const rejectedIndex = ref<number>();
  const loading = ref(false);
  const loadFailed = ref(false);
  const submitting = ref(false);
  const checkingNeighbors = ref(false);
  const staleVersion = ref(false);
  let sessionToken = 0;
  let neighborToken = 0;

  const priorityConflict = computed(
    () =>
      rejectedIndex.value === rule.value.index ||
      hasDnsRuleIndexConflict(
        rule.value,
        currentFlowRules.value,
        original.value,
      ),
  );

  function getSession() {
    return sessionToken;
  }

  function syncOriginalFromNeighbors(neighbors: DnsRuleConfig[]) {
    const edited = original.value;
    if (!edited?.id) return;
    const latest = neighbors.find((item) => item.id === edited.id);
    if (!latest) return;
    // Refresh only conflict-position metadata; keep rule.update_at untouched so
    // optimistic locking still rejects overwriting concurrent server edits.
    original.value = {
      id: latest.id,
      flow_id: latest.flow_id,
      index: latest.index,
    };
    if (
      rule.value.update_at != null &&
      latest.update_at != null &&
      latest.update_at !== rule.value.update_at
    ) {
      staleVersion.value = true;
    }
  }

  async function fetchNeighbors(
    flowId: number,
    token: number,
    options?: {
      syncOriginal?: boolean;
      fallbackList?: DnsRuleConfig[];
    },
  ): Promise<NeighborRefreshStatus> {
    const nToken = ++neighborToken;
    checkingNeighbors.value = true;
    // Do not trust the previous neighbor snapshot while a refresh is in flight.
    flowRulesKnown.value = false;
    try {
      const fresh = await getFlowDnsRules(flowId, { silent: true });
      if (token !== sessionToken || nToken !== neighborToken) {
        return "stale";
      }
      currentFlowRules.value = fresh.map((item) =>
        createDnsRule({
          ...item,
          mark: { ...item.mark, action: { ...item.mark.action } },
          source: cloneRuleSources(item.source),
        }),
      );
      flowRulesKnown.value = true;
      rejectedIndex.value = undefined;
      if (options?.syncOriginal) {
        syncOriginalFromNeighbors(currentFlowRules.value);
      }
      checkingNeighbors.value = false;
      return "ok";
    } catch {
      if (token !== sessionToken || nToken !== neighborToken) {
        return "stale";
      }
      if (options?.fallbackList !== undefined) {
        currentFlowRules.value = options.fallbackList.map((item) =>
          createDnsRule({
            ...item,
            mark: { ...item.mark, action: { ...item.mark.action } },
            source: cloneRuleSources(item.source),
          }),
        );
      }
      // Keep stale list only for auxiliary display; never trust it for catch-all safety.
      flowRulesKnown.value = false;
      checkingNeighbors.value = false;
      return "failed";
    }
  }

  function reset() {
    sessionToken += 1;
    neighborToken += 1;
    loading.value = false;
    loadFailed.value = false;
    submitting.value = false;
    checkingNeighbors.value = false;
    staleVersion.value = false;
    flowRulesKnown.value = false;
    original.value = undefined;
    originallyEnabled.value = false;
    rejectedIndex.value = undefined;
    currentFlowRules.value = [];
    rule.value = createDnsRule({ flow_id: target.flow_id });
  }

  async function refreshNeighbors(): Promise<NeighborRefreshStatus> {
    const token = sessionToken;
    const flowId = original.value?.flow_id ?? target.flow_id;
    return fetchNeighbors(flowId, token, { syncOriginal: true });
  }

  async function load(): Promise<boolean> {
    const token = ++sessionToken;
    const { flow_id, rule_id, flowRules } = target;
    loadFailed.value = false;
    submitting.value = false;
    staleVersion.value = false;
    original.value = undefined;
    originallyEnabled.value = false;
    rejectedIndex.value = undefined;
    rule.value = createDnsRule({ flow_id });

    const fallbackList = flowRules ? [...flowRules] : [];
    currentFlowRules.value = fallbackList.map((item) =>
      createDnsRule({ ...item, source: cloneRuleSources(item.source) }),
    );
    flowRulesKnown.value = false;

    if (rule_id == null) {
      // New-rule draft is ready immediately; refresh neighbors in background
      // without blocking or resetting subsequent user input.
      loading.value = false;
      await fetchNeighbors(flow_id, token, { fallbackList });
      return token === sessionToken;
    }

    loading.value = true;
    const neighborsPromise = fetchNeighbors(flow_id, token, { fallbackList });
    try {
      const [fetched, neighborsStatus] = await Promise.all([
        getDnsRule(rule_id),
        neighborsPromise,
      ]);
      if (token !== sessionToken) return false;
      const hydrated = createDnsRule({
        ...fetched,
        source: cloneRuleSources(fetched.source),
      });
      original.value = {
        id: hydrated.id,
        flow_id: hydrated.flow_id,
        index: hydrated.index,
      };
      originallyEnabled.value = hydrated.enable;
      rule.value = hydrated;
      if (neighborsStatus !== "stale") {
        currentFlowRules.value = mergeFlowRule(
          currentFlowRules.value,
          hydrated,
        );
      }
      loading.value = false;
      return true;
    } catch {
      if (token !== sessionToken) return false;
      loading.value = false;
      loadFailed.value = true;
      return false;
    }
  }

  async function submit(payload: DnsRuleConfig): Promise<DraftSubmitResult> {
    if (loading.value || loadFailed.value || submitting.value) {
      return { status: "blocked" };
    }
    const token = sessionToken;
    const editId = original.value?.id;
    submitting.value = true;
    try {
      if (editId != null) {
        await updateDnsRule(editId, payload);
      } else {
        await addDnsRules(payload);
      }
      if (token !== sessionToken) {
        return { status: "stale_saved" };
      }
      submitting.value = false;
      return { status: "saved" };
    } catch (error) {
      const networkError = isUnreportedNetworkError(error);
      if (token !== sessionToken) {
        return { status: "stale_failed", networkError };
      }
      const errorId = (error as { error_id?: string } | null)?.error_id;
      if (errorId === "dns_rule.index_conflict") {
        // The interceptor shows the write error. Refresh only neighbors so the
        // draft, including its optimistic lock timestamp, stays untouched.
        const refreshStatus = await fetchNeighbors(payload.flow_id, token, {
          syncOriginal: true,
        });
        if (token !== sessionToken) {
          return { status: "stale_failed", networkError: false };
        }
        if (refreshStatus === "failed") {
          rejectedIndex.value = payload.index;
        }
      } else if (errorId === "config.conflict" && editId != null) {
        staleVersion.value = true;
      }
      submitting.value = false;
      return { status: "failed", networkError };
    }
  }

  return {
    rule,
    currentFlowRules,
    flowRulesKnown,
    originallyEnabled,
    priorityConflict,
    loading,
    loadFailed,
    submitting,
    checkingNeighbors,
    staleVersion,
    getSession,
    load,
    reset,
    refreshNeighbors,
    submit,
  };
}
