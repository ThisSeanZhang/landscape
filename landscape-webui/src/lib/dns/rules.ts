import type {
  DnsUpstreamConfig,
  DnsRuleConfig,
  RuleSource,
} from "@landscape-router/types/api/schemas";
import { createFlowMark } from "@/lib/flow/default_value";

export type DnsRuleMatchMode = "conditional" | "catch_all";

export type DnsRuleValidationError =
  | "invalid_priority"
  | "missing_upstream"
  | "empty_sources"
  | "empty_config_value"
  | "empty_geo_key";

export type CatchAllSaveWarningReason =
  | "losing_last_catchall_by_mode"
  | "losing_last_catchall_by_disable"
  | "converting_catchall_to_conditional";

export interface FlowDnsRuleAnalysis {
  hasRules: boolean;
  duplicatePriorities: number[];
  enabledCatchAllRules: DnsRuleConfig[];
  missingEnabledCatchAll: boolean;
  shadowedRuleIds: Set<string>;
  isLastEnabledCatchAll: (ruleId?: string | null) => boolean;
}

export const UPSTREAM_OPTIONS = [
  {
    label: "UDP",
    value: "plaintext",
    defaultPort: 53,
  },
  {
    label: "DoH",
    value: "https",
    defaultPort: 443,
  },
  {
    label: "DoT",
    value: "tls",
    defaultPort: 853,
  },
  {
    label: "DoQ",
    value: "quic",
    defaultPort: 853,
  },
] satisfies {
  label: string;
  value: DnsUpstreamConfig["mode"]["t"];
  defaultPort: number;
}[];

export function changeUpstreamProtocol(
  rule: DnsUpstreamConfig,
  next: DnsUpstreamConfig["mode"]["t"],
): DnsUpstreamConfig {
  if (rule.mode.t === next) return rule;
  const previous = UPSTREAM_OPTIONS.find(
    (option) => option.value === rule.mode.t,
  );
  const selected = UPSTREAM_OPTIONS.find((option) => option.value === next);
  const port =
    previous && selected && rule.port === previous.defaultPort
      ? selected.defaultPort
      : rule.port;
  const domain = rule.mode.t === "plaintext" ? "" : rule.mode.domain;
  let mode: DnsUpstreamConfig["mode"];
  switch (next) {
    case "plaintext":
      mode = { t: next };
      break;
    case "https":
      mode = { t: next, domain, http_endpoint: null };
      break;
    default:
      mode = { t: next, domain };
  }
  return { ...rule, mode, port };
}

export function upstream_mode_exhibit_name(mode: string): string {
  for (const each of UPSTREAM_OPTIONS) {
    if (each.value === mode) {
      return each.label;
    }
  }
  return mode;
}

export function createDnsRule(obj: Partial<DnsRuleConfig> = {}): DnsRuleConfig {
  return {
    id: obj?.id,
    index: obj?.index ?? -1,
    name: obj?.name ?? "",
    enable: obj?.enable ?? true,
    mark: createFlowMark(obj?.mark),
    source: obj?.source ?? [],
    flow_id: obj?.flow_id ?? 0,
    filter: obj?.filter ?? "unfilter",
    qos: obj?.qos ?? null,
    update_at: obj?.update_at,
    upstream_id: obj?.upstream_id ?? "",
  };
}

export function isCatchAllDnsRule(
  rule: Pick<DnsRuleConfig, "source">,
): boolean {
  return (rule.source?.length ?? 0) === 0;
}

export function resolveDnsRuleMatchMode(
  rule: Pick<DnsRuleConfig, "source">,
  isNew: boolean,
): DnsRuleMatchMode {
  if (isNew) return "conditional";
  return isCatchAllDnsRule(rule) ? "catch_all" : "conditional";
}

export function cloneRuleSources(sources: RuleSource[]): RuleSource[] {
  return sources.map((item) => ({ ...item }));
}

function isValidDnsRuleIndex(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= 0xffff_ffff
  );
}

export type DnsRulePosition = Pick<DnsRuleConfig, "id" | "flow_id" | "index">;

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_DOMAIN_MATCH_TYPES = new Set<string>([
  "plain",
  "regex",
  "domain",
  "full",
]);

export function parseRuleSources(value: unknown): RuleSource[] | null {
  if (!Array.isArray(value)) return null;
  const parsed: RuleSource[] = [];
  for (const item of value) {
    if (item == null || typeof item !== "object" || Array.isArray(item)) {
      return null;
    }
    const candidate = item as Record<string, unknown>;
    if (candidate.t === "config") {
      if (
        typeof candidate.match_type !== "string" ||
        !VALID_DOMAIN_MATCH_TYPES.has(candidate.match_type) ||
        typeof candidate.value !== "string" ||
        candidate.value.trim() === ""
      ) {
        return null;
      }
      parsed.push({
        t: "config",
        match_type: candidate.match_type as Extract<
          RuleSource,
          { t: "config" }
        >["match_type"],
        value: candidate.value,
      });
    } else if (candidate.t === "geo_key") {
      if (
        typeof candidate.name !== "string" ||
        candidate.name.trim() === "" ||
        typeof candidate.key !== "string" ||
        candidate.key.trim() === "" ||
        (candidate.inverse !== undefined &&
          typeof candidate.inverse !== "boolean") ||
        (candidate.attribute_key !== undefined &&
          candidate.attribute_key !== null &&
          typeof candidate.attribute_key !== "string")
      ) {
        return null;
      }
      parsed.push({
        t: "geo_key",
        name: candidate.name,
        key: candidate.key,
        inverse: candidate.inverse ?? false,
        attribute_key: candidate.attribute_key ?? null,
      });
    } else {
      return null;
    }
  }
  return parsed;
}

export function isUnreportedNetworkError(error: unknown): boolean {
  if (error == null || typeof error !== "object") return true;
  if ("error_id" in error) return false;
  if (
    "response" in error &&
    (error as { response?: unknown }).response != null
  ) {
    return false;
  }
  return true;
}

export function mergeFlowRule(
  flowRules: DnsRuleConfig[],
  rule: DnsRuleConfig,
): DnsRuleConfig[] {
  if (!rule.id) return [...flowRules];
  // Deep-clone mutable nested fields so later draft edits never mutate snapshots.
  const snapshot = createDnsRule({
    ...rule,
    mark: { ...rule.mark, action: { ...rule.mark.action } },
    source: cloneRuleSources(rule.source),
  });
  const index = flowRules.findIndex((item) => item.id === snapshot.id);
  if (index === -1) return [...flowRules, snapshot];
  const next = [...flowRules];
  next[index] = snapshot;
  return next;
}

export function hasDnsRuleIndexConflict(
  rule: DnsRulePosition,
  flowRules: DnsRuleConfig[],
  original?: DnsRulePosition,
): boolean {
  const editingOriginal =
    original?.id &&
    rule.id === original.id &&
    rule.flow_id === original.flow_id;
  if (editingOriginal && rule.index === original.index) return false;

  // The flow list may predate the individual rule fetched for editing.
  return flowRules.some(
    (other) =>
      other.flow_id === rule.flow_id &&
      other.index === rule.index &&
      (!editingOriginal || other.id !== rule.id),
  );
}

export function prepareDnsRuleImport(
  value: unknown,
  flowId: number,
  existing: DnsRuleConfig[],
  validUpstreamIds?: ReadonlySet<string>,
):
  | { rules: DnsRuleConfig[] }
  | { error: "invalid" }
  | { error: "missing_upstream"; upstreamId: string }
  | { error: "index_conflict"; index: number } {
  if (!Array.isArray(value) || !value.length) {
    return { error: "invalid" };
  }
  const normalizedUpstreams = validUpstreamIds
    ? new Set([...validUpstreamIds].map((id) => id.trim().toLowerCase()))
    : undefined;
  const rules: DnsRuleConfig[] = [];
  for (const item of value) {
    if (item == null || typeof item !== "object" || Array.isArray(item)) {
      return { error: "invalid" };
    }
    const candidate = item as Record<string, unknown>;
    if (
      !isValidDnsRuleIndex(candidate.index) ||
      typeof candidate.name !== "string" ||
      typeof candidate.enable !== "boolean" ||
      typeof candidate.upstream_id !== "string" ||
      !UUID_RE.test(candidate.upstream_id.trim()) ||
      !Array.isArray(candidate.source)
    ) {
      return { error: "invalid" };
    }
    const parsedSources = parseRuleSources(candidate.source);
    if (parsedSources === null) {
      return { error: "invalid" };
    }
    const upstreamId = candidate.upstream_id.trim().toLowerCase();
    if (normalizedUpstreams && !normalizedUpstreams.has(upstreamId)) {
      return { error: "missing_upstream", upstreamId };
    }
    // Strip source identity and revision metadata so clipboard paste always creates new copies.
    const {
      id: _id,
      update_at: _updateAt,
      ...rest
    } = candidate as unknown as DnsRuleConfig;
    rules.push({
      ...rest,
      flow_id: flowId,
      upstream_id: upstreamId,
      source: parsedSources,
    });
  }
  const taken = new Set(
    existing
      .filter((rule) => rule.flow_id === flowId)
      .map((rule) => rule.index),
  );
  for (const { index } of rules) {
    if (taken.has(index)) return { error: "index_conflict", index };
    taken.add(index);
  }
  return { rules };
}

export function validateDnsRuleSource(
  rule: Pick<DnsRuleConfig, "index" | "upstream_id" | "source">,
  matchMode: DnsRuleMatchMode,
): DnsRuleValidationError | null {
  if (!isValidDnsRuleIndex(rule.index)) {
    return "invalid_priority";
  }

  if (!rule.upstream_id || rule.upstream_id.trim() === "") {
    return "missing_upstream";
  }

  if (matchMode === "catch_all") {
    return null;
  }

  const sources = rule.source ?? [];
  if (sources.length === 0) {
    return "empty_sources";
  }

  for (const item of sources) {
    if (item.t === "config") {
      if (!item.value || item.value.trim() === "") {
        return "empty_config_value";
      }
    } else if (item.t === "geo_key") {
      if (
        !item.name ||
        item.name.trim() === "" ||
        !item.key ||
        item.key.trim() === ""
      ) {
        return "empty_geo_key";
      }
    }
  }

  return null;
}

// The API returns canonical UUID strings, whose lexical order matches Rust Uuid.
export function compareDnsRules(
  a: Pick<DnsRuleConfig, "id" | "index">,
  b: Pick<DnsRuleConfig, "id" | "index">,
): number {
  if (a.index !== b.index) return a.index - b.index;
  if (!a.id || !b.id || a.id === b.id) return 0;
  return a.id < b.id ? -1 : 1;
}

export function analyzeFlowDnsRules(
  rules: DnsRuleConfig[],
): FlowDnsRuleAnalysis {
  const hasRules = rules.length > 0;
  const priorities = new Set<number>();
  const duplicates = new Set<number>();
  for (const { index } of rules) {
    if (priorities.has(index)) duplicates.add(index);
    priorities.add(index);
  }
  const enabledCatchAllRules = rules
    .filter((rule) => rule.enable && isCatchAllDnsRule(rule))
    .sort(compareDnsRules);

  const missingEnabledCatchAll = hasRules && enabledCatchAllRules.length === 0;
  const shadowedRuleIds = new Set<string>();

  if (enabledCatchAllRules.length > 0) {
    const earliestCatchAll = enabledCatchAllRules[0];
    for (const rule of rules) {
      if (!rule.enable || !rule.id) continue;
      if (compareDnsRules(rule, earliestCatchAll) > 0) {
        shadowedRuleIds.add(rule.id);
      }
    }
  }

  const isLastEnabledCatchAll = (ruleId?: string | null): boolean => {
    if (!ruleId || enabledCatchAllRules.length !== 1) return false;
    return enabledCatchAllRules[0].id === ruleId;
  };

  return {
    hasRules,
    duplicatePriorities: [...duplicates].sort((a, b) => a - b),
    enabledCatchAllRules,
    missingEnabledCatchAll,
    shadowedRuleIds,
    isLastEnabledCatchAll,
  };
}

export function getDnsRuleOrderWarning(
  rule: Pick<DnsRuleConfig, "id" | "index" | "enable">,
  matchMode: DnsRuleMatchMode,
  flowRules: DnsRuleConfig[],
): "shadowed" | "shadows_others" | null {
  if (!rule.enable || !isValidDnsRuleIndex(rule.index)) {
    return null;
  }

  const others = flowRules.filter(
    (other) => other.enable && (!rule.id || other.id !== rule.id),
  );
  if (
    others.some(
      (other) => isCatchAllDnsRule(other) && compareDnsRules(other, rule) < 0,
    )
  ) {
    return "shadowed";
  }
  if (
    matchMode === "catch_all" &&
    others.some((other) => compareDnsRules(rule, other) < 0)
  ) {
    return "shadows_others";
  }
  return null;
}

export function getCatchAllSaveWarningReason(params: {
  isEditing: boolean;
  originallyCatchAll: boolean;
  originallyEnabled?: boolean;
  nextMatchMode: DnsRuleMatchMode;
  nextEnabled: boolean;
  ruleId?: string | null;
  flowRules: DnsRuleConfig[];
  flowRulesKnown?: boolean;
}): CatchAllSaveWarningReason | null {
  const {
    isEditing,
    originallyCatchAll,
    originallyEnabled,
    nextMatchMode,
    nextEnabled,
    ruleId,
    flowRules,
    flowRulesKnown = true,
  } = params;

  if (!isEditing || !originallyCatchAll) {
    return null;
  }

  const analysis = analyzeFlowDnsRules(flowRules);
  const wasEnabled =
    originallyEnabled ??
    (ruleId != null
      ? flowRules.some((rule) => rule.id === ruleId && rule.enable)
      : false);
  const hasOtherEnabledCatchAll = analysis.enabledCatchAllRules.some(
    (rule) => rule.id !== ruleId,
  );
  // Only an originally enabled catch-all can remove live coverage. Without a
  // trusted flow list, assume no other enabled catch-all exists.
  const isLastEnabled =
    wasEnabled && (!flowRulesKnown || !hasOtherEnabledCatchAll);

  if (nextMatchMode === "conditional") {
    return isLastEnabled
      ? "losing_last_catchall_by_mode"
      : "converting_catchall_to_conditional";
  }

  if (isLastEnabled && !nextEnabled) {
    return "losing_last_catchall_by_disable";
  }

  return null;
}
