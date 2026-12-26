import type {
  DnsUpstreamConfig,
  DNSRuleConfig,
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
  enabledCatchAllRules: DNSRuleConfig[];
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

export function createDnsRule(obj: Partial<DNSRuleConfig> = {}): DNSRuleConfig {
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
  rule: Pick<DNSRuleConfig, "source">,
): boolean {
  return (rule.source?.length ?? 0) === 0;
}

export function resolveDnsRuleMatchMode(
  rule: Pick<DNSRuleConfig, "source">,
  isNew: boolean,
): DnsRuleMatchMode {
  if (isNew) return "conditional";
  return isCatchAllDnsRule(rule) ? "catch_all" : "conditional";
}

export function cloneRuleSources(sources: RuleSource[]): RuleSource[] {
  return sources.map((item) => ({ ...item }));
}

export function validateDnsRuleSource(
  rule: Pick<DNSRuleConfig, "index" | "upstream_id" | "source">,
  matchMode: DnsRuleMatchMode,
): DnsRuleValidationError | null {
  if (
    rule.index == null ||
    typeof rule.index !== "number" ||
    Number.isNaN(rule.index) ||
    rule.index === -1
  ) {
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
  a: Pick<DNSRuleConfig, "id" | "index">,
  b: Pick<DNSRuleConfig, "id" | "index">,
): number {
  if (a.index !== b.index) return a.index - b.index;
  if (!a.id || !b.id || a.id === b.id) return 0;
  return a.id < b.id ? -1 : 1;
}

export function analyzeFlowDnsRules(
  rules: DNSRuleConfig[],
): FlowDnsRuleAnalysis {
  const hasRules = rules.length > 0;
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
    enabledCatchAllRules,
    missingEnabledCatchAll,
    shadowedRuleIds,
    isLastEnabledCatchAll,
  };
}

export function getDnsRuleOrderWarning(
  rule: Pick<DNSRuleConfig, "id" | "index" | "enable">,
  matchMode: DnsRuleMatchMode,
  flowRules: DNSRuleConfig[],
): "priority_tie" | "shadowed" | "shadows_others" | null {
  if (!rule.enable || !Number.isFinite(rule.index) || rule.index === -1) {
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
  // New rules get their UUID on save. A tie alone cannot predict the winner.
  if (!rule.id && others.some((other) => other.index === rule.index)) {
    return "priority_tie";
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
  nextMatchMode: DnsRuleMatchMode;
  nextEnabled: boolean;
  ruleId?: string | null;
  flowRules: DNSRuleConfig[];
}): CatchAllSaveWarningReason | null {
  const {
    isEditing,
    originallyCatchAll,
    nextMatchMode,
    nextEnabled,
    ruleId,
    flowRules,
  } = params;

  if (!isEditing || !originallyCatchAll) {
    return null;
  }

  const analysis = analyzeFlowDnsRules(flowRules);
  const isLastEnabled = analysis.isLastEnabledCatchAll(ruleId);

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
