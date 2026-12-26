import { describe, expect, it } from "vitest";
import {
  DomainMatchType,
  type DnsRuleConfig,
  type DnsUpstreamConfig,
  type RuleSource,
} from "@landscape-router/types/api/schemas";
import {
  analyzeFlowDnsRules,
  changeUpstreamProtocol,
  cloneRuleSources,
  compareDnsRules,
  createDnsRule,
  getCatchAllSaveWarningReason,
  hasDnsRuleIndexConflict,
  isCatchAllDnsRule,
  isUnreportedNetworkError,
  mergeFlowRule,
  parseRuleSources,
  prepareDnsRuleImport,
  resolveDnsRuleMatchMode,
  validateDnsRuleSource,
  getDnsRuleOrderWarning,
} from "./rules";

const doh: DnsUpstreamConfig = {
  mode: { t: "https", domain: "dns.example.com", http_endpoint: "/dns-query" },
  port: 443,
  ips: ["192.0.2.1"],
  remark: "",
  enable_ip_validation: false,
};

describe("upstream protocol changes", () => {
  it("moves between protocol defaults without altering the original", () => {
    const udp = changeUpstreamProtocol(doh, "plaintext");
    expect(udp.mode).toEqual({ t: "plaintext" });
    expect(udp.port).toBe(53);
    expect(changeUpstreamProtocol(udp, "https").port).toBe(443);
    for (const next of ["tls", "quic"] as const) {
      const encrypted = changeUpstreamProtocol(doh, next);
      expect(encrypted.mode).toEqual({ t: next, domain: "dns.example.com" });
      expect(encrypted.port).toBe(853);
      expect(changeUpstreamProtocol(encrypted, "plaintext").port).toBe(53);
    }
    expect(doh.mode.t).toBe("https");
    expect(doh.port).toBe(443);
  });

  it.each([null, 8443])("preserves port %s across a manual switch", (port) => {
    expect(changeUpstreamProtocol({ ...doh, port }, "plaintext").port).toBe(
      port,
    );
  });
});

const VALID_UPSTREAM_ID = "0195be11-257b-7000-8000-000000000001";
const MISSING_UPSTREAM_ID = "0195be11-257b-7000-8000-000000000099";

function makeRule(overrides: Partial<DnsRuleConfig> = {}): DnsRuleConfig {
  return createDnsRule({
    id: "rule-1",
    index: 100,
    name: "Test Rule",
    enable: true,
    upstream_id: VALID_UPSTREAM_ID,
    source: [
      {
        t: "config",
        match_type: DomainMatchType.domain,
        value: "example.com",
      },
    ],
    ...overrides,
  });
}

describe("DNS catch-all detection and mode resolution", () => {
  it("identifies catch-all rules strictly by empty source list", () => {
    expect(isCatchAllDnsRule(makeRule({ source: [] }))).toBe(true);
    expect(isCatchAllDnsRule(makeRule())).toBe(false);
  });

  it("defaults new rules to conditional mode and existing empty-source rules to catch-all", () => {
    const emptyRule = makeRule({ source: [] });
    const conditionalRule = makeRule();
    expect(resolveDnsRuleMatchMode(emptyRule, true)).toBe("conditional");
    expect(resolveDnsRuleMatchMode(emptyRule, false)).toBe("catch_all");
    expect(resolveDnsRuleMatchMode(conditionalRule, false)).toBe("conditional");
  });

  it("clones rule sources without aliasing original entries", () => {
    const sources: RuleSource[] = [
      { t: "config", match_type: DomainMatchType.domain, value: "example.com" },
      {
        t: "geo_key",
        name: "geosite",
        key: "cn",
        inverse: false,
        attribute_key: null,
      },
    ];
    const cloned = cloneRuleSources(sources);
    expect(cloned).toEqual(sources);
    expect(cloned).not.toBe(sources);
    expect(cloned[0]).not.toBe(sources[0]);
  });
});

describe("validateDnsRuleSource", () => {
  it("rejects invalid or unset priority", () => {
    expect(validateDnsRuleSource(makeRule({ index: -1 }), "conditional")).toBe(
      "invalid_priority",
    );
    expect(
      validateDnsRuleSource(makeRule({ index: Number.NaN }), "catch_all"),
    ).toBe("invalid_priority");
    expect(
      validateDnsRuleSource(
        { ...makeRule(), index: null as unknown as number },
        "catch_all",
      ),
    ).toBe("invalid_priority");
  });

  it("rejects missing or blank upstream_id in both modes", () => {
    expect(
      validateDnsRuleSource(makeRule({ upstream_id: "" }), "conditional"),
    ).toBe("missing_upstream");
    expect(
      validateDnsRuleSource(
        makeRule({ upstream_id: "   ", source: [] }),
        "catch_all",
      ),
    ).toBe("missing_upstream");
  });

  it("allows empty source in catch_all mode when priority and upstream are valid", () => {
    expect(
      validateDnsRuleSource(
        makeRule({ index: 10000, source: [] }),
        "catch_all",
      ),
    ).toBeNull();
  });

  it("rejects empty source list in conditional mode", () => {
    expect(validateDnsRuleSource(makeRule({ source: [] }), "conditional")).toBe(
      "empty_sources",
    );
  });

  it("rejects blank config values including empty Plain keyword", () => {
    expect(
      validateDnsRuleSource(
        makeRule({
          source: [
            { t: "config", match_type: DomainMatchType.plain, value: "" },
          ],
        }),
        "conditional",
      ),
    ).toBe("empty_config_value");

    expect(
      validateDnsRuleSource(
        makeRule({
          source: [
            { t: "config", match_type: DomainMatchType.domain, value: "   " },
          ],
        }),
        "conditional",
      ),
    ).toBe("empty_config_value");
  });

  it("rejects blank geo_key entries in conditional mode", () => {
    expect(
      validateDnsRuleSource(
        makeRule({
          source: [
            {
              t: "geo_key",
              name: "geosite",
              key: "  ",
              inverse: false,
              attribute_key: null,
            },
          ],
        }),
        "conditional",
      ),
    ).toBe("empty_geo_key");
  });

  it("rejects geo_key entries with empty or whitespace-only name even when key is non-empty", () => {
    expect(
      validateDnsRuleSource(
        makeRule({
          source: [
            {
              t: "geo_key",
              name: "",
              key: "example.com",
              inverse: false,
              attribute_key: null,
            },
          ],
        }),
        "conditional",
      ),
    ).toBe("empty_geo_key");

    expect(
      validateDnsRuleSource(
        makeRule({
          source: [
            {
              t: "geo_key",
              name: "   ",
              key: "example.com",
              inverse: false,
              attribute_key: null,
            },
          ],
        }),
        "conditional",
      ),
    ).toBe("empty_geo_key");
  });

  it("accepts valid config and geo_key rules in conditional mode", () => {
    expect(
      validateDnsRuleSource(
        makeRule({
          source: [
            {
              t: "config",
              match_type: DomainMatchType.full,
              value: "example.com",
            },
            {
              t: "geo_key",
              name: "geosite",
              key: "cn",
              inverse: false,
              attribute_key: null,
            },
          ],
        }),
        "conditional",
      ),
    ).toBeNull();
  });
});

describe("analyzeFlowDnsRules", () => {
  it("reports no missing catch-all when the flow has zero rules", () => {
    const analysis = analyzeFlowDnsRules([]);
    expect(analysis.hasRules).toBe(false);
    expect(analysis.missingEnabledCatchAll).toBe(false);
    expect(analysis.enabledCatchAllRules).toEqual([]);
    expect(analysis.shadowedRuleIds.size).toBe(0);
    expect(analysis.isLastEnabledCatchAll("any")).toBe(false);
  });

  it("flags missingEnabledCatchAll when rules exist without an enabled catch-all", () => {
    const conditional = makeRule({ id: "r1", index: 10, enable: true });
    const disabledCatchAll = makeRule({
      id: "r2",
      index: 10000,
      enable: false,
      source: [],
    });
    const analysis = analyzeFlowDnsRules([conditional, disabledCatchAll]);
    expect(analysis.hasRules).toBe(true);
    expect(analysis.missingEnabledCatchAll).toBe(true);
    expect(analysis.enabledCatchAllRules).toEqual([]);
    expect(analysis.isLastEnabledCatchAll("r2")).toBe(false);
    expect(analysis.shadowedRuleIds.size).toBe(0);
  });

  it("identifies the sole enabled catch-all and marks rules after it as shadowed", () => {
    const highPrio = makeRule({ id: "high", index: 5, enable: true });
    const catchAll = makeRule({
      id: "catch",
      index: 10,
      enable: true,
      source: [],
    });
    const lowPrio = makeRule({ id: "low", index: 50, enable: true });
    const disabledLow = makeRule({ id: "low-off", index: 60, enable: false });

    const analysis = analyzeFlowDnsRules([
      lowPrio,
      catchAll,
      highPrio,
      disabledLow,
    ]);
    expect(analysis.missingEnabledCatchAll).toBe(false);
    expect(analysis.isLastEnabledCatchAll("catch")).toBe(true);
    expect(analysis.isLastEnabledCatchAll("high")).toBe(false);
    expect(analysis.shadowedRuleIds.has("low")).toBe(true);
    expect(analysis.shadowedRuleIds.has("high")).toBe(false);
    expect(analysis.shadowedRuleIds.has("catch")).toBe(false);
    expect(analysis.shadowedRuleIds.has("low-off")).toBe(false);
  });

  it("handles multiple catch-all rules and equal-index collisions cleanly", () => {
    const firstCatchAll = makeRule({
      id: "catch-1",
      index: 10,
      enable: true,
      source: [],
    });
    const sameIndexRule = makeRule({ id: "same-idx", index: 10, enable: true });
    const secondCatchAll = makeRule({
      id: "catch-2",
      index: 10000,
      enable: true,
      source: [],
    });

    const analysis = analyzeFlowDnsRules([
      secondCatchAll,
      sameIndexRule,
      firstCatchAll,
    ]);
    expect(analysis.enabledCatchAllRules.map((r) => r.id)).toEqual([
      "catch-1",
      "catch-2",
    ]);
    expect(analysis.isLastEnabledCatchAll("catch-1")).toBe(false);
    expect(analysis.isLastEnabledCatchAll("catch-2")).toBe(false);
    expect(analysis.shadowedRuleIds.has("catch-1")).toBe(false);
    expect(analysis.shadowedRuleIds.has("same-idx")).toBe(true);
    expect(analysis.shadowedRuleIds.has("catch-2")).toBe(true);
  });
});

describe("DNS rule priorities", () => {
  const original = makeRule({ index: 0 });
  const disabled = makeRule({
    id: "disabled",
    index: 0,
    enable: false,
    source: [],
  });
  const occupied = makeRule({ id: "other", index: 10000 });
  const rules = [original, disabled, occupied];

  it("reserves disabled priorities only in the target flow", () => {
    const draft = makeRule({ id: undefined, index: 0, enable: false });
    expect(hasDnsRuleIndexConflict(draft, [disabled])).toBe(true);
    expect(hasDnsRuleIndexConflict({ ...draft, flow_id: 7 }, rules)).toBe(
      false,
    );
    expect(hasDnsRuleIndexConflict(original, rules)).toBe(true);
  });

  it("ignores a stale list entry for the edited rule only", () => {
    const draft = { ...original, index: 3 };
    const stale = { ...draft, name: "before reload" };
    expect(hasDnsRuleIndexConflict(draft, [stale], original)).toBe(false);
    expect(hasDnsRuleIndexConflict(draft, [stale])).toBe(true);
    expect(
      hasDnsRuleIndexConflict(
        draft,
        [stale, { ...disabled, index: 3 }],
        original,
      ),
    ).toBe(true);
  });

  it("allows only the original rule at its original position", () => {
    const draft = { ...original, index: 10000 };
    expect(hasDnsRuleIndexConflict(draft, rules, original)).toBe(true);
    draft.index = 1;
    expect(hasDnsRuleIndexConflict(draft, rules, original)).toBe(false);
    draft.index = 0;
    expect(hasDnsRuleIndexConflict(draft, rules, original)).toBe(false);
    expect(hasDnsRuleIndexConflict(disabled, rules, original)).toBe(true);
    expect(
      hasDnsRuleIndexConflict(
        { ...draft, flow_id: 7 },
        [{ ...disabled, flow_id: 7 }],
        original,
      ),
    ).toBe(true);
  });

  it("lists legacy duplicates once, including disabled rules, without changing catch-all analysis", () => {
    const analysis = analyzeFlowDnsRules([
      occupied,
      { ...occupied, id: "another" },
      disabled,
      original,
      { ...disabled, id: "third" },
    ]);
    expect(analysis.duplicatePriorities).toEqual([0, 10000]);
    expect(analysis.missingEnabledCatchAll).toBe(true);
    expect(analysis.shadowedRuleIds.size).toBe(0);
  });

  it("rejects the entire clipboard batch on a conflict after remapping flows", () => {
    const first = makeRule({ flow_id: 7, index: 42 });
    for (const index of [0, 42]) {
      const second = makeRule({ flow_id: 8, index, enable: false });
      expect(prepareDnsRuleImport([first, second], 0, [disabled])).toEqual({
        error: "index_conflict",
        index,
      });
    }
    expect(first.flow_id).toBe(7);
  });

  it("imports free priorities despite unrelated legacy duplicates and strips source identity", () => {
    const rule = makeRule({
      flow_id: 7,
      id: "source-uuid",
      update_at: 999,
      index: 0xffff_ffff,
    });
    const prepared = prepareDnsRuleImport(
      [rule],
      0,
      [...rules, rule],
      new Set([VALID_UPSTREAM_ID]),
    );
    expect(prepared).toEqual({
      rules: [
        {
          index: 0xffff_ffff,
          name: rule.name,
          enable: rule.enable,
          mark: rule.mark,
          source: rule.source,
          flow_id: 0,
          filter: rule.filter,
          qos: rule.qos,
          upstream_id: VALID_UPSTREAM_ID,
        },
      ],
    });
    expect("id" in (prepared as { rules: DnsRuleConfig[] }).rules[0]).toBe(
      false,
    );
    expect(
      "update_at" in (prepared as { rules: DnsRuleConfig[] }).rules[0],
    ).toBe(false);
  });

  it("rejects missing source, invalid rule sources, unknown upstreams, and priorities outside u32", () => {
    const missingSource = { ...original, source: undefined, sources: [] };
    const emptyMatch = makeRule({
      source: [{ t: "config", match_type: DomainMatchType.full, value: "  " }],
    });
    const nullSource = makeRule({
      source: [null as unknown as RuleSource],
    });
    const badUpstream = makeRule({ upstream_id: "not-a-uuid" });

    for (const input of [
      null,
      {},
      [],
      [null],
      [original, { index: 1 }],
      [missingSource],
      [emptyMatch],
      [nullSource],
      [badUpstream],
    ]) {
      expect(prepareDnsRuleImport(input, 0, [])).toEqual({ error: "invalid" });
    }

    // Explicit empty source array is accepted as an intentional catch-all.
    const explicitCatchAll = makeRule({ index: 5, source: [] });
    expect(
      prepareDnsRuleImport(
        [explicitCatchAll],
        0,
        [],
        new Set([VALID_UPSTREAM_ID]),
      ),
    ).toMatchObject({ rules: [{ index: 5, source: [] }] });

    // Uppercase UUIDs normalize cleanly against lowercase router upstreams.
    const uppercaseUpstreamRule = makeRule({
      index: 6,
      upstream_id: VALID_UPSTREAM_ID.toUpperCase(),
    });
    expect(
      prepareDnsRuleImport(
        [uppercaseUpstreamRule],
        0,
        [],
        new Set([VALID_UPSTREAM_ID]),
      ),
    ).toMatchObject({
      rules: [{ index: 6, upstream_id: VALID_UPSTREAM_ID }],
    });

    // Unknown upstream UUID on the target router is rejected before POST.
    expect(
      prepareDnsRuleImport(
        [makeRule({ upstream_id: MISSING_UPSTREAM_ID })],
        0,
        [],
        new Set([VALID_UPSTREAM_ID]),
      ),
    ).toEqual({ error: "missing_upstream", upstreamId: MISSING_UPSTREAM_ID });

    for (const index of [-2, 0.5, 0x1_0000_0000]) {
      const rule = makeRule({ index });
      expect(validateDnsRuleSource(rule, "conditional")).toBe(
        "invalid_priority",
      );
      expect(prepareDnsRuleImport([rule], 0, [])).toEqual({ error: "invalid" });
    }
  });

  it("validates pasted RuleSource arrays strictly without crashing on null entries", () => {
    expect(
      parseRuleSources([
        { t: "config", match_type: DomainMatchType.full, value: "example.com" },
        { t: "geo_key", name: "geosite", key: "cn" },
      ]),
    ).toEqual([
      { t: "config", match_type: DomainMatchType.full, value: "example.com" },
      {
        t: "geo_key",
        name: "geosite",
        key: "cn",
        inverse: false,
        attribute_key: null,
      },
    ]);
    for (const bad of [
      null,
      {},
      [null],
      [{ t: "config", match_type: "invalid", value: "example.com" }],
      [{ t: "config", match_type: DomainMatchType.full, value: "" }],
      [{ t: "geo_key", name: "geosite", key: "" }],
      [{ t: "unknown" }],
    ]) {
      expect(parseRuleSources(bad)).toBeNull();
    }
  });

  it("distinguishes unreported network failures from structured HTTP errors", () => {
    expect(isUnreportedNetworkError(new Error("Network Error"))).toBe(true);
    expect(isUnreportedNetworkError({ message: "timeout" })).toBe(true);
    expect(
      isUnreportedNetworkError({ error_id: "dns_rule.index_conflict" }),
    ).toBe(false);
    expect(isUnreportedNetworkError({ response: { status: 500 } })).toBe(false);
  });

  it("merges cloned rule state without aliasing the draft and handles disabled catch-alls safely", () => {
    const staleDisabled = makeRule({
      id: "catch",
      enable: false,
      source: [],
    });
    const draft = {
      ...staleDisabled,
      enable: true,
      source: [] as RuleSource[],
    };
    const merged = mergeFlowRule([staleDisabled], draft);
    expect(merged[0]).not.toBe(draft);
    // Simulate real form mutation disabling the draft before checking warnings.
    draft.enable = false;
    draft.source.push({
      t: "config",
      match_type: DomainMatchType.domain,
      value: "example.com",
    });
    expect(merged[0].enable).toBe(true);
    expect(merged[0].source).toEqual([]);
    expect(
      getCatchAllSaveWarningReason({
        isEditing: true,
        originallyCatchAll: true,
        originallyEnabled: true,
        nextMatchMode: "catch_all",
        nextEnabled: false,
        ruleId: "catch",
        flowRules: merged,
      }),
    ).toBe("losing_last_catchall_by_disable");

    expect(
      getCatchAllSaveWarningReason({
        isEditing: true,
        originallyCatchAll: true,
        originallyEnabled: true,
        nextMatchMode: "conditional",
        nextEnabled: true,
        ruleId: "catch",
        flowRules: merged,
      }),
    ).toBe("losing_last_catchall_by_mode");

    // Editing a disabled catch-all without enabling it must not false-warn even when flowRulesKnown is false.
    expect(
      getCatchAllSaveWarningReason({
        isEditing: true,
        originallyCatchAll: true,
        originallyEnabled: false,
        nextMatchMode: "catch_all",
        nextEnabled: false,
        ruleId: "catch",
        flowRules: [staleDisabled],
        flowRulesKnown: false,
      }),
    ).toBeNull();

    // Disabling an originally enabled catch-all with an untrusted flow list warns conservatively.
    expect(
      getCatchAllSaveWarningReason({
        isEditing: true,
        originallyCatchAll: true,
        originallyEnabled: true,
        nextMatchMode: "catch_all",
        nextEnabled: false,
        ruleId: "catch",
        flowRules: [
          makeRule({ id: "catch", enable: true, source: [] }),
          makeRule({ id: "backup", enable: true, source: [] }),
        ],
        flowRulesKnown: false,
      }),
    ).toBe("losing_last_catchall_by_disable");
  });
});

describe("DNS rules with equal priority", () => {
  const smaller = "0195be11-257b-7001-8cc8-39a04a4e3012";
  const larger = "0195be11-257b-7001-9c24-1b71dbe6c98b";

  it.each([true, false])(
    "respects UUID order with the catch-all first: %s",
    (first) => {
      const catchAll = makeRule({
        id: first ? smaller : larger,
        index: 10000,
        source: [],
      });
      const conditional = makeRule({
        id: first ? larger : smaller,
        index: 10000,
      });
      for (const rules of [
        [catchAll, conditional],
        [conditional, catchAll],
      ]) {
        expect(
          analyzeFlowDnsRules(rules).shadowedRuleIds.has(conditional.id!),
        ).toBe(first);
        expect([...rules].sort(compareDnsRules).map((r) => r.id)).toEqual([
          smaller,
          larger,
        ]);
        expect(getDnsRuleOrderWarning(catchAll, "catch_all", rules)).toBe(
          first ? "shadows_others" : null,
        );
        expect(getDnsRuleOrderWarning(conditional, "conditional", rules)).toBe(
          first ? "shadowed" : null,
        );
      }
    },
  );

  it("keeps priority conflicts separate from catch-all order warnings", () => {
    const draft = makeRule({ id: undefined, index: 10000 });
    const other = makeRule({ id: smaller, index: 10000, source: [] });
    expect(getDnsRuleOrderWarning(draft, "catch_all", [other])).toBeNull();
    expect(getDnsRuleOrderWarning(draft, "conditional", [other])).toBeNull();
    expect(
      getDnsRuleOrderWarning(draft, "catch_all", [{ ...other, enable: false }]),
    ).toBeNull();
  });

  it("selects the first of two catch-alls by UUID at priority 10000", () => {
    const rules = [larger, smaller].map((id) =>
      makeRule({ id, index: 10000, source: [] }),
    );
    const analysis = analyzeFlowDnsRules(rules);
    expect(analysis.enabledCatchAllRules.map((r) => r.id)).toEqual([
      smaller,
      larger,
    ]);
    expect([...analysis.shadowedRuleIds]).toEqual([larger]);
  });
});

describe("catch-all save guardrails", () => {
  const defaultCatchAll = makeRule({
    id: "default",
    index: 10000,
    enable: true,
    source: [],
  });
  const backupCatchAll = makeRule({
    id: "backup",
    index: 20000,
    enable: true,
    source: [],
  });
  const specificRule = makeRule({
    id: "specific",
    index: 50,
    enable: true,
  });

  it("warns when a catch-all priority would shadow other enabled rules", () => {
    expect(
      getDnsRuleOrderWarning(
        { id: "new-catch", index: 10, enable: true },
        "catch_all",
        [specificRule, defaultCatchAll],
      ),
    ).toBe("shadows_others");
    expect(
      getDnsRuleOrderWarning(
        { id: "default", index: 10000, enable: true },
        "catch_all",
        [specificRule, defaultCatchAll],
      ),
    ).toBeNull();
    expect(
      getDnsRuleOrderWarning(
        { id: "new-catch", index: 10, enable: false },
        "catch_all",
        [specificRule, defaultCatchAll],
      ),
    ).toBeNull();
    expect(
      getDnsRuleOrderWarning(
        { id: "new-cond", index: 10, enable: true },
        "conditional",
        [specificRule, defaultCatchAll],
      ),
    ).toBeNull();
  });

  it("returns exact warning reason when editing catch-all rules", () => {
    // Switching sole enabled catch-all to conditional
    expect(
      getCatchAllSaveWarningReason({
        isEditing: true,
        originallyCatchAll: true,
        nextMatchMode: "conditional",
        nextEnabled: true,
        ruleId: "default",
        flowRules: [specificRule, defaultCatchAll],
      }),
    ).toBe("losing_last_catchall_by_mode");

    // Disabling sole enabled catch-all
    expect(
      getCatchAllSaveWarningReason({
        isEditing: true,
        originallyCatchAll: true,
        nextMatchMode: "catch_all",
        nextEnabled: false,
        ruleId: "default",
        flowRules: [specificRule, defaultCatchAll],
      }),
    ).toBe("losing_last_catchall_by_disable");

    // Switching catch-all to conditional when another enabled catch-all exists
    expect(
      getCatchAllSaveWarningReason({
        isEditing: true,
        originallyCatchAll: true,
        nextMatchMode: "conditional",
        nextEnabled: true,
        ruleId: "default",
        flowRules: [defaultCatchAll, backupCatchAll],
      }),
    ).toBe("converting_catchall_to_conditional");

    // Keeping sole catch-all enabled in catch_all mode (e.g. changing upstream or name)
    expect(
      getCatchAllSaveWarningReason({
        isEditing: true,
        originallyCatchAll: true,
        nextMatchMode: "catch_all",
        nextEnabled: true,
        ruleId: "default",
        flowRules: [specificRule, defaultCatchAll],
      }),
    ).toBeNull();

    // Creating a brand-new rule never triggers catch-all removal warning
    expect(
      getCatchAllSaveWarningReason({
        isEditing: false,
        originallyCatchAll: false,
        nextMatchMode: "conditional",
        nextEnabled: true,
        ruleId: undefined,
        flowRules: [defaultCatchAll],
      }),
    ).toBeNull();
  });
});
