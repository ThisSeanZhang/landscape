import { beforeEach, expect, it, vi } from "vitest";
import {
  addDnsRules,
  getDnsRule,
  getFlowDnsRules,
  updateDnsRule,
} from "@landscape-router/types/api/dns-rules/dns-rules";
import {
  DomainMatchType,
  type DnsRuleConfig,
} from "@landscape-router/types/api/schemas";
import { createDnsRule, getCatchAllSaveWarningReason } from "@/lib/dns/rules";
import { useDnsRuleDraft } from "./useDnsRuleDraft";

vi.mock("@landscape-router/types/api/dns-rules/dns-rules", () => ({
  addDnsRules: vi.fn(),
  getDnsRule: vi.fn(),
  getFlowDnsRules: vi.fn(),
  updateDnsRule: vi.fn(),
}));

const saved = createDnsRule({
  id: "saved",
  index: 0,
  flow_id: 7,
  update_at: 123,
  source: [],
});
const neighbor = createDnsRule({
  id: "neighbor",
  index: 1,
  flow_id: 7,
  enable: false,
});
const conflict = { error_id: "dns_rule.index_conflict" };

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(getDnsRule).mockResolvedValue(saved);
  vi.mocked(getFlowDnsRules).mockResolvedValue([saved]);
});

it("keeps draft isolated from flowRules snapshot so disabling or converting sole catch-all still warns", async () => {
  vi.mocked(getFlowDnsRules).mockResolvedValue([
    neighbor,
    { ...neighbor, id: "legacy", index: 0 },
    { ...saved, index: 3, enable: false },
  ]);
  const target = { flow_id: 7, rule_id: "saved" as string | null };
  const draft = useDnsRuleDraft(target);
  expect(await draft.load()).toBe(true);
  expect(getFlowDnsRules).toHaveBeenCalledWith(7, { silent: true });
  expect(draft.flowRulesKnown.value).toBe(true);
  expect(draft.originallyEnabled.value).toBe(true);

  const flowCopy = draft.currentFlowRules.value.find((r) => r.id === "saved");
  expect(flowCopy).toBeDefined();
  expect(flowCopy).not.toBe(draft.rule.value);

  // Mutate the live reactive draft just like toggling the modal switch and editing sources.
  draft.rule.value.enable = false;
  expect(
    getCatchAllSaveWarningReason({
      isEditing: true,
      originallyCatchAll: true,
      originallyEnabled: draft.originallyEnabled.value,
      nextMatchMode: "catch_all",
      nextEnabled: draft.rule.value.enable,
      ruleId: draft.rule.value.id,
      flowRules: draft.currentFlowRules.value,
      flowRulesKnown: draft.flowRulesKnown.value,
    }),
  ).toBe("losing_last_catchall_by_disable");

  draft.rule.value.enable = true;
  draft.rule.value.source = [
    {
      t: "config",
      match_type: DomainMatchType.domain,
      value: "example.com",
    },
  ];
  expect(
    getCatchAllSaveWarningReason({
      isEditing: true,
      originallyCatchAll: true,
      originallyEnabled: draft.originallyEnabled.value,
      nextMatchMode: "conditional",
      nextEnabled: draft.rule.value.enable,
      ruleId: draft.rule.value.id,
      flowRules: draft.currentFlowRules.value,
      flowRulesKnown: draft.flowRulesKnown.value,
    }),
  ).toBe("losing_last_catchall_by_mode");

  draft.rule.value.index = 1;
  expect(draft.priorityConflict.value).toBe(true);
  draft.rule.value.index = 3;
  expect(draft.priorityConflict.value).toBe(false);
  draft.rule.value.index = 0;
  expect(draft.priorityConflict.value).toBe(false);

  target.rule_id = null;
  expect(await draft.load()).toBe(true);
  expect(draft.rule.value.id).toBeUndefined();
  draft.rule.value.index = 0;
  expect(draft.priorityConflict.value).toBe(true);
});

it("marks flowRulesKnown false when neighbor refresh fails even if stale flowRules were passed", async () => {
  const backupCatchAll = createDnsRule({
    id: "backup",
    index: 10000,
    flow_id: 7,
    enable: true,
    source: [],
  });
  vi.mocked(getFlowDnsRules).mockRejectedValueOnce(new Error("offline"));
  const draft = useDnsRuleDraft({
    flow_id: 7,
    rule_id: "saved",
    flowRules: [saved, backupCatchAll],
  });
  expect(await draft.load()).toBe(true);
  expect(draft.flowRulesKnown.value).toBe(false);

  draft.rule.value.enable = false;
  expect(
    getCatchAllSaveWarningReason({
      isEditing: true,
      originallyCatchAll: true,
      originallyEnabled: draft.originallyEnabled.value,
      nextMatchMode: "catch_all",
      nextEnabled: draft.rule.value.enable,
      ruleId: draft.rule.value.id,
      flowRules: draft.currentFlowRules.value,
      flowRulesKnown: draft.flowRulesKnown.value,
    }),
  ).toBe("losing_last_catchall_by_disable");
});

it("refreshes neighbors silently on 409 when only another rule changed and retries with original version", async () => {
  const draft = useDnsRuleDraft({
    flow_id: 7,
    rule_id: "saved",
    flowRules: [saved],
  });
  await draft.load();
  draft.rule.value.name = "unsaved";
  draft.rule.value.index = 1;
  vi.mocked(updateDnsRule)
    .mockRejectedValueOnce(conflict)
    .mockResolvedValueOnce(saved);
  vi.mocked(getFlowDnsRules).mockResolvedValueOnce([neighbor, saved]);
  expect(await draft.submit(draft.rule.value)).toEqual({
    status: "failed",
    networkError: false,
  });
  expect(draft.staleVersion.value).toBe(false);
  expect(draft.priorityConflict.value).toBe(true);
  expect(draft.rule.value).toEqual({ ...saved, name: "unsaved", index: 1 });

  draft.rule.value.index = 2;
  expect(draft.priorityConflict.value).toBe(false);
  expect(await draft.submit(draft.rule.value)).toEqual({ status: "saved" });
  expect(updateDnsRule).toHaveBeenLastCalledWith("saved", {
    ...saved,
    name: "unsaved",
    index: 2,
  });
});

it("detects concurrent edits to the same rule on 409 without overwriting update_at", async () => {
  const legacyA = createDnsRule({
    id: "saved",
    index: 10,
    flow_id: 7,
    update_at: 123,
  });
  const legacyB = createDnsRule({
    id: "legacy-b",
    index: 10,
    flow_id: 7,
    update_at: 100,
  });
  vi.mocked(getDnsRule).mockResolvedValueOnce(legacyA);
  vi.mocked(getFlowDnsRules)
    .mockResolvedValueOnce([legacyA, legacyB])
    .mockResolvedValueOnce([
      { ...legacyA, index: 30, update_at: 456 },
      legacyB,
    ]);

  const draft = useDnsRuleDraft({
    flow_id: 7,
    rule_id: "saved",
    flowRules: [legacyA, legacyB],
  });
  await draft.load();
  draft.rule.value.name = "edited";
  vi.mocked(updateDnsRule).mockRejectedValueOnce(conflict);

  expect(await draft.submit(draft.rule.value)).toEqual({
    status: "failed",
    networkError: false,
  });
  expect(draft.rule.value.update_at).toBe(123);
  expect(draft.priorityConflict.value).toBe(true);
  expect(draft.staleVersion.value).toBe(true);
});

it("orders overlapping neighbor refreshes and prevents stale recheck from overwriting 409 state", async () => {
  const draft = useDnsRuleDraft({
    flow_id: 7,
    rule_id: "saved",
    flowRules: [saved, neighbor],
  });
  vi.mocked(getFlowDnsRules).mockResolvedValueOnce([saved, neighbor]);
  await draft.load();
  draft.rule.value.name = "kept-draft";
  draft.rule.value.index = 1;
  expect(draft.priorityConflict.value).toBe(true);

  // Two out-of-order manual rechecks: newer resolves free first, older resolves occupied later.
  const firstCheck = deferred<DnsRuleConfig[]>();
  const secondCheck = deferred<DnsRuleConfig[]>();
  vi.mocked(getFlowDnsRules)
    .mockReturnValueOnce(firstCheck.promise)
    .mockReturnValueOnce(secondCheck.promise);
  const p1 = draft.refreshNeighbors();
  const p2 = draft.refreshNeighbors();
  secondCheck.resolve([saved]);
  expect(await p2).toBe("ok");
  expect(draft.priorityConflict.value).toBe(false);
  firstCheck.resolve([saved, neighbor]);
  expect(await p1).toBe("stale");
  expect(draft.priorityConflict.value).toBe(false);
  expect(draft.rule.value.name).toBe("kept-draft");

  // Stale recheck cannot overwrite a fresher 409 conflict refresh.
  const staleCheck = deferred<DnsRuleConfig[]>();
  vi.mocked(getFlowDnsRules)
    .mockReturnValueOnce(staleCheck.promise)
    .mockResolvedValueOnce([saved, neighbor]);
  vi.mocked(updateDnsRule).mockRejectedValueOnce(conflict);
  const bgCheck = draft.refreshNeighbors();
  expect(await draft.submit(draft.rule.value)).toEqual({
    status: "failed",
    networkError: false,
  });
  expect(draft.priorityConflict.value).toBe(true);
  staleCheck.resolve([saved]);
  expect(await bgCheck).toBe("stale");
  expect(draft.priorityConflict.value).toBe(true);

  // Failed manual recheck reports "failed" so the UI can warn the operator.
  vi.mocked(getFlowDnsRules).mockRejectedValueOnce(new Error("offline"));
  expect(await draft.refreshNeighbors()).toBe("failed");
});

it("drops flowRulesKnown while a neighbor refresh is in flight so catch-all edits stay protected", async () => {
  const backupCatchAll = createDnsRule({
    id: "backup",
    index: 10000,
    flow_id: 7,
    enable: true,
    source: [],
  });
  vi.mocked(getFlowDnsRules).mockResolvedValueOnce([saved, backupCatchAll]);
  const draft = useDnsRuleDraft({
    flow_id: 7,
    rule_id: "saved",
    flowRules: [saved, backupCatchAll],
  });
  await draft.load();
  expect(draft.flowRulesKnown.value).toBe(true);

  const pendingRefresh = deferred<DnsRuleConfig[]>();
  vi.mocked(getFlowDnsRules).mockReturnValueOnce(pendingRefresh.promise);
  const refreshPromise = draft.refreshNeighbors();
  expect(draft.checkingNeighbors.value).toBe(true);
  expect(draft.flowRulesKnown.value).toBe(false);

  draft.rule.value.enable = false;
  expect(
    getCatchAllSaveWarningReason({
      isEditing: true,
      originallyCatchAll: true,
      originallyEnabled: draft.originallyEnabled.value,
      nextMatchMode: "catch_all",
      nextEnabled: draft.rule.value.enable,
      ruleId: draft.rule.value.id,
      flowRules: draft.currentFlowRules.value,
      flowRulesKnown: draft.flowRulesKnown.value,
    }),
  ).toBe("losing_last_catchall_by_disable");

  pendingRefresh.resolve([saved, backupCatchAll]);
  expect(await refreshPromise).toBe("ok");
  expect(draft.flowRulesKnown.value).toBe(true);
});

it("isolates overlapping loads, failed loads, and closed sessions from stale responses", async () => {
  const firstGet = deferred<typeof saved>();
  const secondGet = deferred<typeof saved>();
  vi.mocked(getDnsRule)
    .mockReturnValueOnce(firstGet.promise)
    .mockReturnValueOnce(secondGet.promise);
  vi.mocked(getFlowDnsRules).mockResolvedValue([saved]);

  const target = { flow_id: 7, rule_id: "saved" as string | null };
  const draft = useDnsRuleDraft(target);
  const firstLoad = draft.load();
  const secondLoad = draft.load();

  secondGet.resolve({ ...saved, name: "fresh", update_at: 456 });
  expect(await secondLoad).toBe(true);
  draft.rule.value.name = "user-edit";

  firstGet.resolve({ ...saved, name: "stale", update_at: 123 });
  expect(await firstLoad).toBe(false);
  expect(draft.rule.value.name).toBe("user-edit");
  expect(draft.rule.value.update_at).toBe(456);

  // Failed load resets the draft and blocks submission.
  vi.mocked(getDnsRule).mockRejectedValueOnce(new Error("boom"));
  expect(await draft.load()).toBe(false);
  expect(draft.loadFailed.value).toBe(true);
  expect(await draft.submit(draft.rule.value)).toEqual({ status: "blocked" });

  // Stale submit resolving or failing after reset() never closes or clobbers a reopened session.
  vi.mocked(getDnsRule).mockResolvedValueOnce(saved);
  await draft.load();
  const slowPut = deferred<typeof saved>();
  vi.mocked(updateDnsRule).mockReturnValueOnce(slowPut.promise);
  const pendingSubmit = draft.submit(draft.rule.value);
  draft.reset();
  target.rule_id = null;
  await draft.load();
  slowPut.resolve(saved);
  expect(await pendingSubmit).toEqual({ status: "stale_saved" });
  expect(draft.rule.value.id).toBeUndefined();

  // Closed-session network failure still reports networkError so the user is notified.
  const slowFail = deferred<typeof saved>();
  vi.mocked(addDnsRules).mockReturnValueOnce(slowFail.promise);
  const pendingFail = draft.submit(draft.rule.value);
  draft.reset();
  slowFail.reject(new Error("Network Error"));
  expect(await pendingFail).toEqual({
    status: "stale_failed",
    networkError: true,
  });
});

it("reports unreported network errors while keeping structured errors single-toasted", async () => {
  vi.mocked(getFlowDnsRules).mockResolvedValueOnce([]);
  const draft = useDnsRuleDraft({ flow_id: 7, flowRules: [] });
  await draft.load();
  draft.rule.value.index = 1;
  vi.mocked(addDnsRules)
    .mockRejectedValueOnce(conflict)
    .mockRejectedValueOnce(new Error("Network Error"));
  vi.mocked(getFlowDnsRules).mockRejectedValueOnce(new Error("offline"));

  expect(await draft.submit(draft.rule.value)).toEqual({
    status: "failed",
    networkError: false,
  });
  expect(draft.priorityConflict.value).toBe(true);

  draft.rule.value.index = 2;
  expect(await draft.submit(draft.rule.value)).toEqual({
    status: "failed",
    networkError: true,
  });
});
