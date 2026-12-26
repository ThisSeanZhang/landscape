import { beforeEach, expect, it, vi } from "vitest";
import {
  addDnsRules,
  getDnsRule,
  getFlowDnsRules,
  updateDnsRule,
} from "@landscape-router/types/api/dns-rules/dns-rules";
import { createDnsRule } from "@/lib/dns/rules";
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
});
const neighbor = createDnsRule({
  id: "neighbor",
  index: 1,
  flow_id: 7,
  enable: false,
});
const conflict = { error_id: "dns_rule.index_conflict" };

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(getDnsRule).mockResolvedValue(saved);
});

it("uses the fetched priority for legacy edits even when opened without a flow list", async () => {
  vi.mocked(getFlowDnsRules).mockResolvedValue([
    neighbor,
    { ...neighbor, id: "legacy", index: 0 },
    { ...saved, index: 3 },
  ]);
  const target = { flow_id: 7, rule_id: "saved" as string | null };
  const draft = useDnsRuleDraft(target);
  await draft.load();
  expect(getFlowDnsRules).toHaveBeenCalledWith(7);
  draft.rule.value.index = 1;
  expect(draft.priorityConflict.value).toBe(true);
  draft.rule.value.index = 3;
  expect(draft.priorityConflict.value).toBe(false);
  draft.rule.value.index = 0;
  expect(draft.priorityConflict.value).toBe(false);
  target.rule_id = null;
  await draft.load();
  expect(draft.rule.value.id).toBeUndefined();
  draft.rule.value.index = 0;
  expect(draft.priorityConflict.value).toBe(true);
});

it("refreshes only neighbors silently on 409 and retries with the original version", async () => {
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
  vi.mocked(getFlowDnsRules).mockResolvedValue([
    neighbor,
    { ...saved, update_at: 456 },
  ]);
  expect(await draft.submit(draft.rule.value)).toBe(false);
  expect(getFlowDnsRules).toHaveBeenCalledExactlyOnceWith(7, { silent: true });
  expect(getDnsRule).toHaveBeenCalledTimes(1);
  expect(draft.priorityConflict.value).toBe(true);
  expect(draft.rule.value).toEqual({ ...saved, name: "unsaved", index: 1 });
  draft.rule.value.index = 2;
  expect(draft.priorityConflict.value).toBe(false);
  expect(await draft.submit(draft.rule.value)).toBe(true);
  expect(updateDnsRule).toHaveBeenLastCalledWith("saved", {
    ...saved,
    name: "unsaved",
    index: 2,
  });
});

it("keeps a new draft on failed refresh and leaves version conflicts to the interceptor", async () => {
  const draft = useDnsRuleDraft({ flow_id: 7, flowRules: [] });
  await draft.load();
  draft.rule.value.index = 1;
  vi.mocked(addDnsRules)
    .mockRejectedValueOnce(conflict)
    .mockRejectedValueOnce({ error_id: "config.conflict" });
  vi.mocked(getFlowDnsRules).mockRejectedValueOnce(new Error("offline"));
  expect(await draft.submit(draft.rule.value)).toBe(false);
  expect(draft.rule.value.index).toBe(1);
  expect(draft.priorityConflict.value).toBe(true);
  draft.rule.value.index = 2;
  expect(await draft.submit(draft.rule.value)).toBe(false);
  expect(getFlowDnsRules).toHaveBeenCalledExactlyOnceWith(7, { silent: true });
  expect(draft.priorityConflict.value).toBe(false);
});
