import { computed, ref } from "vue";
import type { DnsRuleConfig } from "@landscape-router/types/api/schemas";
import {
  addDnsRules,
  getDnsRule,
  getFlowDnsRules,
  updateDnsRule,
} from "@landscape-router/types/api/dns-rules/dns-rules";
import {
  createDnsRule,
  hasDnsRuleIndexConflict,
  type DnsRulePosition,
} from "@/lib/dns/rules";

interface DraftTarget {
  flow_id: number;
  rule_id?: string | null;
  flowRules?: DnsRuleConfig[];
}

export function useDnsRuleDraft(target: DraftTarget) {
  const rule = ref(createDnsRule());
  const currentFlowRules = ref<DnsRuleConfig[]>([]);
  const original = ref<DnsRulePosition>();
  const rejectedIndex = ref<number>();
  const priorityConflict = computed(
    () =>
      rejectedIndex.value === rule.value.index ||
      hasDnsRuleIndexConflict(
        rule.value,
        currentFlowRules.value,
        original.value,
      ),
  );

  async function load() {
    const { flow_id, rule_id, flowRules } = target;
    original.value = undefined;
    rejectedIndex.value = undefined;
    currentFlowRules.value = flowRules
      ? [...flowRules]
      : await getFlowDnsRules(flow_id).catch(() => []);
    if (rule_id == null) {
      rule.value = createDnsRule({ flow_id });
      return;
    }
    const fetched = await getDnsRule(rule_id);
    original.value = {
      id: fetched.id,
      flow_id: fetched.flow_id,
      index: fetched.index,
    };
    rule.value = createDnsRule(fetched);
  }

  async function submit(payload: DnsRuleConfig) {
    try {
      if (target.rule_id != null) {
        await updateDnsRule(target.rule_id, payload);
      } else {
        await addDnsRules(payload);
      }
      return true;
    } catch (error) {
      // The interceptor shows the write error. Only refresh neighbors so the
      // draft, including its optimistic lock timestamp, stays untouched.
      if (
        (error as { error_id?: string } | null)?.error_id ===
        "dns_rule.index_conflict"
      ) {
        try {
          currentFlowRules.value = await getFlowDnsRules(payload.flow_id, {
            silent: true,
          });
          rejectedIndex.value = undefined;
        } catch {
          rejectedIndex.value = payload.index;
        }
      }
      return false;
    }
  }

  return { rule, currentFlowRules, priorityConflict, load, submit };
}
