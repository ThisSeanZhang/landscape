<script setup lang="ts">
import { ref, computed, watch } from "vue";
import { SwitchModeIcon } from "@/icons";
import { trace_flow_match, trace_verdict } from "@/api/network/route/trace";
import { check_domain } from "@/api/dns/service";
import { reset_cache } from "@/api/network/route/cache";
import {
  buildVerdictPlan,
  flowIdForFamily,
  formatL4Proto,
  formatTargetLabel,
  formatWeightPercent,
  mergeVerdictBatchResults,
  type TraceL4Query,
  type TraceSourceAddresses,
  type VerdictPlan,
} from "@/lib/flow/route_trace";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import FlowExhibit from "@/components/flow/FlowExhibit.vue";
import type {
  CacheEntryView,
  FlowMatchResult,
  FlowVerdictResult,
  LanRouteMatchKind,
  RouteCacheLayer,
  RouteTargetKind,
  SingleVerdictResult,
} from "@landscape-router/types/api/schemas";

import { useI18n } from "vue-i18n";

const show = defineModel<boolean>("show", { required: true });

const enrolledDeviceStore = useEnrolledDeviceStore();
const frontEndStore = useFrontEndStore();
const { t } = useI18n();

function formatTargetLabelI18n(
  ifindex: number,
  ifaceName?: string | null,
  kind?: RouteTargetKind,
): string {
  return formatTargetLabel(ifindex, ifaceName, kind, (key) => t(key));
}

// Step 1 state
const selectMode = ref(true);
const selectedDevice = ref<string | null>(null);
const srcIpv4 = ref("");
const srcIpv6 = ref("");
const srcMac = ref("");
const matchLoading = ref(false);
const matchResult = ref<FlowMatchResult | null>(null);

// Step 2 state
const queryMode = ref<"domain" | "ip">("domain");
const domainInput = ref("");
const ipInput = ref("");
const l4Proto = ref<number | null>(null);
const srcPort = ref<number | null>(null);
const dstPort = ref<number | null>(null);
const verdictLoading = ref(false);
const verdictResult = ref<FlowVerdictResult | null>(null);
const resolvedDomain = ref("");
const resetCacheLoading = ref(false);

const l4ProtoOptions = computed(() => [
  { label: t("flow.trace.l4_proto_none"), value: 0 },
  { label: t("flow.trace.l4_proto_tcp"), value: 6 },
  { label: t("flow.trace.l4_proto_udp"), value: 17 },
  { label: t("flow.trace.l4_proto_icmp"), value: 1 },
  { label: t("flow.trace.l4_proto_icmpv6"), value: 58 },
  { label: t("flow.trace.l4_proto_portless"), value: 255 },
]);

const l4HasPorts = computed(
  () =>
    l4Proto.value === 6 ||
    l4Proto.value === 17 ||
    l4Proto.value === 1 ||
    l4Proto.value === 58,
);

function getL4Query(): TraceL4Query | undefined {
  if (!l4Proto.value) return undefined;
  return {
    l4_proto: l4Proto.value,
    src_port: l4HasPorts.value ? (srcPort.value ?? undefined) : undefined,
    dst_port: l4HasPorts.value ? (dstPort.value ?? undefined) : undefined,
  };
}

let sourceRevision = 0;
let matchRequestId = 0;
let verdictRequestId = 0;

const deviceOptions = computed(() =>
  enrolledDeviceStore.bindings
    .filter((d) => d.ipv4 || d.mac)
    .map((d) => ({
      label: `${enrolledDeviceStore.GET_DISPLAY_NAME(d.mac)} (${frontEndStore.MASK_INFO(d.ipv4 || d.mac)})`,
      value: d.mac,
    })),
);

// Whether the flow match button should be enabled
const canMatch = computed(() => {
  return !!srcIpv4.value || !!srcIpv6.value || !!srcMac.value;
});

function clearVerdictState() {
  verdictRequestId += 1;
  verdictLoading.value = false;
  verdictResult.value = null;
  resolvedDomain.value = "";
}

function invalidateSourceTrace() {
  sourceRevision += 1;
  matchRequestId += 1;
  matchLoading.value = false;
  matchResult.value = null;
  clearVerdictState();
}

watch([srcIpv4, srcIpv6, srcMac], invalidateSourceTrace, { flush: "sync" });
watch(
  [domainInput, ipInput, queryMode, l4Proto, srcPort, dstPort],
  clearVerdictState,
  { flush: "sync" },
);

function onDeviceSelect(mac: string | null) {
  selectedDevice.value = mac;
  if (!mac) {
    srcIpv4.value = "";
    srcIpv6.value = "";
    srcMac.value = "";
    return;
  }

  const device = enrolledDeviceStore.bindings.find((d) => d.mac === mac);
  if (!device) {
    selectedDevice.value = null;
    srcIpv4.value = "";
    srcIpv6.value = "";
    srcMac.value = "";
    return;
  }

  srcIpv4.value = device.ipv4 || "";
  srcIpv6.value = device.ipv6 || "";
  srcMac.value = device.mac || "";
}

function getSourceAddresses(): TraceSourceAddresses {
  return {
    ipv4: srcIpv4.value.trim() || undefined,
    ipv6: srcIpv6.value.trim() || undefined,
  };
}

async function doFlowMatch() {
  if (!canMatch.value) return;

  const requestId = ++matchRequestId;
  const requestSourceRevision = sourceRevision;
  const request = {
    src_ipv4: srcIpv4.value.trim() || undefined,
    src_ipv6: srcIpv6.value.trim() || undefined,
    src_mac: srcMac.value.trim() || null,
  };
  matchLoading.value = true;
  matchResult.value = null;
  clearVerdictState();
  try {
    const result = await trace_flow_match(request);
    if (
      requestId === matchRequestId &&
      requestSourceRevision === sourceRevision
    ) {
      matchResult.value = result;
    }
  } finally {
    if (requestId === matchRequestId) {
      matchLoading.value = false;
    }
  }
}

function extractDomain(input: string): string {
  let s = input.trim();
  try {
    return new URL(s).hostname;
  } catch {
    s = s.replace(/\/.*$/, "");
  }
  // Convert IDN (e.g. Chinese domains) to Punycode
  try {
    return new URL("http://" + s).hostname;
  } catch {
    return s;
  }
}

interface VerdictRequestContext {
  requestId: number;
  sourceRevision: number;
  matchResult: FlowMatchResult;
  source: TraceSourceAddresses;
  hasMac: boolean;
}

function beginVerdictRequest(
  currentMatchResult: FlowMatchResult,
): VerdictRequestContext {
  const context = {
    requestId: ++verdictRequestId,
    sourceRevision,
    matchResult: currentMatchResult,
    source: getSourceAddresses(),
    hasMac: !!srcMac.value,
  };
  verdictLoading.value = true;
  verdictResult.value = null;
  resolvedDomain.value = "";
  return context;
}

function isVerdictRequestCurrent(context: VerdictRequestContext): boolean {
  return (
    context.requestId === verdictRequestId &&
    context.sourceRevision === sourceRevision &&
    context.matchResult === matchResult.value
  );
}

async function executeVerdictPlan(
  plan: VerdictPlan,
  totalCount: number,
): Promise<FlowVerdictResult> {
  const batchResults = await Promise.all(
    plan.batches.map(async (batch) => ({
      batch,
      result: await trace_verdict(batch.request),
    })),
  );
  return {
    verdicts: mergeVerdictBatchResults(totalCount, batchResults),
  };
}

function showInvalidIps(invalidIps: string[]): boolean {
  if (invalidIps.length === 0) return false;
  window.$message?.error(
    t("flow.trace.invalid_ip", { ip: invalidIps.join(", ") }),
  );
  return true;
}

async function doVerdictByDomain() {
  const currentMatchResult = matchResult.value;
  if (!domainInput.value || !currentMatchResult) return;
  const domain = extractDomain(domainInput.value);
  if (!domain) return;
  const displayDomain = domainInput.value.trim();
  const context = beginVerdictRequest(currentMatchResult);
  try {
    const ips: string[] = [];
    let dnsFiltered = false;

    // Query A records
    const dnsResultA = await check_domain({
      flow_id: flowIdForFamily(currentMatchResult, "ipv4"),
      domain,
      record_type: "A",
      apply_filter: true,
    });
    if (!isVerdictRequestCurrent(context)) return;
    dnsFiltered ||= dnsResultA.query_filtered === true;
    if (dnsResultA.records) {
      for (const r of dnsResultA.records) {
        if (r.rr_type === "A") {
          ips.push(r.data);
        }
      }
    }

    // MAC-only matching can still determine the IPv6 flow even without a known source IPv6.
    if (context.source.ipv6 || context.hasMac) {
      try {
        const dnsResultAAAA = await check_domain({
          flow_id: flowIdForFamily(currentMatchResult, "ipv6"),
          domain,
          record_type: "AAAA",
          apply_filter: true,
        });
        if (!isVerdictRequestCurrent(context)) return;
        dnsFiltered ||= dnsResultAAAA.query_filtered === true;
        if (dnsResultAAAA.records) {
          for (const r of dnsResultAAAA.records) {
            if (r.rr_type === "AAAA") {
              ips.push(r.data);
            }
          }
        }
      } catch {
        // AAAA query failure is non-fatal
      }
    }

    if (!isVerdictRequestCurrent(context)) return;
    if (ips.length === 0) {
      window.$message?.warning(
        dnsFiltered
          ? t("flow.trace.dns_filtered")
          : t("flow.trace.dns_no_records"),
      );
      return;
    }

    const plan = buildVerdictPlan(
      currentMatchResult,
      context.source,
      ips,
      getL4Query(),
    );
    if (showInvalidIps(plan.invalidIps)) return;
    const result = await executeVerdictPlan(plan, ips.length);
    if (isVerdictRequestCurrent(context)) {
      verdictResult.value = result;
      resolvedDomain.value = displayDomain;
    }
  } finally {
    if (context.requestId === verdictRequestId) {
      verdictLoading.value = false;
    }
  }
}

function parseIpList(input: string): string[] {
  return input
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

async function doVerdictByIp() {
  const currentMatchResult = matchResult.value;
  if (!ipInput.value || !currentMatchResult) return;
  const ips = parseIpList(ipInput.value);
  if (ips.length === 0) return;
  const source = getSourceAddresses();
  const plan = buildVerdictPlan(currentMatchResult, source, ips, getL4Query());
  if (showInvalidIps(plan.invalidIps)) return;

  const context = beginVerdictRequest(currentMatchResult);
  try {
    const result = await executeVerdictPlan(plan, ips.length);
    if (isVerdictRequestCurrent(context)) {
      verdictResult.value = result;
    }
  } finally {
    if (context.requestId === verdictRequestId) {
      verdictLoading.value = false;
    }
  }
}

async function doResetCache() {
  resetCacheLoading.value = true;
  try {
    await reset_cache();
    window.$message?.success(t("flow.trace.cache_cleared"));
  } finally {
    resetCacheLoading.value = false;
  }
}

async function onOpen() {
  await enrolledDeviceStore.UPDATE_INFO();
  if (selectedDevice.value) {
    onDeviceSelect(selectedDevice.value);
  }
}

function isCacheConsistent(v: SingleVerdictResult): boolean {
  return v.cache_consistent;
}

function formatLanKind(kind: LanRouteMatchKind): string {
  switch (kind) {
    case "local_host":
      return t("flow.trace.lan_local_host");
    case "lan_direct":
      return t("flow.trace.lan_direct");
    case "lan_next_hop":
      return t("flow.trace.lan_next_hop");
    default:
      return kind;
  }
}

function formatCacheLayer(layer: RouteCacheLayer): string {
  switch (layer) {
    case "l1":
      return t("flow.trace.cache_layer_l1");
    case "l2":
      return t("flow.trace.cache_layer_l2");
    case "wan_pin":
      return t("flow.trace.cache_layer_wan_pin");
    default:
      return layer;
  }
}

function cacheLayerTagType(
  layer: RouteCacheLayer,
): "default" | "info" | "success" | "warning" | "error" {
  switch (layer) {
    case "l1":
      return "info";
    case "l2":
      return "success";
    case "wan_pin":
      return "warning";
    default:
      return "default";
  }
}

function formatCacheTuple(entry: CacheEntryView): string {
  if (entry.l4_proto == null) return "";
  const proto = formatL4Proto(entry.l4_proto);
  if (entry.l4_proto === 255) return proto;
  return `${proto} ${entry.src_port ?? 0} → ${entry.dst_port ?? 0}`;
}

function formatAction(mark: { action: { t: string }; flow_id: number }) {
  switch (mark.action.t) {
    case "keep_going":
      return t("flow.trace.action_keep_going");
    case "direct":
      return t("flow.trace.action_direct");
    case "drop":
      return t("flow.trace.action_drop");
    case "redirect":
      return t("flow.trace.action_redirect", { flow_id: mark.flow_id });
    default:
      return mark.action.t;
  }
}

function actionTagType(
  mark: { action: { t: string } } | undefined,
): "default" | "info" | "success" | "warning" | "error" {
  if (!mark) return "default";
  switch (mark.action.t) {
    case "direct":
      return "success";
    case "drop":
      return "error";
    case "redirect":
      return "warning";
    default:
      return "info";
  }
}
</script>

<template>
  <n-drawer
    v-model:show="show"
    width="560px"
    placement="right"
    @after-enter="onOpen"
  >
    <n-drawer-content
      :title="t('flow.trace.title')"
      closable
      :native-scrollbar="false"
      body-content-style="padding: 14px 16px"
    >
      <n-flex vertical :size="16">
        <!-- Step 1: Source client -->
        <n-card size="small" :title="t('flow.trace.step1_title')">
          <n-flex vertical :size="8">
            <n-flex :wrap="false" align="center">
              <n-button size="small" @click="selectMode = !selectMode">
                <template #icon>
                  <n-icon><SwitchModeIcon /></n-icon>
                </template>
              </n-button>
              <template v-if="selectMode">
                <n-select
                  :options="deviceOptions"
                  :value="selectedDevice"
                  @update:value="onDeviceSelect"
                  :placeholder="t('flow.trace.select_device_placeholder')"
                  clearable
                  filterable
                  style="flex: 1"
                />
              </template>
              <template v-else>
                <n-input
                  v-model:value="srcIpv4"
                  :placeholder="t('flow.trace.src_ipv4_optional')"
                  style="flex: 1"
                />
              </template>
            </n-flex>
            <template v-if="!selectMode">
              <n-input
                v-model:value="srcIpv6"
                :placeholder="t('flow.trace.src_ipv6_optional')"
              />
              <n-input
                v-model:value="srcMac"
                :placeholder="t('flow.trace.src_mac_optional')"
              />
            </template>
            <n-text
              v-if="selectMode && (srcIpv4 || srcMac)"
              depth="3"
              style="font-size: 12px"
            >
              IPv4:
              {{
                srcIpv4
                  ? frontEndStore.MASK_INFO(srcIpv4)
                  : t("flow.trace.none")
              }}
              &nbsp; IPv6:
              {{
                srcIpv6
                  ? frontEndStore.MASK_INFO(srcIpv6)
                  : t("flow.trace.none")
              }}
              &nbsp; MAC:
              {{
                srcMac ? frontEndStore.MASK_INFO(srcMac) : t("flow.trace.none")
              }}
            </n-text>
            <n-button
              type="primary"
              :loading="matchLoading"
              :disabled="!canMatch"
              @click="doFlowMatch"
              block
              size="small"
            >
              {{ t("flow.trace.match_btn") }}
            </n-button>
          </n-flex>
        </n-card>

        <!-- Flow match result -->
        <n-card
          v-if="matchResult"
          size="small"
          :title="t('flow.trace.match_result_title')"
        >
          <n-descriptions
            :column="1"
            label-placement="left"
            bordered
            size="small"
          >
            <n-descriptions-item :label="t('flow.trace.mac_match')">
              <FlowExhibit
                v-if="matchResult.flow_id_by_mac != null"
                :flow_id="matchResult.flow_id_by_mac"
              />
              <n-tag v-else type="default" size="small">{{
                t("flow.trace.no_match")
              }}</n-tag>
            </n-descriptions-item>
            <n-descriptions-item :label="t('flow.trace.ipv4_match')">
              <FlowExhibit
                v-if="matchResult.flow_id_by_ipv4 != null"
                :flow_id="matchResult.flow_id_by_ipv4"
              />
              <n-tag v-else type="default" size="small">{{
                t("flow.trace.no_match")
              }}</n-tag>
            </n-descriptions-item>
            <n-descriptions-item :label="t('flow.trace.ipv6_match')">
              <FlowExhibit
                v-if="matchResult.flow_id_by_ipv6 != null"
                :flow_id="matchResult.flow_id_by_ipv6"
              />
              <n-tag v-else type="default" size="small">{{
                t("flow.trace.no_match")
              }}</n-tag>
            </n-descriptions-item>
            <n-descriptions-item :label="t('flow.trace.effective_flow_v4')">
              <n-tag
                v-if="matchResult.effective_flow_id_v4 === 0"
                type="info"
                size="small"
                >{{ t("flow.trace.default_flow") }}</n-tag
              >
              <FlowExhibit v-else :flow_id="matchResult.effective_flow_id_v4" />
            </n-descriptions-item>
            <n-descriptions-item :label="t('flow.trace.effective_flow_v6')">
              <n-tag
                v-if="matchResult.effective_flow_id_v6 === 0"
                type="info"
                size="small"
                >{{ t("flow.trace.default_flow") }}</n-tag
              >
              <FlowExhibit v-else :flow_id="matchResult.effective_flow_id_v6" />
            </n-descriptions-item>
          </n-descriptions>
        </n-card>

        <!-- Step 2: Verdict query (shown after flow match) -->
        <template v-if="matchResult">
          <n-card size="small" :title="t('flow.trace.step2_title')">
            <n-flex vertical :size="8">
              <n-radio-group v-model:value="queryMode" size="small">
                <n-radio-button value="domain">{{
                  t("flow.trace.query_domain")
                }}</n-radio-button>
                <n-radio-button value="ip">{{
                  t("flow.trace.query_ip")
                }}</n-radio-button>
              </n-radio-group>

              <!-- Domain mode -->
              <template v-if="queryMode === 'domain'">
                <n-input
                  key="domain"
                  v-model:value="domainInput"
                  :placeholder="t('flow.trace.domain_placeholder')"
                />
                <n-button
                  type="primary"
                  :loading="verdictLoading"
                  :disabled="!domainInput"
                  @click="doVerdictByDomain"
                  block
                  size="small"
                >
                  {{ t("flow.trace.resolve_and_query") }}
                </n-button>
              </template>

              <!-- IP mode -->
              <template v-else>
                <n-input
                  key="ip"
                  v-model:value="ipInput"
                  :placeholder="t('flow.trace.target_ip_placeholder')"
                />
                <n-button
                  type="primary"
                  :loading="verdictLoading"
                  :disabled="!ipInput"
                  @click="doVerdictByIp"
                  block
                  size="small"
                >
                  {{ t("flow.trace.query_btn") }}
                </n-button>
              </template>

              <n-collapse>
                <n-collapse-item :title="t('flow.trace.l4_advanced')" name="l4">
                  <n-flex vertical :size="8">
                    <n-select
                      v-model:value="l4Proto"
                      :options="l4ProtoOptions"
                      :placeholder="t('flow.trace.l4_proto_none')"
                      clearable
                      size="small"
                    />
                    <n-flex v-if="l4HasPorts" :wrap="false" :size="8">
                      <n-input-number
                        v-model:value="srcPort"
                        :min="0"
                        :max="65535"
                        :placeholder="t('flow.trace.src_port')"
                        size="small"
                        style="flex: 1"
                      />
                      <n-input-number
                        v-model:value="dstPort"
                        :min="0"
                        :max="65535"
                        :placeholder="t('flow.trace.dst_port')"
                        size="small"
                        style="flex: 1"
                      />
                    </n-flex>
                  </n-flex>
                </n-collapse-item>
              </n-collapse>
            </n-flex>
          </n-card>
        </template>

        <!-- Verdict results -->
        <template v-if="verdictResult">
          <n-flex align="center" justify="space-between">
            <n-text v-if="resolvedDomain" depth="3" style="font-size: 12px">
              {{
                t("flow.trace.domain_resolved_count", {
                  domain: resolvedDomain,
                  count: verdictResult.verdicts.length,
                })
              }}
            </n-text>
            <span v-else />
            <n-button
              size="tiny"
              tertiary
              type="warning"
              :loading="resetCacheLoading"
              @click="doResetCache"
            >
              {{ t("flow.trace.reset_route_cache") }}
            </n-button>
          </n-flex>
          <n-card
            v-for="(v, idx) in verdictResult.verdicts"
            :key="idx"
            size="small"
            :title="v.dst_ip"
          >
            <n-descriptions
              :column="1"
              label-placement="left"
              bordered
              size="small"
            >
              <n-descriptions-item
                v-if="v.lan_route"
                :label="t('flow.trace.lan_route')"
              >
                <n-flex align="center" :size="6">
                  <n-tag type="info" size="small">
                    {{ formatLanKind(v.lan_route.kind) }}
                  </n-tag>
                  <n-text depth="2" style="font-size: 12px">
                    {{
                      formatTargetLabelI18n(
                        v.lan_route.ifindex,
                        v.lan_route.iface_name,
                      )
                    }}
                  </n-text>
                </n-flex>
              </n-descriptions-item>
              <n-descriptions-item :label="t('flow.trace.ip_rule')">
                <template v-if="v.ip_rule_match">
                  <n-flex align="center" :size="4">
                    <n-tag
                      :type="actionTagType(v.ip_rule_match.mark as any)"
                      size="small"
                    >
                      {{ formatAction(v.ip_rule_match.mark as any) }}
                    </n-tag>
                    <n-text depth="3" style="font-size: 12px">
                      {{
                        t("flow.trace.priority", {
                          priority: v.ip_rule_match.priority,
                        })
                      }}
                    </n-text>
                  </n-flex>
                </template>
                <n-tag v-else type="default" size="small">{{
                  t("flow.trace.no_match")
                }}</n-tag>
              </n-descriptions-item>
              <n-descriptions-item :label="t('flow.trace.dns_rule')">
                <template v-if="v.dns_rule_match">
                  <n-flex align="center" :size="4">
                    <n-tag
                      :type="actionTagType(v.dns_rule_match.mark as any)"
                      size="small"
                    >
                      {{ formatAction(v.dns_rule_match.mark as any) }}
                    </n-tag>
                    <n-text depth="3" style="font-size: 12px">
                      {{
                        t("flow.trace.priority", {
                          priority: v.dns_rule_match.priority,
                        })
                      }}
                    </n-text>
                  </n-flex>
                </template>
                <n-tag v-else type="default" size="small">{{
                  t("flow.trace.no_match")
                }}</n-tag>
              </n-descriptions-item>
              <n-descriptions-item :label="t('flow.trace.final_action')">
                <n-tag
                  :type="actionTagType(v.effective_mark as any)"
                  size="small"
                >
                  {{ formatAction(v.effective_mark as any) }}
                </n-tag>
              </n-descriptions-item>
              <template v-if="v.egress">
                <n-descriptions-item :label="t('flow.trace.egress_flow')">
                  <n-flex align="center" :size="6">
                    <n-tag
                      v-if="v.egress.target_flow_id === 0"
                      type="info"
                      size="small"
                    >
                      {{ t("flow.trace.default_flow") }}
                    </n-tag>
                    <FlowExhibit v-else :flow_id="v.egress.target_flow_id" />
                    <n-tag size="small" :bordered="false" type="default">
                      {{
                        t(`flow.trace.balance_mode_${v.egress.balance_mode.t}`)
                      }}
                    </n-tag>
                  </n-flex>
                </n-descriptions-item>
                <n-descriptions-item :label="t('flow.trace.egress_targets')">
                  <n-tag
                    v-if="v.egress.candidates.length === 0"
                    type="error"
                    size="small"
                  >
                    {{ t("flow.trace.egress_no_target") }}
                  </n-tag>
                  <n-flex v-else vertical :size="4">
                    <n-flex :size="6">
                      <n-tag
                        v-for="(cand, cIdx) in v.egress.candidates"
                        :key="cIdx"
                        :type="cand.selected ? 'success' : 'default'"
                        size="small"
                      >
                        {{
                          formatTargetLabelI18n(
                            cand.ifindex,
                            cand.iface_name,
                            cand.kind,
                          )
                        }}
                        <span v-if="v.egress.balance_mode.t !== 'failover'">
                          ({{ formatWeightPercent(cand.weight_bps) }})
                        </span>
                      </n-tag>
                    </n-flex>
                    <n-text
                      v-if="
                        v.egress.balance_mode.t === 'five_tuple' &&
                        !v.egress.selected_target &&
                        v.egress.candidates.length > 1
                      "
                      depth="3"
                      style="font-size: 12px"
                    >
                      {{ t("flow.trace.egress_five_tuple_hint") }}
                    </n-text>
                  </n-flex>
                </n-descriptions-item>
              </template>
              <n-descriptions-item :label="t('flow.trace.cache')">
                <template v-if="!v.cache || v.cache.entries.length === 0">
                  <n-tag type="default" size="small">{{
                    t("flow.trace.no_cache")
                  }}</n-tag>
                </template>
                <n-flex v-else vertical :size="6">
                  <n-flex align="center" :size="6">
                    <n-tag
                      v-if="v.has_cache"
                      :type="isCacheConsistent(v) ? 'success' : 'warning'"
                      size="small"
                    >
                      {{
                        isCacheConsistent(v)
                          ? t("flow.trace.cache_consistent")
                          : t("flow.trace.cache_inconsistent")
                      }}
                    </n-tag>
                    <n-text depth="3" style="font-size: 12px">
                      {{
                        t("flow.trace.cache_total_count", {
                          count: v.cache.total_entries,
                        })
                      }}
                    </n-text>
                  </n-flex>
                  <n-flex
                    v-for="(entry, eIdx) in v.cache.entries"
                    :key="eIdx"
                    align="center"
                    :size="6"
                  >
                    <n-tag
                      :type="cacheLayerTagType(entry.layer)"
                      size="tiny"
                      :bordered="false"
                    >
                      {{ formatCacheLayer(entry.layer) }}
                    </n-tag>
                    <n-text style="font-size: 12px">
                      {{
                        formatTargetLabelI18n(
                          entry.ifindex,
                          entry.iface_name,
                          entry.kind,
                        )
                      }}
                    </n-text>
                    <n-text
                      v-if="formatCacheTuple(entry)"
                      depth="3"
                      style="font-size: 12px"
                    >
                      {{ formatCacheTuple(entry) }}
                    </n-text>
                    <n-tag v-if="!entry.consistent" type="warning" size="tiny">
                      {{ t("flow.trace.cache_inconsistent") }}
                    </n-tag>
                  </n-flex>
                  <n-text
                    v-if="v.cache.total_entries > v.cache.entries.length"
                    depth="3"
                    style="font-size: 12px"
                  >
                    {{
                      t("flow.trace.cache_more_entries", {
                        count: v.cache.total_entries - v.cache.entries.length,
                      })
                    }}
                  </n-text>
                </n-flex>
              </n-descriptions-item>
            </n-descriptions>
            <n-alert v-if="v.lan_route" type="info" style="margin-top: 8px">
              {{ t("flow.trace.lan_short_circuit_hint") }}
            </n-alert>
            <n-alert
              v-if="v.has_cache && !isCacheConsistent(v)"
              type="warning"
              style="margin-top: 8px"
            >
              {{ t("flow.trace.cache_mismatch_alert") }}
            </n-alert>
          </n-card>
        </template>
      </n-flex>
    </n-drawer-content>
  </n-drawer>
</template>
