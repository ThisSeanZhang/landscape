import { isIPv4, isIPv6 } from "is-ip";
import type {
  FlowMatchResult,
  FlowVerdictRequest,
  FlowVerdictResult,
  RouteTargetKind,
  SingleVerdictResult,
} from "@landscape-router/types/api/schemas";

export type TraceIpFamily = "ipv4" | "ipv6";

export interface TraceSourceAddresses {
  ipv4?: string;
  ipv6?: string;
}

export interface TraceL4Query {
  l4_proto?: number;
  src_port?: number;
  dst_port?: number;
}

export interface VerdictBatch {
  family: TraceIpFamily;
  indices: number[];
  request: FlowVerdictRequest;
}

export interface VerdictPlan {
  batches: VerdictBatch[];
  invalidIps: string[];
}

export interface VerdictBatchResult {
  batch: VerdictBatch;
  result: FlowVerdictResult;
}

export function flowIdForFamily(
  matchResult: FlowMatchResult,
  family: TraceIpFamily,
): number {
  return family === "ipv4"
    ? matchResult.effective_flow_id_v4
    : matchResult.effective_flow_id_v6;
}

export function buildVerdictPlan(
  matchResult: FlowMatchResult,
  source: TraceSourceAddresses,
  ips: string[],
  l4?: TraceL4Query,
): VerdictPlan {
  const entries: Record<TraceIpFamily, Array<{ ip: string; index: number }>> = {
    ipv4: [],
    ipv6: [],
  };
  const invalidIps: string[] = [];

  ips.forEach((ip, index) => {
    if (isIPv4(ip)) {
      entries.ipv4.push({ ip, index });
    } else if (isIPv6(ip)) {
      entries.ipv6.push({ ip, index });
    } else {
      invalidIps.push(ip);
    }
  });

  const l4Fields: Partial<FlowVerdictRequest> =
    l4 && l4.l4_proto !== undefined && l4.l4_proto > 0
      ? {
          l4_proto: l4.l4_proto,
          ...(l4.src_port !== undefined ? { src_port: l4.src_port } : {}),
          ...(l4.dst_port !== undefined ? { dst_port: l4.dst_port } : {}),
        }
      : {};

  const batches: VerdictBatch[] = [];
  if (entries.ipv4.length > 0) {
    batches.push({
      family: "ipv4",
      indices: entries.ipv4.map(({ index }) => index),
      request: {
        flow_id: flowIdForFamily(matchResult, "ipv4"),
        src_ipv4: source.ipv4 || undefined,
        dst_ips: entries.ipv4.map(({ ip }) => ip),
        ...l4Fields,
      },
    });
  }
  if (entries.ipv6.length > 0) {
    batches.push({
      family: "ipv6",
      indices: entries.ipv6.map(({ index }) => index),
      request: {
        flow_id: flowIdForFamily(matchResult, "ipv6"),
        src_ipv6: source.ipv6 || undefined,
        dst_ips: entries.ipv6.map(({ ip }) => ip),
        ...l4Fields,
      },
    });
  }

  return { batches, invalidIps };
}

export function formatWeightPercent(weightBps: number): string {
  const pct = weightBps / 100;
  return Number.isInteger(pct) ? `${pct}%` : `${pct.toFixed(1)}%`;
}

export function formatL4Proto(proto?: number | null): string {
  switch (proto) {
    case 6:
      return "TCP";
    case 17:
      return "UDP";
    case 1:
      return "ICMP";
    case 58:
      return "ICMPv6";
    case 255:
      return "Portless";
    default:
      return proto != null ? `Proto ${proto}` : "";
  }
}

export function targetKindI18nKey(kind?: RouteTargetKind): string | null {
  if (kind === "third_party_container")
    return "flow.trace.target_third_party_container";
  if (kind === "native_container") return "flow.trace.target_native_container";
  return null;
}

export function formatTargetLabel(
  ifindex: number,
  ifaceName?: string | null,
  kind?: RouteTargetKind,
  translate?: (key: string) => string,
): string {
  const base = ifaceName || `if#${ifindex}`;
  const key = targetKindI18nKey(kind);
  if (!key || !translate) return base;
  return `${base} (${translate(key)})`;
}

export function mergeVerdictBatchResults(
  totalCount: number,
  batchResults: VerdictBatchResult[],
): SingleVerdictResult[] {
  const merged: Array<SingleVerdictResult | undefined> = Array(totalCount);

  for (const { batch, result } of batchResults) {
    batch.indices.forEach((originalIndex, batchIndex) => {
      merged[originalIndex] = result.verdicts[batchIndex];
    });
  }

  return merged.filter(
    (verdict): verdict is SingleVerdictResult => verdict !== undefined,
  );
}
