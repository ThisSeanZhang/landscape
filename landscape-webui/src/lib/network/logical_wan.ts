import type { ServiceEditorKey } from "./services";
import type { NetDev } from "./dev";
import { healthFamilies, wanLinkEnabled, type WanLink } from "./wan/wan_link";
import type {
  ServiceStatus,
  WanLinkHealthStatus,
  WanLinkStatus,
} from "@landscape-router/types/api/schemas";

export type LoadState = "pending" | "ready" | "failed";

export const wanStateTone = {
  disabled: "default",
  unknown: "default",
  loading: "default",
  missing: "error",
  no_carrier: "error",
  starting: "info",
  dialing: "info",
  stopping: "info",
  stopped: "default",
  failed: "error",
  dial_failed: "error",
  connected: "success",
} as const;

export type LogicalWanState = keyof typeof wanStateTone;

export function wanConnectionState(
  link: WanLink,
  dev: NetDev | undefined,
  status: WanLinkStatus | undefined,
  hasRoute: boolean,
  devices: LoadState = "ready",
  statuses: LoadState = "ready",
): LogicalWanState {
  if (!wanLinkEnabled(link)) return "disabled";
  if (devices !== "ready") return devices === "pending" ? "loading" : "unknown";
  if (!dev?.present) return "missing";
  if (dev.carrier === false) return "no_carrier";
  if (statuses !== "ready")
    return statuses === "pending" ? "loading" : "unknown";
  if (!status?.session) return hasRoute ? "connected" : "unknown";
  const ppp = link.session.kind.t !== "ethernet";
  const session = status.session.t;
  if (session === "failed") return ppp ? "dial_failed" : "failed";
  if (session === "stopping") return "stopping";
  if (session === "staring") return ppp ? "dialing" : "starting";
  if (status.state === "failed") return "failed";
  // A degraded link may still be draining its services after losing the session.
  if (session !== "running") return "stopped";
  if (status.state === "starting") return "starting";
  if (status.state === "running" || status.state === "degraded")
    return "connected";
  return "stopped";
}

export interface WanIssue {
  editor?: ServiceEditorKey;
  key:
    | "wr_disabled"
    | "wr_missing"
    | "wr_failed"
    | "wr_stopped"
    | "wr_unknown"
    | "waiting_ppp"
    | "health"
    | "service"
    | "ipv4"
    | "pd";
  tone: "warning" | "error" | "info" | "default";
  params: Record<string, string>;
}

export function wanIssues(
  link: WanLink,
  state: LogicalWanState,
  status: WanLinkStatus | undefined,
  pppPresent: boolean,
  wr: ServiceStatus | undefined,
  wrLoad: LoadState,
  health: { IPv4?: WanLinkHealthStatus; IPv6?: WanLinkHealthStatus },
): WanIssue[] {
  const issues: WanIssue[] = [];
  const iface = link.section_iface_name();
  if (
    link.ppp_iface_name &&
    !pppPresent &&
    (state === "dialing" || state === "connected")
  ) {
    return [{ key: "waiting_ppp", tone: "info", params: { iface } }];
  }
  if (state !== "connected" && state !== "failed") return issues;
  if (state === "connected") {
    // Only a successful service inventory can establish that WR is absent.
    if (wrLoad === "failed") {
      issues.push({ key: "wr_unknown", tone: "default", params: { iface } });
    } else if (wrLoad === "ready") {
      const params = { iface };
      switch (wr?.t) {
        case undefined:
          issues.push({
            key: "wr_missing",
            editor: "route_wan",
            tone: "warning",
            params,
          });
          break;
        case "disabled":
          issues.push({
            key: "wr_disabled",
            editor: "route_wan",
            tone: "warning",
            params,
          });
          break;
        case "failed":
          issues.push({
            key: "wr_failed",
            editor: "route_wan",
            tone: "error",
            params,
          });
          break;
        case "stop":
          issues.push({
            key: "wr_stopped",
            editor: "route_wan",
            tone: "warning",
            params,
          });
          break;
      }
    }
  }
  if (link.session.v4.enable && status?.ipv4?.t === "failed")
    issues.push({
      key: "ipv4",
      editor: "ip_config",
      tone: "warning",
      params: {},
    });
  if (link.session.pd.enable && status?.pd?.t === "failed")
    issues.push({ key: "pd", editor: "ipv6pd", tone: "warning", params: {} });
  if (state !== "connected") return issues;

  for (const family of healthFamilies(link)) {
    const check =
      family === "IPv4" ? status?.health_check : status?.health_check_v6;
    if (check?.t === "failed")
      issues.push({
        key: "service",
        editor: "health_check",
        tone: "warning",
        params: { service: family + " HC" },
      });
    else if (health[family] === "unhealthy")
      issues.push({
        key: "health",
        editor: "health_check",
        tone: "warning",
        params: { family },
      });
  }
  return issues;
}
