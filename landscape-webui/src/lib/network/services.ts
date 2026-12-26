import type { ServiceStatus } from "@landscape-router/types/api/schemas";
import { NetDev } from "./dev";
import { IfaceZoneType } from "@landscape-router/types/api/schemas";

export function get_service_status_color(
  status: ServiceStatus | undefined,
  themeVars: any,
) {
  if (!status) return themeVars.textColor3;

  switch (status.t) {
    case "running":
      return themeVars.successColor;
    case "staring":
    case "stopping":
      return themeVars.warningColor;
    case "failed":
      return themeVars.errorColor;
    case "stop":
    case "disabled":
    default:
      return themeVars.textColor3;
  }
}

export function get_service_status_label(
  status: ServiceStatus | undefined,
  t: (key: string) => string,
) {
  if (!status) {
    return t("common.not_configured");
  }

  switch (status.t) {
    case "staring":
      return t("common.starting");
    case "running":
      return t("common.running");
    case "stopping":
      return t("common.stopping");
    case "failed":
      return t("common.failed");
    case "disabled":
      return t("common.disabled");
    case "stop":
    default:
      return t("common.stopped");
  }
}

export function get_service_status_tag_type(status: ServiceStatus | undefined) {
  if (!status) {
    return "default";
  }

  switch (status.t) {
    case "running":
      return "success";
    case "staring":
    case "stopping":
      return "warning";
    case "failed":
      return "error";
    case "stop":
    case "disabled":
    default:
      return "default";
  }
}

export class ServiceExhibitSwitch {
  carrier: boolean;
  enable_in_boot: boolean;
  zone_type: boolean;
  pppd: boolean;
  ip_config: boolean;
  wifi: boolean;
  station: boolean;
  route_wan: boolean;

  constructor(dev: NetDev) {
    this.carrier = true;
    this.enable_in_boot = true;
    this.zone_type = true;
    this.pppd = false;
    this.ip_config = false;
    this.wifi = false;
    this.station = false;

    this.route_wan = false;

    if (!dev.managed && dev.dev_type !== "ppp") {
      this.enable_in_boot = false;
      this.zone_type = false;
      return;
    }
    if (dev.wifi_info !== undefined) {
      if (dev.wifi_info.wifi_type.t == "Station") {
        this.station = true;
      } else if (dev.wifi_info.wifi_type.t == "Ap") {
        // WiFi AP mode only allowed in LAN or Undefined zone, not WAN
        if (dev.zone_type !== IfaceZoneType.wan) {
          this.wifi = true;
        }
      }
    }
    if (dev.controller_id != undefined) {
      this.zone_type = false;
      this.enable_in_boot = false;
      this.ip_config = false;
    }

    if (dev.peer_link_id != undefined && dev.dev_kind !== "vlan") {
      this.enable_in_boot = false;
      this.ip_config = false;
    }

    if (dev.dev_type === "ppp") {
      this.enable_in_boot = false;
      this.ip_config = false;
      this.zone_type = false;
      this.route_wan = true;
    } else if (dev.docker_bridge) {
      this.ip_config = false;
    } else if (dev.zone_type === IfaceZoneType.lan) {
      // The LAN network editor owns all three SVI services.
      this.ip_config = false;
    } else if (dev.zone_type === IfaceZoneType.wan) {
      this.pppd = true;
      this.ip_config = true;
      this.route_wan = true;
    }
  }
}

export type ServiceEditorKey =
  | "ip_config"
  | "ipv6pd"
  | "portal"
  | "health_check"
  | "mss_clamp"
  | "nat"
  | "firewall"
  | "route_wan"
  | "wifi";
