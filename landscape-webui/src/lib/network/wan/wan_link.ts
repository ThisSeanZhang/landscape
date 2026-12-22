import { isIPv4 } from "is-ip";
import type {
  PortRange,
  WanLinkHealthCheckConfig,
  WanHealthProbeConfig,
  WanLinkConfig,
  WanLinkKind,
  ServiceStatus,
} from "@landscape-router/types/api/schemas";

/** Placeholder for links that have not been persisted yet (server assigns). */
export const ZERO_UUID = "00000000-0000-0000-0000-000000000000";

export const DEFAULT_NAT_RANGE_START = 32768;
export const DEFAULT_NAT_RANGE_END = 65535;
export const DEFAULT_CLAMP_SIZE = 1492;
export const DEFAULT_EXPECTED_PD_LEN = 60;
export const DEFAULT_REQUESTED_MRU = 1492;

// Mirrors the backend runtime defaults (`None` = these values).
export const DEFAULT_HEALTH_INTERVAL_SECS = 10;
export const DEFAULT_HEALTH_TIMEOUT_MS = 1000;
export const DEFAULT_HEALTH_FAILURE_THRESHOLD = 3;
export const DEFAULT_HEALTH_RECOVERY_THRESHOLD = 3;
export const DEFAULT_HEALTH_RELIABILITY = 1;

// Mirrors the backend `MAX_HEALTH_TARGETS` validation cap.
export const MAX_HEALTH_TARGETS = 4;

type WithDefaults<T> = { [K in keyof T]-?: NonNullable<T[K]> };
type HealthCheckForm = WithDefaults<Omit<WanLinkHealthCheckConfig, "probe">> & {
  probe: Required<WanHealthProbeConfig>;
};

export function default_health_check(): HealthCheckForm {
  return {
    enable: false,
    probe: { t: "icmp", targets: [], probe_gateway: false },
    interval_secs: DEFAULT_HEALTH_INTERVAL_SECS,
    timeout_ms: DEFAULT_HEALTH_TIMEOUT_MS,
    failure_threshold: DEFAULT_HEALTH_FAILURE_THRESHOLD,
    recovery_threshold: DEFAULT_HEALTH_RECOVERY_THRESHOLD,
    reliability: DEFAULT_HEALTH_RELIABILITY,
  };
}

function default_nat_range(): PortRange {
  return { start: DEFAULT_NAT_RANGE_START, end: DEFAULT_NAT_RANGE_END };
}

/**
 * Frontend wrapper around the generated `WanLinkConfig` with every section
 * defaulted, so section modals can bind directly.
 */
export class WanLink {
  id: string;
  name: string;
  attach_iface_name: string;
  link_chain_id: number;
  vlan?: WanLinkConfig["vlan"];
  session: {
    kind: WanLinkKind;
    v4: WithDefaults<NonNullable<WanLinkConfig["session"]["v4"]>>;
    pd: WithDefaults<NonNullable<WanLinkConfig["session"]["pd"]>>;
  };
  nat: WithDefaults<NonNullable<WanLinkConfig["nat"]>>;
  firewall: WithDefaults<NonNullable<WanLinkConfig["firewall"]>>;
  mss: WithDefaults<NonNullable<WanLinkConfig["mss"]>>;
  portal: NonNullable<WanLinkConfig["portal"]>;
  health_check: HealthCheckForm;
  update_at?: number;

  constructor(
    obj?: Partial<Omit<WanLink, "session">> & {
      session?: Partial<WanLink["session"]>;
    },
  ) {
    this.id = obj?.id ?? ZERO_UUID;
    this.name = obj?.name ?? "";
    this.attach_iface_name = obj?.attach_iface_name ?? "";
    this.link_chain_id = obj?.link_chain_id ?? 0;
    this.vlan = obj?.vlan;
    this.session = {
      kind: obj?.session?.kind ?? { t: "ethernet" },
      v4: {
        ...(obj?.session?.v4 ?? { enable: false, model: { t: "nothing" } }),
      },
      pd: {
        ...(obj?.session?.pd ?? {
          enable: false,
          default_router: false,
          mac: "00:00:00:00:00:00",
          expected_pd_len: DEFAULT_EXPECTED_PD_LEN,
        }),
      },
    };
    this.nat = {
      enable: obj?.nat?.enable ?? false,
      tcp_range: obj?.nat?.tcp_range ?? default_nat_range(),
      udp_range: obj?.nat?.udp_range ?? default_nat_range(),
      icmp_in_range: obj?.nat?.icmp_in_range ?? default_nat_range(),
    };
    this.firewall = obj?.firewall ?? { enable: false };
    this.mss = obj?.mss ?? { enable: false, clamp_size: DEFAULT_CLAMP_SIZE };
    this.portal = obj?.portal ?? { enable: false };
    this.health_check = obj?.health_check ?? default_health_check();
    this.update_at = obj?.update_at;
  }

  is_new(): boolean {
    return !this.id || this.id === ZERO_UUID;
  }

  /** The iface the per-link sections (nat/mss/fw/pd) operate on. */
  section_iface_name(): string {
    return this.session.kind.t === "pppd"
      ? this.session.kind.ppp_iface_name
      : this.attach_iface_name;
  }

  get ppp_iface_name(): string | undefined {
    return this.session.kind.t === "pppd"
      ? this.session.kind.ppp_iface_name
      : undefined;
  }
}

/** Default link for a WAN ethernet iface (created implicitly on first save). */
export function default_ethernet_link(attach_iface_name: string): WanLink {
  return new WanLink({ attach_iface_name });
}

export function wanLinkName(link: WanLink): string {
  if (link.name.trim()) return link.name.trim();
  const dev = link.section_iface_name();
  if (link.session.kind.t === "pppd") return dev;
  const mode =
    link.session.kind.t === "pppoe_native"
      ? "PPPoE"
      : link.session.v4.model.t === "dhcp_client"
        ? "DHCP"
        : link.session.v4.model.t === "static"
          ? "IP"
          : "WAN";
  const ids = vlanIds(link.vlan);
  const vlan =
    ids.length === 2
      ? "QinQ " + ids.join("/")
      : ids.length
        ? "VLAN " + ids[0]
        : "";
  return [dev, mode, vlan].filter(Boolean).join(" · ");
}

/** On PPP the legacy v4 switch controls dialing. Ethernet supports PD alone. */
export function wanLinkEnabled(link: WanLink) {
  return (
    link.session.v4.enable ||
    (link.session.kind.t === "ethernet" && link.session.pd.enable)
  );
}

/**
 * User-visible label: the link's remark name, falling back to its net iface.
 * Returns "" when the referenced link no longer exists (deleted link).
 */
export function link_label(
  links: WanLink[],
  link_id: string | null | undefined,
): string {
  const link = links.find((l) => l.id === link_id);
  if (link) {
    return wanLinkName(link);
  }
  return "";
}

export function wan_link_options(
  links: WanLink[],
): { label: string; value: string }[] {
  return links.map((l) => ({
    label: wanLinkName(l),
    value: l.id,
  }));
}

const ADAY = 60 * 60 * 24;

/** Default pppd link (the "link icon" create flow). */
export function default_pppd_link(attach_iface_name: string): WanLink {
  const date_str = (new Date().getTime() % ADAY).toString(36);
  return new WanLink({
    attach_iface_name,
    session: {
      kind: {
        t: "pppd",
        ppp_iface_name: `ppp-${attach_iface_name}-${date_str}`.substring(0, 15),
        peer_id: "",
        password: "",
        ac: null,
        plugin: "rp_pppoe",
      },
      v4: { enable: true, model: { t: "ipcp", default_router: true } },
    },
  });
}

/** Build a `WanLink` from a raw server payload, filling defaults. */
export function wan_link_from_payload(payload: WanLinkConfig): WanLink {
  return new WanLink({
    ...payload,
    session: {
      kind: payload.session.kind,
      v4: {
        enable: payload.session.v4?.enable ?? false,
        model: payload.session.v4?.model ?? { t: "nothing" },
      },
      pd: {
        enable: payload.session.pd?.enable ?? false,
        default_router: payload.session.pd?.default_router ?? false,
        mac: payload.session.pd?.mac ?? "00:00:00:00:00:00",
        expected_pd_len:
          payload.session.pd?.expected_pd_len ?? DEFAULT_EXPECTED_PD_LEN,
      },
    },
    nat: {
      enable: payload.nat?.enable ?? false,
      tcp_range: payload.nat?.tcp_range ?? default_nat_range(),
      udp_range: payload.nat?.udp_range ?? default_nat_range(),
      icmp_in_range: payload.nat?.icmp_in_range ?? default_nat_range(),
    },
    firewall: { enable: payload.firewall?.enable ?? false },
    mss: {
      enable: payload.mss?.enable ?? false,
      clamp_size: payload.mss?.clamp_size ?? DEFAULT_CLAMP_SIZE,
    },
    health_check: health_check_from_raw(payload.health_check),
  });
}

function health_check_from_raw(
  section?: WanLinkHealthCheckConfig,
): HealthCheckForm {
  const defaults = default_health_check();
  if (!section) {
    return defaults;
  }
  return {
    enable: section.enable ?? false,
    probe: {
      t: "icmp",
      targets: section.probe?.t === "icmp" ? (section.probe.targets ?? []) : [],
      probe_gateway:
        section.probe?.t === "icmp"
          ? (section.probe.probe_gateway ?? false)
          : false,
    },
    interval_secs: section.interval_secs ?? DEFAULT_HEALTH_INTERVAL_SECS,
    timeout_ms: section.timeout_ms ?? DEFAULT_HEALTH_TIMEOUT_MS,
    failure_threshold:
      section.failure_threshold ?? DEFAULT_HEALTH_FAILURE_THRESHOLD,
    recovery_threshold:
      section.recovery_threshold ?? DEFAULT_HEALTH_RECOVERY_THRESHOLD,
    reliability: section.reliability ?? DEFAULT_HEALTH_RELIABILITY,
  };
}

// ── pppd modal form adapter (keeps the legacy form shape) ────────────

export function pdConfigError(
  pd: WanLink["session"]["pd"],
): string | undefined {
  if (!/^([a-f0-9]{2}:){5}[a-f0-9]{2}$/i.test(pd.mac))
    return "device.mac_invalid";
  if (
    !Number.isInteger(pd.expected_pd_len) ||
    pd.expected_pd_len < 56 ||
    pd.expected_pd_len > 64
  )
    return "lan_ipv6.expected_pd_len_invalid";
}

export class PppdLinkForm {
  pd: WanLink["session"]["pd"];
  attach_iface_name: string;
  iface_name: string;
  enable: boolean;
  pppd_config: {
    default_route: boolean;
    peer_id: string;
    password: string;
    ac: string | null;
    plugin: string;
  };

  constructor(obj: {
    attach_iface_name: string;
    iface_name?: string;
    enable?: boolean;
    pppd_config?: PppdLinkForm["pppd_config"];
    pd: WanLink["session"]["pd"];
  }) {
    this.attach_iface_name = obj.attach_iface_name;
    this.iface_name = obj.iface_name ?? "";
    this.enable = obj.enable ?? true;
    this.pd = { ...obj.pd };
    this.pppd_config = obj.pppd_config ?? {
      default_route: true,
      peer_id: "",
      password: "",
      ac: null,
      plugin: "rp_pppoe",
    };
  }
}

export function pppd_form_from_link(link: WanLink): PppdLinkForm {
  const kind = link.session.kind.t === "pppd" ? link.session.kind : undefined;
  const default_router =
    link.session.v4.model.t !== "nothing" &&
    !!link.session.v4.model.default_router;
  return new PppdLinkForm({
    attach_iface_name: link.attach_iface_name,
    iface_name: kind?.ppp_iface_name,
    pd: link.session.pd,
    enable: link.session.v4.enable,
    pppd_config: {
      default_route: default_router,
      peer_id: kind?.peer_id ?? "",
      password: kind?.password ?? "",
      ac: kind?.ac ?? null,
      plugin: kind?.plugin ?? "rp_pppoe",
    },
  });
}

export function apply_pppd_form(link: WanLink, form: PppdLinkForm): void {
  link.session.pd = { ...form.pd };
  link.session.kind = {
    t: "pppd",
    ppp_iface_name: form.iface_name,
    peer_id: form.pppd_config.peer_id,
    password: form.pppd_config.password,
    ac: form.pppd_config.ac === "" ? null : form.pppd_config.ac,
    plugin: form.pppd_config.plugin as "pppoe" | "rp_pppoe",
  };
  link.session.v4 = {
    enable: form.enable,
    model: { t: "ipcp", default_router: form.pppd_config.default_route },
  };
}

// ── IP config modal form adapter (keeps the legacy form shape) ───────

export enum WanIpMode {
  Nothing = "nothing",
  Static = "static",
  PPPoE = "pppoe",
  DHCPClient = "dhcpclient",
}

export type IpFormModel =
  | { t: "nothing" }
  | {
      t: "static";
      ipv4: string;
      ipv4_mask: number;
      ipv6: string | null;
      default_router: boolean;
      default_router_ip: string;
    }
  | {
      t: "pppoe";
      username: string;
      password: string;
      mtu: number;
      ac_name: string | null;
      default_router: boolean;
    }
  | {
      t: "dhcpclient";
      hostname: string | null;
      default_router: boolean;
      custome_opts: unknown[];
    };

export class IpConfigForm {
  iface_name: string;
  enable: boolean;
  ip_model: IpFormModel;
  update_at?: number;

  constructor(obj?: {
    iface_name?: string;
    enable?: boolean;
    ip_model?: IpFormModel;
    update_at?: number;
  }) {
    this.iface_name = obj?.iface_name ?? "";
    this.enable = obj?.enable ?? true;
    this.ip_model = obj?.ip_model ?? { t: "nothing" };
    this.update_at = obj?.update_at;
  }
}

export function ip_form_from_link(link: WanLink): IpConfigForm {
  if (link.session.kind.t === "pppoe_native") {
    const default_router =
      link.session.v4.model.t !== "nothing" &&
      !!link.session.v4.model.default_router;
    return new IpConfigForm({
      iface_name: link.attach_iface_name,
      enable: link.session.v4.enable,
      ip_model: {
        t: "pppoe",
        username: link.session.kind.username ?? "",
        password: link.session.kind.password ?? "",
        mtu: link.session.kind.requested_mru ?? DEFAULT_REQUESTED_MRU,
        ac_name: link.session.kind.ac_name ?? null,
        default_router,
      },
    });
  }

  const model = link.session.v4.model;
  switch (model.t) {
    case "static":
      return new IpConfigForm({
        iface_name: link.attach_iface_name,
        enable: link.session.v4.enable,
        ip_model: {
          t: "static",
          ipv4: model.ipv4 ?? "",
          ipv4_mask: model.ipv4_mask ?? 24,
          ipv6: model.ipv6 ?? null,
          default_router: !!model.default_router,
          default_router_ip: model.default_router_ip ?? "",
        },
      });
    case "dhcp_client":
      return new IpConfigForm({
        iface_name: link.attach_iface_name,
        enable: link.session.v4.enable,
        ip_model: {
          t: "dhcpclient",
          hostname: model.hostname ?? null,
          default_router: !!model.default_router,
          custome_opts: model.custome_opts ?? [],
        },
      });
    default:
      // nothing / ipcp on an ethernet link → nothing
      return new IpConfigForm({
        iface_name: link.attach_iface_name,
        enable: link.session.v4.enable,
        ip_model: { t: "nothing" },
      });
  }
}

export function apply_ip_form(link: WanLink, form: IpConfigForm): void {
  link.session.v4.enable = form.enable;
  switch (form.ip_model.t) {
    case "nothing":
      link.session.kind = { t: "ethernet" };
      link.session.v4.enable = false;
      link.session.v4.model = { t: "nothing" };
      break;
    case "static": {
      const previous =
        link.session.v4.model.t === "static"
          ? link.session.v4.model
          : undefined;
      link.session.kind = { t: "ethernet" };
      link.session.v4.model = {
        t: "static",
        ipv4: form.ip_model.ipv4 || null,
        ipv4_mask:
          previous &&
          previous.ipv4_mask == null &&
          form.ip_model.ipv4_mask === 24 &&
          form.ip_model.ipv4 === (previous.ipv4 ?? "")
            ? previous.ipv4_mask
            : form.ip_model.ipv4_mask,
        ipv6: form.ip_model.ipv6,
        default_router: form.ip_model.default_router,
        default_router_ip: form.ip_model.default_router_ip || null,
      };
      break;
    }
    case "dhcpclient":
      link.session.kind = { t: "ethernet" };
      link.session.v4.model = {
        t: "dhcp_client",
        hostname: form.ip_model.hostname,
        default_router: form.ip_model.default_router,
        custome_opts: form.ip_model.custome_opts,
      };
      break;
    case "pppoe":
      link.session.kind = {
        t: "pppoe_native",
        username: form.ip_model.username,
        password: form.ip_model.password,
        requested_mru: form.ip_model.mtu || DEFAULT_REQUESTED_MRU,
        ac_name: form.ip_model.ac_name === "" ? null : form.ip_model.ac_name,
        lcp_echo_interval:
          link.session.kind.t === "pppoe_native"
            ? link.session.kind.lcp_echo_interval
            : null,
        redial_backoff_base_secs:
          link.session.kind.t === "pppoe_native"
            ? link.session.kind.redial_backoff_base_secs
            : null,
      };
      link.session.v4.model = {
        t: "ipcp",
        default_router: form.ip_model.default_router,
      };
      break;
  }
}

export function vlanIds(vlan: WanLink["vlan"]): number[] {
  if (vlan?.t === "single") return [vlan.vid];
  if (vlan?.t === "qinq") return [vlan.s_vid, vlan.c_vid];
  return [];
}

export function wanCaption(link: WanLink, t: (key: string) => string) {
  const mode =
    link.session.kind.t === "pppoe_native"
      ? t("interface.mode_pppoe_native")
      : link.session.v4.model.t === "dhcp_client"
        ? "DHCP"
        : link.session.v4.model.t === "static"
          ? t("interface.static_ip")
          : t("interface.mode_none");
  const ids = vlanIds(link.vlan);
  const tags =
    ids.length === 2
      ? "QinQ " + ids.join(" / ")
      : ids.length === 1
        ? "VLAN " + ids[0]
        : t("interface.untagged");
  return mode + " · " + tags;
}

// Match the carrier rules in check_carrier_pair. PCP and TPID do not
// distinguish inbound Ethernet links on a shared interface.
export function wanCarrierConflict(
  links: WanLink[],
  draft: WanLink,
  native: boolean,
) {
  const others = links.filter(
    (l) => l.id !== draft.id && l.attach_iface_name === draft.attach_iface_name,
  );
  if (others.some((l) => (l.session.kind.t === "pppoe_native") !== native))
    return "interface.native_conflict";
  const tags = vlanIds(draft.vlan).join("/");
  if (
    others.some(
      (l) =>
        l.session.kind.t === "ethernet" && vlanIds(l.vlan).join("/") === tags,
    )
  )
    return "interface.duplicate";
}

/** Keep the two topology views in sync with the probe configuration. */
export function healthFamilies(link: WanLink): ("IPv4" | "IPv6")[] {
  if (!link.health_check.enable || !wanLinkEnabled(link)) return [];
  const { probe_gateway, targets } = link.health_check.probe;
  return (["IPv4", "IPv6"] as const).filter(
    (family) =>
      (family === "IPv4" ? link.session.v4.enable : link.session.pd.enable) &&
      (probe_gateway ||
        targets.some((ip) => ip.includes(":") === (family === "IPv6"))),
  );
}

// Only sections requested for this link should contribute to a combined badge.
export function wanServiceStatus(
  ...sections: (ServiceStatus | undefined)[]
): ServiceStatus | undefined {
  for (const value of [
    "failed",
    "staring",
    "stopping",
    "stop",
    "running",
    "disabled",
  ] as const) {
    if (sections.some((s) => s?.t === value)) return { t: value };
  }
  return undefined;
}

export function ipFormError(form: IpConfigForm): string | undefined {
  const model = form.ip_model;
  if (
    model.t === "pppoe" &&
    (!Number.isInteger(model.mtu) || model.mtu < 576 || model.mtu > 1492)
  )
    return "interface.invalid_pppoe_mtu";
  if (
    model.t === "static" &&
    ((form.enable && !model.ipv4 && !model.ipv6) ||
      (model.ipv4 && !isIPv4(model.ipv4)) ||
      !Number.isInteger(model.ipv4_mask) ||
      model.ipv4_mask < 0 ||
      model.ipv4_mask > 32 ||
      (model.default_router_ip && !isIPv4(model.default_router_ip)))
  )
    return "common.ip_format_invalid";
}
