import { describe, it, expect } from "vitest";
import {
  apply_ip_form,
  pdConfigError,
  ipFormError,
  wanServiceStatus,
  apply_pppd_form,
  pppd_form_from_link,
  healthFamilies,
  default_pppd_link,
  wanCarrierConflict,
  ip_form_from_link,
  WanLink,
  wan_link_from_payload,
  wan_link_options,
  wanLinkEnabled,
} from "./wan_link";
describe("WAN link editing", () => {
  it("keeps Portal settings when editing another section without sending an empty password", () => {
    const portal = {
      profile_id: "802d5d1d-6f69-42b5-a3c3-007c25c58e45",
      enable: true,
      dns_servers: ["10.1.0.1"],
      credentials: { username: "demo" },
    };
    const link = wan_link_from_payload({
      attach_iface_name: "eth0",
      session: { kind: { t: "ethernet" } },
      portal,
    });
    link.mss.enable = true;
    expect(JSON.parse(JSON.stringify(link)).portal).toEqual(portal);
    expect(new WanLink().portal.enable).toBe(false);
  });

  it("keeps absent static IPv4 fields on an IPv6-only link", () => {
    const link = new WanLink({
      attach_iface_name: "eth0",
      session: {
        v4: {
          enable: true,
          model: {
            t: "static",
            ipv4: null,
            ipv4_mask: null,
            ipv6: "2001:db8::1",
            default_router: false,
            default_router_ip: null,
          },
        },
      },
    });
    const before = structuredClone(link.session.v4);
    const form = ip_form_from_link(link);
    link.name = "changed";
    apply_ip_form(link, form);
    expect(link.session.v4).toEqual(before);
  });
  it("distinguishes unnamed links and supports PD without IPv4", () => {
    const links = [41, 42].map(
      (vid) =>
        new WanLink({
          attach_iface_name: "eth0",
          id: String(vid),
          vlan: { t: "single", vid },
        }),
    );
    expect(wan_link_options(links).map((o) => o.label)).toEqual([
      "eth0 · WAN · VLAN 41",
      "eth0 · WAN · VLAN 42",
    ]);
    const l = links[0]!;
    expect(wanLinkEnabled(l)).toBe(false);
    l.session.pd.enable = true;
    expect(wanLinkEnabled(l)).toBe(true);
  });
});

describe("Native PPPoE carrier sharing", () => {
  const first = new WanLink({
    id: "first",
    attach_iface_name: "eth0",
    session: {
      kind: {
        t: "pppoe_native",
        username: "lab",
        password: "lab",
        requested_mru: 1492,
        ac_name: null,
        lcp_echo_interval: null,
        redial_backoff_base_secs: null,
      },
    },
  });
  it("allows a second native link on the same VLAN", () => {
    const draft = new WanLink({ attach_iface_name: "eth0" });
    expect(wanCarrierConflict([first], draft, true)).toBeUndefined();
    draft.vlan = { t: "single", vid: 41, pcp: 0 };
    const tagged = new WanLink({ ...first, vlan: draft.vlan });
    expect(wanCarrierConflict([tagged], draft, true)).toBeUndefined();
    expect(wanCarrierConflict([first], draft, false)).toBe(
      "interface.native_conflict",
    );
  });
  it("keeps direct IP and pppd incompatible with native links", () => {
    for (const other of [
      new WanLink({ attach_iface_name: "eth0" }),
      default_pppd_link("eth0"),
    ]) {
      expect(wanCarrierConflict([other], first, true)).toBe(
        "interface.native_conflict",
      );
    }
  });
});

it("stopping PPP retains PD and both route preferences", () => {
  const link = default_pppd_link("wan0");
  const form = pppd_form_from_link(link);
  form.enable = false;
  form.pd.enable = true;
  form.pd.default_router = true;
  form.pppd_config.default_route = false;
  expect(link.session.pd.enable).toBe(false);
  apply_pppd_form(link, form);
  expect(wanLinkEnabled(link)).toBe(false);
  expect(link.session.v4).toEqual({
    enable: false,
    model: { t: "ipcp", default_router: false },
  });
  expect(link.session.pd.default_router).toBe(true);
  expect(pppd_form_from_link(link)).toEqual(form);
  form.enable = true;
  apply_pppd_form(link, form);
  expect(wanLinkEnabled(link)).toBe(true);
  expect(link.session.pd.enable).toBe(true);
});

it("shows only configured probe families", () => {
  const link = default_pppd_link("wan0");
  link.health_check.enable = true;
  link.session.pd.enable = true;
  link.health_check.probe.targets = ["2001:db8::1"];
  expect(healthFamilies(link)).toEqual(["IPv6"]);
  link.health_check.probe.targets.push("192.0.2.1");
  expect(healthFamilies(link)).toEqual(["IPv4", "IPv6"]);
  link.session.pd.enable = false;
  expect(healthFamilies(link)).toEqual(["IPv4"]);
  link.health_check.probe.targets = [];
  expect(healthFamilies(link)).toEqual([]);
  link.health_check.probe.probe_gateway = true;
  expect(healthFamilies(link)).toEqual(["IPv4"]);
});

it("checks hidden PD and static fields and rejects fractional PPP MTUs", () => {
  const link = new WanLink({ attach_iface_name: "eth0" });
  const pd = link.session.pd;
  expect(pdConfigError({ ...pd, mac: "00:11" })).toBe("device.mac_invalid");
  expect(pdConfigError({ ...pd, expected_pd_len: 55 })).toBe(
    "lan_ipv6.expected_pd_len_invalid",
  );
  const form = ip_form_from_link(link);
  form.enable = false;
  form.ip_model = {
    t: "static",
    ipv4: "999.1.2.3",
    ipv4_mask: 24,
    ipv6: null,
    default_router: false,
    default_router_ip: "",
  };
  expect(ipFormError(form)).toBe("common.ip_format_invalid");
  form.ip_model.ipv4 = "";
  expect(ipFormError(form)).toBeUndefined();
  form.ip_model.ipv4_mask = 33;
  expect(ipFormError(form)).toBe("common.ip_format_invalid");
  form.ip_model = {
    t: "pppoe",
    username: "",
    password: "",
    ac_name: null,
    mtu: 1450.5,
    default_router: true,
  };
  expect(ipFormError(form)).toBe("interface.invalid_pppoe_mtu");
  form.ip_model.mtu = 1492;
  expect(ipFormError(form)).toBeUndefined();
});
it("keeps the original session when applying a different mode to a save attempt", () => {
  const link = default_pppd_link("eth0");
  const before = structuredClone(link.session);
  const attempt = new WanLink(link);
  const form = ip_form_from_link(link);
  form.enable = false;
  form.ip_model = { t: "nothing" };
  apply_ip_form(attempt, form);
  expect(link.session).toEqual(before);
  expect(attempt.session.kind.t).toBe("ethernet");
});
it("surfaces failed or starting families in a combined service badge", () => {
  expect(wanServiceStatus({ t: "running" }, { t: "failed" })).toEqual({
    t: "failed",
  });
  expect(wanServiceStatus({ t: "staring" }, { t: "running" })).toEqual({
    t: "staring",
  });
  expect(wanServiceStatus(undefined, { t: "running" })).toEqual({
    t: "running",
  });
});
