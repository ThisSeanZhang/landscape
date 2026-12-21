import { describe, it, expect } from "vitest";
import {
  apply_ip_form,
  default_pppd_link,
  wanCarrierConflict,
  ip_form_from_link,
  WanLink,
  wan_link_options,
  wanLinkEnabled,
} from "./wan_link";
describe("WAN link editing", () => {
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
