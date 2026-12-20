import { describe, it, expect } from "vitest";
import {
  apply_ip_form,
  ip_form_from_link,
  WanLink,
  wan_link_options,
  wanLinkEnabled,
} from "./wan_link";
describe("WAN link editing", () => {
  it("keeps absent static IPv4 fields on an IPv6-only link", () => {
    const link = new WanLink({
      attach_iface_name: "eth0",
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
    });
    const before = structuredClone(link.v4);
    const form = ip_form_from_link(link);
    link.name = "changed";
    apply_ip_form(link, form);
    expect(link.v4).toEqual(before);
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
    l.pd.enable = true;
    expect(wanLinkEnabled(l)).toBe(true);
  });
});
