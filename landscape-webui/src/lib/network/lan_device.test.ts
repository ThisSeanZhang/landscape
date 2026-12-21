import { expect, it } from "vitest";
import {
  addressRow,
  compareAddresses,
  formatDeviceName,
  ipFilter,
} from "./lan_device";
import type { LanClient } from "./lan";

const client: LanClient = {
  entry_id: "a",
  display_name: "OfficeNAS",
  hostname: "host",
  online: true,
  last_active: 0,
  arp_presence: [],
  ipv6_addrs: [],
};

it("uses the privacy name only in privacy mode and masks names without an alias", () => {
  const named = { ...client, fake_name: "Blue Moon" };
  expect(formatDeviceName(named, false)).toBe("OfficeNAS");
  expect(formatDeviceName(named, true)).toBe("Blue Moon");
  expect(formatDeviceName(client, true)).toBe("Off*****");
  expect(formatDeviceName({ ...client, fake_name: "   " }, true)).toBe(
    "Off*****",
  );
});

it("compares the low bits of IPv6 addresses and leaves missing addresses last", () => {
  const row = (ip: string) =>
    addressRow({ ...client, ipv6_addrs: [{ ip, source: "slaac" }] });
  const low = row("2001:db8::f");
  const high = row("2001:db8::10");
  const empty = addressRow(client);
  expect(
    [empty, high, low].sort(
      compareAddresses({ family: "ipv6", order: "ascending" }),
    ),
  ).toEqual([low, high, empty]);
  expect(
    [low, empty, high].sort(
      compareAddresses({ family: "ipv6", order: "descending" }),
    ),
  ).toEqual([high, low, empty]);
});

it("matches IPv6 fragments and equivalent full addresses", () => {
  expect(ipFilter(" DB8: ")("2001:db8::a")).toBe(true);
  expect(ipFilter("2001:DB8::a")("2001:db8:0:0:0:0:0:000a")).toBe(true);
  expect(ipFilter("2001:db8::a")("2001:db8::b")).toBe(false);
});
