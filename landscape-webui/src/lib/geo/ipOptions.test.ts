import { expect, it } from "vitest";
import { clearGeoIpOptions, hasUnsupportedGeoIpOptions } from "./ipOptions";

it("clears only unsupported GeoIP options, including an empty attribute", () => {
  const key = {
    t: "geo_key" as const,
    name: "test",
    key: "CN",
    inverse: false,
    attribute_key: null,
  };
  const ip = { t: "config" as const, ip: "192.0.2.1", prefix: 32 };
  const port = { t: "port" as const, start_port: 53, end_port: 53 };
  const sources = [
    { ...key, inverse: true },
    { ...key, attribute_key: "" },
    { ...key, attribute_key: "ads" },
    ip,
    port,
    key,
  ];
  expect(sources.map(hasUnsupportedGeoIpOptions)).toEqual([
    true,
    true,
    true,
    false,
    false,
    false,
  ]);
  clearGeoIpOptions(sources);
  expect(sources).toEqual([key, key, key, ip, port, key]);
  expect(sources.some(hasUnsupportedGeoIpOptions)).toBe(false);
});
