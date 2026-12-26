import { expect, it } from "vitest";
import { adguardKeys } from "./adguard";

it("uses the same whitespace, default and ASCII case rules as AdGuard imports", () => {
  for (const input of [null, undefined, "", "  \u0085"]) {
    expect(adguardKeys(input).base).toBe("ADGUARD");
  }
  const keys = adguardKeys("  straße-東京\u0085");
  expect(keys.base).toBe("STRAßE-東京");
  expect(keys.exact).toBe("STRAßE-東京-EXACT");
  expect(keys.skipped).toEqual([]);
});

it("only previews keys that fit the snapshot byte limit", () => {
  expect(adguardKeys("a".repeat(4087)).skipped).toEqual([]);
  const base = "ß".repeat(2044);
  const keys = adguardKeys(" " + base + " ");
  expect(keys.skipped).toEqual(["-WILDCARD"]);
  expect(keys.wildcard).toBeNull();
  expect(keys.allow).toBe(base + "-ALLOW");
  expect(adguardKeys("a".repeat(4090)).regex).not.toBeNull();
  expect(adguardKeys("a".repeat(4091)).skipped).toHaveLength(4);
  expect(adguardKeys("ß".repeat(2048)).base).not.toBeNull();
  expect(adguardKeys("ß".repeat(2048) + "a").base).toBeNull();
});
