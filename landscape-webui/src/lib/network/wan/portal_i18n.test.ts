import { expect, it, vi } from "vitest";
import { createI18n } from "vue-i18n";
import zh from "@/i18n/zh/network";
import en from "@/i18n/en/network";

function* messageKeys(messages: object, prefix: string): Generator<string> {
  for (const [key, value] of Object.entries(messages)) {
    const path = `${prefix}.${key}`;
    if (typeof value === "string") yield path;
    else yield* messageKeys(value, path);
  }
}

for (const [locale, { portal }] of Object.entries({ zh, en })) {
  it(`compiles every ${locale} Portal message and preserves the literal MAC variable`, () => {
    const errors = vi.spyOn(console, "error");
    try {
      const { t } = createI18n({
        legacy: false,
        locale,
        messages: { [locale]: { portal } },
      }).global;
      const variable = "${wan.mac_plain}";
      for (const key of messageKeys(portal, "portal")) {
        const text = t(key, {
          variable,
          ip: "192.0.2.1",
          targets: "portal.test",
          links: "WAN",
        });
        expect(text, key).not.toBe(key);
        if (key.endsWith(".drcom_mac_wan_plain"))
          expect(text).toContain(variable);
      }
      expect(errors).not.toHaveBeenCalled();
    } finally {
      errors.mockRestore();
    }
  });
}
