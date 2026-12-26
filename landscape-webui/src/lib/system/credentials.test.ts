import { expect, it } from "vitest";
import { passwordError, validUsername } from "./credentials";

it("counts Unicode code points in usernames", () => {
  expect(validUsername("🌲".repeat(64))).toBe(true);
  expect(validUsername("树".repeat(65))).toBe(false);
  expect(validUsername("")).toBe(false);
  expect(validUsername("a b")).toBe(false);
});

it("checks new password length in UTF-8 bytes", () => {
  expect(passwordError("Aa1🌲", true)).toBe("config.password_min_length");
  expect(passwordError("Aa12🌲", true)).toBeNull();
  const max = "Aa12" + "🌲".repeat(63);
  expect(passwordError(max, true)).toBeNull();
  expect(passwordError(max + "a", true)).toBe("config.password_too_long");
  expect(passwordError("old", false)).toBeNull();
  expect(passwordError(max + "a", false)).toBeNull();
});
