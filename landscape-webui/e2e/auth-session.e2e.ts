import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";

const sessionUrl = "**/api/v1/system/config/auth/session";
const resetUrl = "**/api/v1/system/config/edit/auth/reset";
const settings = "/config?section=password";
const alice = { id: "a4721077-85bc-4c4e-bd0d-7cd95ac02bc7", username: "alice" };
const bob = { id: "14975cf5-39f9-47bf-9f67-e1362ed545ca", username: "bob" };
const local = { mode: "local", username: "alice", targets: [] };
const temporary = { mode: "temporary", username: "recovery", targets: [alice] };

async function fillPassword(page: Page, current = "Temporary1") {
  const fields = page.locator('#password-config input[type="password"]');
  const payload = {
    current_password: current,
    new_password: "NewLocalPass2",
    confirm_password: "NewLocalPass2",
  };
  for (const [index, value] of Object.values(payload).entries()) {
    await fields.nth(index).fill(value);
  }
  return payload;
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() =>
    localStorage.setItem("LANDSCAPE_TOKEN", "old-token"),
  );
});

test("local sessions show their account and change password with a fresh login", async ({
  page,
}) => {
  await page.route(sessionUrl, (route) =>
    route.fulfill({ json: { data: local } }),
  );
  const change = "**/api/v1/system/config/edit/auth";
  await page.route(change, (route) => route.fulfill({ json: { data: null } }));
  await page.goto(settings);
  await expect(page.getByRole("banner")).toContainText("Local account");
  const card = page.locator("#password-config");
  await expect(card).toContainText("alice");
  await expect(card).toContainText("Local account");
  const payload = await fillPassword(page, "x".repeat(257));
  const request = page.waitForRequest(change);
  await card.getByRole("button", { name: "Change Password" }).click();
  expect((await request).postDataJSON()).toEqual(payload);
  await expect(page).toHaveURL("/login");
  expect(
    await page.evaluate(() => localStorage.getItem("LANDSCAPE_TOKEN")),
  ).toBeNull();
});

test("temporary credentials reset one local administrator without ending the session", async ({
  page,
}) => {
  await page.route(sessionUrl, (route) =>
    route.fulfill({ json: { data: temporary } }),
  );
  await page.route(resetUrl, (route) =>
    route.fulfill({ json: { data: null } }),
  );
  await page.goto("/");
  await expect(page.getByRole("banner")).toContainText("Temporary credentials");
  await expect(page.locator(".auth-notice")).toContainText("restart Landscape");
  await page.getByRole("link", { name: "Reset local password" }).click();
  const card = page.locator("#password-config");
  await expect(card).toContainText("recovery");
  await expect(card).toContainText("alice");
  await expect(card).toContainText("Temporary password");
  await expect(card).toContainText("first start after upgrading");
  await expect(card).toContainText("restart with a new temporary password");
  const payload = await fillPassword(page);
  const request = page.waitForRequest(resetUrl);
  await card.getByRole("button", { name: "Reset local password" }).click();
  const reset = await request;
  expect(reset.method()).toBe("POST");
  expect(reset.headers().authorization).toBe("Bearer old-token");
  expect(reset.postDataJSON()).toEqual({ ...payload, user_id: alice.id });
  await expect(page.getByText(/Local password reset for alice/)).toBeVisible();
  await expect(card.locator("input").first()).toHaveValue("");
  await expect(page).toHaveURL(settings);
  expect(
    await page.evaluate(() => localStorage.getItem("LANDSCAPE_TOKEN")),
  ).toBe("old-token");
});

test("a rejected temporary token leads back to local sign-in after restart", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 780 });
  await page.route("**/api/v1/system/config/ui", (route) =>
    route.fulfill({ json: { data: { language: "zh" } } }),
  );
  let restarted = false;
  await page.route(sessionUrl, (route) => {
    if (!restarted) return route.fulfill({ json: { data: temporary } });
    if (route.request().headers().authorization === "Bearer local-token") {
      return route.fulfill({ json: { data: local } });
    }
    return route.fulfill({
      status: 401,
      json: { error_id: "auth.invalid_token" },
    });
  });
  await page.route("**/api/auth/login", (route) =>
    route.fulfill({ json: { data: { success: true, token: "local-token" } } }),
  );
  await page.goto(settings);
  const header = page.getByRole("banner");
  const card = page.locator("#password-config");
  await expect(header.getByText("临时凭据")).toBeInViewport();
  await expect(card).toContainText("recovery");
  await expect(page.locator(".auth-notice")).toContainText("--pass");
  await expect(card).toContainText("此后更换临时密码不会改写本地密码");

  restarted = true;
  await page.reload();
  await expect(page).toHaveURL("/login");
  await page.locator('input[type="text"]').fill("alice");
  await page.locator('input[type="password"]').fill("NewLocalPass2");
  await page.getByRole("button", { name: "登录" }).click();
  await expect(page).toHaveURL(settings);
  await expect(header.getByText("本地账号")).toBeInViewport();
  await expect(card).toContainText("alice");
  await expect(card).not.toContainText("recovery");
  await expect(card.getByRole("button", { name: "修改密码" })).toBeVisible();
  await expect(page.locator(".auth-notice")).toHaveCount(0);
});

test("another tab switching accounts clears the previous password draft", async ({
  page,
  context,
}) => {
  await page.route(sessionUrl, (route) => {
    const token = route.request().headers().authorization;
    return route.fulfill({
      json: { data: token === "Bearer new-token" ? local : temporary },
    });
  });
  await page.goto(settings);
  const card = page.locator("#password-config");
  await expect(card).toContainText("recovery");
  await fillPassword(page);

  const other = await context.newPage();
  await other.route("**/other-tab", (route) =>
    route.fulfill({ contentType: "text/html", body: "<html></html>" }),
  );
  await other.goto("/other-tab");
  await other.evaluate(() => {
    localStorage.removeItem("LANDSCAPE_TOKEN");
    localStorage.setItem("LANDSCAPE_TOKEN", "new-token");
  });
  await expect(page.getByRole("banner")).toContainText("Local account");
  await expect(card).toContainText("Local account");
  await expect(card).not.toContainText("recovery");
  await expect(page.locator(".auth-notice")).toHaveCount(0);
  const fields = card.locator('input[type="password"]');
  await expect(fields).toHaveCount(3);
  for (const field of await fields.all()) await expect(field).toHaveValue("");
});

test("multiple accounts require a choice and stale targets refresh safely", async ({
  page,
}) => {
  let targets = [alice, bob];
  await page.route(sessionUrl, (route) =>
    route.fulfill({ json: { data: { ...temporary, targets } } }),
  );
  await page.route(resetUrl, (route) => {
    targets = [alice];
    return route.fulfill({
      status: 409,
      json: { error_id: "auth.reset_target_unavailable" },
    });
  });
  await page.route(
    resetUrl,
    (route) =>
      route.fulfill({
        status: 400,
        json: { error_id: "auth.temporary_password_incorrect" },
      }),
    { times: 1 },
  );
  await page.goto(settings);
  const card = page.locator("#password-config");
  const submit = card.getByRole("button", { name: "Reset local password" });
  const payload = await fillPassword(page);
  await expect(submit).toBeDisabled();
  await expect(card).toContainText("Select a local administrator");
  await card.locator(".n-select").click();
  await page.getByText("bob", { exact: true }).click();
  const privacy = page
    .getByRole("banner")
    .getByRole("button", { name: "Privacy Mode", exact: true });
  await privacy.click();
  await expect(card).toContainText("Turn off Privacy Mode");
  await expect(card.locator(".n-select")).toBeHidden();
  await expect(submit).toBeDisabled();
  await privacy.click();
  await expect(card).toContainText("bob");
  const request = page.waitForRequest(resetUrl);
  await submit.click();
  expect((await request).postDataJSON()).toEqual({
    ...payload,
    user_id: bob.id,
  });
  await expect(
    page.getByText("The temporary password is incorrect."),
  ).toBeVisible();
  await submit.click();
  await expect(card).toContainText("alice");
  await expect(card).not.toContainText("bob");
  await expect(card.locator('input[type="password"]').first()).toHaveValue("");
});

test("an unavailable session never falls back to local password change", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.route(sessionUrl, (route) =>
    route.fulfill({ json: { data: { ...temporary, targets: [] } } }),
  );
  await page.route(sessionUrl, (route) => route.abort(), { times: 1 });
  await page.goto(settings);
  const card = page.locator("#password-config");
  await expect(card).toContainText("Could not verify");
  await expect(card.locator("input")).toHaveCount(0);
  await card.getByRole("button", { name: "Retry" }).click();
  await expect(card).toContainText("No active local administrator");
  await expect(card).toContainText("initial setup");
  await expect(card.locator("input")).toHaveCount(0);
  await expect(page.locator(".auth-notice")).toContainText(
    "LANDSCAPE_ADMIN_PASS",
  );
  await expect(page.getByRole("button", { name: "Log out" })).toBeInViewport({
    ratio: 1,
  });
});

for (const response of ["refresh", "unauthorized"]) {
  test(
    "ignores a previous login's delayed session response (" + response + ")",
    async ({ page }) => {
      await page.route(sessionUrl, (route) =>
        route.fulfill({ json: { data: local } }),
      );
      let release!: () => void;
      const ready = new Promise<void>((resolve) => (release = resolve));
      await page.route(
        sessionUrl,
        async (route) => {
          await ready;
          await route.fulfill(
            response === "refresh"
              ? {
                  json: { data: temporary },
                  headers: { "X-Refresh-Token": "old-refreshed" },
                }
              : { status: 401, json: { error_id: "auth.invalid_token" } },
          );
        },
        { times: 1 },
      );
      await page.route("**/api/auth/login", (route) =>
        route.fulfill({
          json: {
            data: { success: true, token: "new-token", nickname: "Example" },
          },
        }),
      );
      const pending = page.waitForRequest(sessionUrl);
      await page.goto("/");
      await pending;
      await page.getByRole("button", { name: "Log out" }).click();
      await page.locator('input[type="text"]').fill("alice");
      await page.locator('input[type="password"]').fill("ExamplePass1");
      await page.getByRole("button", { name: "Login" }).click();
      await expect(page.getByRole("banner")).toContainText("Local account");
      const received = page.waitForResponse(sessionUrl);
      release();
      await (await received).finished();
      await expect(page.getByRole("banner")).toContainText("Local account");
      expect(
        await page.evaluate(() => localStorage.getItem("LANDSCAPE_TOKEN")),
      ).toBe("new-token");
    },
  );
}
