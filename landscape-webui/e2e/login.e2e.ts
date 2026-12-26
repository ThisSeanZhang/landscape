import { expect, test } from "./fixtures";

test("retries a failed setup check and recovers a lost setup response", async ({
  page,
}) => {
  let initialized = false;
  await page.route("**/api/auth/status", (route) =>
    route.fulfill({ json: { data: { need_init: !initialized } } }),
  );
  await page.route(
    "**/api/auth/status",
    (route) => route.fulfill({ status: 503 }),
    { times: 1 },
  );
  await page.route("**/api/auth/init", (route) => {
    initialized = true;
    return route.abort();
  });

  await page.goto("/login");
  const login = page.getByRole("button", { name: "Login" });
  await expect(page.getByRole("alert")).toContainText("administrator setup");
  await expect(login).toBeHidden();
  await page.getByRole("button", { name: "Retry" }).click();
  const passwords = page.locator('input[type="password"]');
  await passwords.first().fill("InitialPass1");
  await passwords.last().fill("InitialPass1");
  await page.getByRole("button", { name: "Create Administrator" }).click();
  await expect(page.getByText(/No response from the server/)).toBeVisible();
  await expect(login).toBeVisible();
});

test("keeps login available on servers without a status endpoint", async ({
  page,
}) => {
  await page.route("**/api/auth/status", (route) =>
    route.fulfill({ status: 404 }),
  );
  await page.goto("/login");
  await expect(page.getByRole("button", { name: "Login" })).toBeVisible();
});

test("renders the login form in the server-configured language", async ({
  page,
}) => {
  await page.goto("/login");
  await expect(page.getByRole("button", { name: "Login" })).toBeVisible();
  await expect(page.getByText("Username", { exact: true })).toBeVisible();
});

test("submits credentials and shows the API error for a rejected login", async ({
  page,
}) => {
  await page.route("**/api/auth/login", (route) =>
    route.fulfill({
      status: 401,
      json: { message: "Invalid test credentials" },
    }),
  );

  await page.goto("/login");
  await page.locator('input[type="text"]').fill("e2e-user");
  await page.locator('input[type="password"]').fill("e2e-password");
  const request = page.waitForRequest("**/api/auth/login");
  await page.getByRole("button", { name: "Login" }).click();
  const login = await request;
  expect(login.method()).toBe("POST");
  expect(login.postDataJSON()).toEqual({
    username: "e2e-user",
    password: "e2e-password",
  });
  await expect(page.getByText("Invalid test credentials")).toBeVisible();
  await expect(page).toHaveURL(/\/login$/);
});

test("a required password change stays on the login screen until a new sign-in", async ({
  page,
}) => {
  const change = "**/api/v1/system/config/edit/auth";
  const requests: string[] = [];
  page.on("request", (request) => {
    if (request.headers().authorization === "Bearer limited") {
      requests.push(new URL(request.url()).pathname);
    }
  });
  await page.route("**/api/auth/login", (route) =>
    route.fulfill({
      json: {
        data: {
          success: true,
          token: "limited",
          nickname: "Administrator",
          must_change_password: true,
        },
      },
    }),
  );
  await page.route(change, (route) => route.fulfill({ json: { data: null } }));
  await page.goto("/login");
  await page.locator('input[type="text"]').fill("root");
  await page.locator('input[type="password"]').fill("root");
  const login = page.getByRole("button", { name: "Login", exact: true });
  await login.click();
  const card = page.locator("#password-config");
  await expect(card).toContainText("before opening the console");
  await expect(page.getByTitle("WebShell")).toHaveCount(0);
  const fields = card.locator('input[type="password"]');
  await fields.nth(0).fill("root");
  await fields.nth(1).fill("UpdatedPass1");
  await fields.nth(2).fill("UpdatedPass1");
  const request = page.waitForRequest(change);
  await card.getByRole("button", { name: "Change Password" }).click();
  expect((await request).postDataJSON()).toEqual({
    current_password: "root",
    new_password: "UpdatedPass1",
    confirm_password: "UpdatedPass1",
  });
  await expect(login).toBeVisible();
  await expect(page.locator('input[type="password"]')).toHaveValue("");
  expect(requests).toEqual(["/api/v1/system/config/edit/auth"]);
  expect(
    await page.evaluate(() => localStorage.getItem("LANDSCAPE_TOKEN")),
  ).toBeNull();
});

test("a stored restricted session checks only identity before showing the password form", async ({
  page,
}) => {
  const requests: string[] = [];
  await page.addInitScript(() =>
    localStorage.setItem("LANDSCAPE_TOKEN", "limited"),
  );
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/api/")) requests.push(path);
  });
  await page.route("**/api/v1/system/config/auth/session", (route) =>
    route.fulfill({
      json: {
        data: {
          mode: "local",
          username: "root",
          targets: [],
          must_change_password: true,
        },
      },
    }),
  );
  await page.goto("/config?section=password");
  const card = page.locator("#password-config");
  await expect(card).toContainText("before opening the console");
  await expect(page).toHaveURL("/login");
  await page.reload();
  await expect(card).toContainText("before opening the console");
  expect(requests).toEqual(Array(2).fill("/api/v1/system/config/auth/session"));
  await card.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByRole("button", { name: "Login" })).toBeVisible();
  expect(
    await page.evaluate(() => localStorage.getItem("LANDSCAPE_TOKEN")),
  ).toBeNull();
});
