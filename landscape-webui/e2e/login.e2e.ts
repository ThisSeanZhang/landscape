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
