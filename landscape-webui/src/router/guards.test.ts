import { createPinia, setActivePinia } from "pinia";
import { createMemoryHistory, createRouter } from "vue-router";
import { afterEach, expect, it, vi } from "vitest";
import { get_auth_session } from "@/api/system/auth";
import { useAuthSessionStore } from "@/stores/app/auth_session";
import { capabilityGuard, passwordChangeGuard } from "./guards";

const loadCapabilities = vi.hoisted(() => vi.fn());
vi.mock("@/api/system/auth", () => ({ get_auth_session: vi.fn() }));
vi.mock("@/stores/system/capability", () => ({
  useCapabilityStore: () => ({ LOAD: loadCapabilities, HAS: () => true }),
}));

const local = {
  mode: "local" as const,
  username: "root",
  must_change_password: true,
  targets: [],
};

function setup() {
  setActivePinia(createPinia());
  vi.stubGlobal("localStorage", { getItem: () => "saved-token" });
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: "/login", name: "Login", component: {} },
      { path: "/test", component: {}, meta: { capability: "test" } },
    ],
  });
  router.beforeEach(passwordChangeGuard);
  router.beforeEach(capabilityGuard);
  return { router, auth: useAuthSessionStore() };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

it("checks a restored session before loading capabilities on a deep link", async () => {
  const { router, auth } = setup();
  vi.mocked(get_auth_session).mockResolvedValueOnce(local);
  await router.push("/test");
  expect(router.currentRoute.value.name).toBe("Login");
  expect(get_auth_session).toHaveBeenCalledOnce();
  expect(auth.session).toEqual(local);
  expect(loadCapabilities).not.toHaveBeenCalled();

  await router.push("/test");
  expect(router.currentRoute.value.name).toBe("Login");
  expect(loadCapabilities).not.toHaveBeenCalled();
});

it("blocks management navigation immediately after a restricted login", async () => {
  const { router, auth } = setup();
  auth.requirePasswordChange("root");
  await router.push("/test");
  expect(auth.session).toEqual(local);
  expect(router.currentRoute.value.name).toBe("Login");
  expect(get_auth_session).not.toHaveBeenCalled();
  expect(loadCapabilities).not.toHaveBeenCalled();
});

it("keeps a failed lookup gated until retry confirms the session", async () => {
  const { router, auth } = setup();
  vi.mocked(get_auth_session)
    .mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValueOnce({ ...local, must_change_password: false });
  await router.push("/test");
  expect(router.currentRoute.value.name).toBe("Login");
  expect(auth.checking).toBe(true);
  expect(loadCapabilities).not.toHaveBeenCalled();
  await auth.load();
  expect(auth.checking).toBe(false);
  await router.push("/test");
  expect(loadCapabilities).toHaveBeenCalledOnce();
});

it("keeps temporary recovery available and ignores an outdated lookup", async () => {
  const { router, auth } = setup();
  vi.mocked(get_auth_session).mockResolvedValueOnce({
    ...local,
    mode: "temporary",
    must_change_password: false,
  });
  await router.push("/test");
  expect(loadCapabilities).toHaveBeenCalledOnce();
  vi.mocked(get_auth_session).mockResolvedValueOnce({
    ...local,
    must_change_password: false,
  });
  const stale = auth.load(true);
  auth.requirePasswordChange("root");
  await stale;
  expect(auth.session).toEqual(local);
});
