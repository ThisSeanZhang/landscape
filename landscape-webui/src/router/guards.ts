import { START_LOCATION, type NavigationGuard } from "vue-router";
import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import { useAuthSessionStore } from "@/stores/app/auth_session";
import { useCapabilityStore } from "@/stores/system/capability";

export const passwordChangeGuard: NavigationGuard = async (to, from) => {
  const auth = useAuthSessionStore();
  if (
    from === START_LOCATION &&
    !auth.session &&
    !auth.checking &&
    localStorage.getItem(LANDSCAPE_TOKEN_KEY)
  ) {
    await auth.load(true);
  }
  if (
    to.name !== "Login" &&
    (auth.checking || auth.session?.must_change_password)
  ) {
    return { name: "Login", replace: true, state: { redirect: to.fullPath } };
  }
  return true;
};

export const capabilityGuard: NavigationGuard = async (to, from) => {
  const capability = to.meta.capability as string | undefined;
  if (!capability) {
    return true;
  }

  const capabilityStore = useCapabilityStore();
  await capabilityStore.LOAD();

  if (capabilityStore.HAS(capability)) {
    return true;
  }

  // Remember where the user came from so the unavailable page can offer a
  // back action. Avoid bouncing back to another unavailable route.
  const fromCapability = from.meta.capability as string | undefined;
  const origin =
    from.path !== "/unavailable" &&
    !(fromCapability && !capabilityStore.HAS(fromCapability))
      ? from.fullPath
      : "/";

  return { path: "/unavailable", state: { redirect: origin } };
};
