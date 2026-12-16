import type { NavigationGuard } from "vue-router";
import { useCapabilityStore } from "@/stores/system/capability";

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
