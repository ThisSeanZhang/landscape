import { effectScope, ref } from "vue";
import { expect, it } from "vitest";
import { usePortalParamDrafts } from "./usePortalParamDrafts";

it("does not leak reloaded profile params into the previous selection on conflict reload", () => {
  const scope = effectScope();
  const selection = ref<string | null>(null);
  const { params, hydrateSelection } = scope.run(() =>
    usePortalParamDrafts(selection),
  )!;

  // User A opens WAN bound to profile P with param ac_id=1.
  hydrateSelection("profile-p", { ac_id: "1" });
  expect(selection.value).toBe("profile-p");
  expect(params.value).toEqual({ ac_id: "1" });

  // User B switches WAN to profile Q with param ac_id=9; conflict reload hydrates Q.
  hydrateSelection("profile-q", { ac_id: "9" });
  expect(selection.value).toBe("profile-q");
  expect(params.value).toEqual({ ac_id: "9" });

  // Switching back to profile P must NOT inherit Q's params.
  selection.value = "profile-p";
  expect(params.value).toEqual({});

  // Switching back to Q restores Q's params.
  selection.value = "profile-q";
  expect(params.value).toEqual({ ac_id: "9" });

  // A campus preset can hold WAN parameters before it has a saved profile ID.
  selection.value = "template:ncjti-student";
  expect(params.value).toEqual({});
  params.value.isp = "unicom";
  selection.value = "profile-q";
  expect(params.value).toEqual({ ac_id: "9" });
  selection.value = "template:ncjti-student";
  expect(params.value).toEqual({ isp: "unicom" });

  hydrateSelection(null);
  selection.value = "template:ncjti-student";
  expect(params.value).toEqual({});

  scope.stop();
});
