import { effectScope, ref } from "vue";
import { expect, it } from "vitest";
import { useSavedPortalPassword } from "./useSavedPortalPassword";

it("drops a pending password clear immediately when the username or profile changes", () => {
  const scope = effectScope();
  const selection = ref("profile-a");
  const username = ref("demo");
  const state = scope.run(() => useSavedPortalPassword(selection, username))!;
  state.resetSavedPassword({
    profile_id: selection.value,
    credentials: { username: username.value, has_password: true },
  });
  for (const field of [username, selection]) {
    const original = field.value;
    state.clearPassword.value = true;
    expect(state.canKeepSavedPassword.value).toBe(false);
    field.value = "other";
    expect(state.sameCredentialBinding.value).toBe(false);
    expect(state.clearPassword.value).toBe(false);
    field.value = original;
    expect(state.canKeepSavedPassword.value).toBe(true);
  }
  scope.stop();
});
