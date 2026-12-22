import { effectScope, nextTick, ref } from "vue";
import { expect, it, vi } from "vitest";
import { WanLink } from "@/lib/network/wan/wan_link";
import { useWanLinkDraft } from "./useWanLinkDraft";

const store = {
  UPDATE_INFO: vi.fn(async () => {}),
  DRAFT_NODE_LINK: vi.fn<() => WanLink>(),
};
vi.mock("@/stores/network/wan_link", () => ({ useWanLinkStore: () => store }));
vi.mock("naive-ui", () => ({ useMessage: () => ({}) }));
vi.mock("vue-i18n", () => ({ useI18n: () => ({ t: (key: string) => key }) }));

it("reloads the WAN version and reinitializes the Portal form after a write conflict", async () => {
  const scope = effectScope();
  const show = ref(true);
  const username = ref("");
  const draft = (version: number, user: string) =>
    new WanLink({
      id: "wan-a",
      update_at: version,
      portal: {
        enable: true,
        profile_id: "profile-a",
        credentials: { username: user },
      },
    });
  store.DRAFT_NODE_LINK.mockReturnValueOnce(
    draft(1, "first"),
  ).mockReturnValueOnce(draft(2, "latest"));
  const form = scope.run(() =>
    useWanLinkDraft({ iface_name: "eth0", linkId: "wan-a" }, show, (link) => {
      username.value = link.portal.credentials?.username ?? "";
    }),
  )!;
  await nextTick();
  expect(form.link.value.update_at).toBe(1);
  username.value = "unsaved";
  form.reload();
  expect(form.ready.value).toBe(false);
  await nextTick();
  await nextTick();
  expect(store.UPDATE_INFO).toHaveBeenCalledTimes(2);
  expect(form.ready.value).toBe(true);
  expect(form.link.value.update_at).toBe(2);
  expect(username.value).toBe("latest");
  expect(show.value).toBe(true);
  scope.stop();
});
