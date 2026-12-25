import { describe, expect, it } from "vitest";
import {
  formatImagePlatform,
  mutableImageTags,
  shortDigest,
  taskProgress,
  taskState,
} from "./image";

describe("container image helpers", () => {
  it("filters out immutable digest refs when computing mutable tags", () => {
    expect(
      mutableImageTags({
        id: "sha256:1234",
        references: [
          "docker.io/library/alpine:latest",
          "docker.io/library/alpine@sha256:abcdef",
          "ghcr.io/foo/bar:1.0",
        ],
      }),
    ).toEqual(["docker.io/library/alpine:latest", "ghcr.io/foo/bar:1.0"]);
  });

  it("formats platform and short digests cleanly", () => {
    expect(
      formatImagePlatform({
        id: "sha256:1",
        os: "linux",
        architecture: "arm64",
      }),
    ).toBe("linux/arm64");
    expect(formatImagePlatform({ id: "sha256:1" })).toBeNull();
    expect(
      shortDigest(
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      ),
    ).toBe("sha256:0123456789ab…");
  });

  it("derives task state and progress including cancelled tasks", () => {
    expect(
      taskState({
        id: "1",
        image_name: "alpine:latest",
        complete: false,
        cancelled: false,
        layers: {},
      }),
    ).toBe("running");

    expect(
      taskState({
        id: "2",
        image_name: "alpine:latest",
        complete: true,
        cancelled: true,
        layers: {},
      }),
    ).toBe("cancelled");

    expect(
      taskProgress({
        id: "3",
        image_name: "alpine:latest",
        complete: false,
        cancelled: false,
        layers: {
          a: { id: "a", current: 50, total: 100 },
          b: { id: "b", current: 100, total: 100 },
        },
      }),
    ).toBe(75);

    expect(
      taskProgress({
        id: "4",
        image_name: "alpine:latest",
        complete: true,
        cancelled: false,
        layers: {},
      }),
    ).toBe(100);
  });
});
