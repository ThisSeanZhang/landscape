import type {
  ContainerImageSummary,
  ContainerImageTask,
} from "@landscape-router/types/api/schemas";

export type ImageTaskState = "running" | "complete" | "cancelled" | "failed";

/**
 * Filter an image's references down to mutable tags (excluding immutable
 * `@sha256:...` digest references) that can be re-pulled / checked for updates.
 */
export function mutableImageTags(img: ContainerImageSummary): string[] {
  return (img.references ?? []).filter((ref) => !ref.includes("@"));
}

export function formatImagePlatform(img: ContainerImageSummary): string | null {
  if (img.os && img.architecture) {
    return `${img.os}/${img.architecture}`;
  }
  return img.architecture || img.os || null;
}

export function shortDigest(digest: string): string {
  const colonIdx = digest.indexOf(":");
  if (colonIdx !== -1 && digest.length > colonIdx + 13) {
    return `${digest.slice(0, colonIdx + 13)}…`;
  }
  return digest;
}

export function formatImageCreated(created?: string): string | null {
  if (!created) return null;
  const date = new Date(created);
  if (Number.isNaN(date.getTime())) return created;
  return date.toLocaleString();
}

export function taskState(task: ContainerImageTask): ImageTaskState {
  if (task.error) return "failed";
  if (task.cancelled) return "cancelled";
  if (task.complete) return "complete";
  return "running";
}

export function taskProgress(task: ContainerImageTask): number {
  const state = taskState(task);
  if (state === "complete") return 100;
  const items = Object.values(task.layers ?? {});
  if (items.length === 0) return 0;
  let current = 0;
  let total = 0;
  for (const item of items) {
    if (item.total && item.total > 0) {
      total += item.total;
      current += Math.min(item.current ?? 0, item.total);
    }
  }
  if (total === 0) return 0;
  return Math.min(100, Math.round((current / total) * 100));
}
