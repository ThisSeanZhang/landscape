import {
  deleteContainer,
  deleteContainerNetwork,
  getContainer,
  getContainerLogs,
  getContainerNetwork,
  inspectContainer,
  listContainerFiles,
  listContainerNetworks,
  listContainers,
  previewContainerFile,
  resetContainerRootfs,
  restartContainer,
  startNativeContainer,
  stopNativeContainer,
  createContainer,
  updateContainer,
  createContainerNetwork,
  updateContainerNetwork,
} from "@landscape-router/types/api/container/container";
import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import {
  cancelContainerImageTask,
  createContainerRegistry,
  deleteContainerRegistry,
  gcContainerImages,
  getContainerRegistry,
  importContainerImage,
  listContainerImageTasks,
  listContainerImages,
  listContainerRegistries,
  pullContainerImage,
  removeContainerImage,
  updateContainerRegistry,
} from "@landscape-router/types/api/container-images/container-images";
import type {
  Container,
  ContainerDetail,
  ContainerFileListResp,
  ContainerFilePreviewResp,
  ContainerImagePullReq,
  ContainerImageSummary,
  ContainerImageTask,
  ContainerInspect,
  ContainerLogsResp,
  ContainerNetwork,
  ContainerRegistry,
  ContainerRuntimeState,
} from "@landscape-router/types/api/schemas";

export async function list_containers(): Promise<ContainerDetail[]> {
  return listContainers();
}

export async function get_container(id: string): Promise<ContainerDetail> {
  return getContainer(id);
}

export async function create_container(
  container: Container,
): Promise<Container> {
  return createContainer(container);
}

export async function update_container(
  id: string,
  container: Container,
): Promise<Container> {
  return updateContainer(id, container);
}

export async function delete_container(
  id: string,
  force = false,
): Promise<void> {
  await deleteContainer(id, { force });
}

export async function start_container(
  id: string,
): Promise<ContainerRuntimeState> {
  return startNativeContainer(id);
}

export async function stop_container(id: string): Promise<void> {
  await stopNativeContainer(id);
}

export async function restart_container(
  id: string,
): Promise<ContainerRuntimeState> {
  return restartContainer(id);
}

export async function reset_container_rootfs(
  id: string,
  restart = false,
): Promise<ContainerRuntimeState> {
  return resetContainerRootfs(id, { restart });
}

export async function get_container_logs(
  id: string,
  tail_bytes?: number,
): Promise<ContainerLogsResp> {
  return getContainerLogs(
    id,
    tail_bytes !== undefined ? { tail_bytes } : undefined,
  );
}

export async function inspect_container(id: string): Promise<ContainerInspect> {
  return inspectContainer(id);
}

export async function list_container_files(
  id: string,
  path = "/",
  changes_only = false,
): Promise<ContainerFileListResp> {
  return listContainerFiles(id, { path, changes_only });
}

export async function preview_container_file(
  id: string,
  path: string,
  silent = false,
): Promise<ContainerFilePreviewResp> {
  return previewContainerFile(
    id,
    { path },
    silent ? { silent: true } : undefined,
  );
}

export async function download_container_file(
  id: string,
  path: string,
  filename: string,
): Promise<void> {
  const token = localStorage.getItem(LANDSCAPE_TOKEN_KEY) ?? "";
  const url = `/api/v1/container/containers/${encodeURIComponent(id)}/files/download?path=${encodeURIComponent(path)}`;
  const resp = await fetch(url, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!resp.ok) {
    throw new Error(`Download failed (${resp.status})`);
  }
  const blob = await resp.blob();
  const objectUrl = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

export async function list_container_networks(): Promise<ContainerNetwork[]> {
  return listContainerNetworks();
}

export async function get_container_network(
  id: string,
): Promise<ContainerNetwork> {
  return getContainerNetwork(id);
}

export async function create_container_network(
  network: ContainerNetwork,
): Promise<ContainerNetwork> {
  return createContainerNetwork(network);
}

export async function update_container_network(
  id: string,
  network: ContainerNetwork,
): Promise<ContainerNetwork> {
  return updateContainerNetwork(id, network);
}

export async function delete_container_network(id: string): Promise<void> {
  await deleteContainerNetwork(id);
}

export async function list_container_images(): Promise<
  ContainerImageSummary[]
> {
  return listContainerImages();
}

export async function pull_container_image(
  req: ContainerImagePullReq,
): Promise<string> {
  return pullContainerImage(req);
}

export async function gc_container_images(all = false): Promise<number> {
  return gcContainerImages({ all });
}

export async function remove_container_image(id: string): Promise<void> {
  await removeContainerImage(encodeURIComponent(id));
}

export async function list_container_image_tasks(): Promise<
  ContainerImageTask[]
> {
  return listContainerImageTasks();
}

export async function cancel_container_image_task(id: string): Promise<void> {
  await cancelContainerImageTask(id);
}

export async function import_container_image(
  file: File,
): Promise<ContainerImageSummary[]> {
  // Large offline image archives (up to 512 MiB) need far more than the
  // default 30s axios timeout for upload + extraction + layer verification.
  return importContainerImage({ file }, { timeout: 10 * 60 * 1000 });
}

export async function list_container_registries(): Promise<
  ContainerRegistry[]
> {
  return listContainerRegistries();
}

export async function get_container_registry(
  id: string,
): Promise<ContainerRegistry> {
  return getContainerRegistry(id);
}

export async function create_container_registry(
  registry: ContainerRegistry,
): Promise<ContainerRegistry> {
  return createContainerRegistry(registry);
}

export async function update_container_registry(
  id: string,
  registry: ContainerRegistry,
): Promise<ContainerRegistry> {
  return updateContainerRegistry(id, registry);
}

export async function delete_container_registry(id: string): Promise<void> {
  await deleteContainerRegistry(id);
}
