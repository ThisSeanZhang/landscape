import {
  deleteContainer,
  deleteContainerNetwork,
  getContainer,
  getContainerLogs,
  getContainerNetwork,
  listContainerNetworks,
  listContainers,
  restartContainer,
  startNativeContainer,
  stopNativeContainer,
  upsertContainer,
  upsertContainerNetwork,
} from "@landscape-router/types/api/container/container";
import {
  gcContainerImages,
  listContainerImageTasks,
  listContainerImages,
  pullContainerImage,
  removeContainerImage,
} from "@landscape-router/types/api/container-images/container-images";
import type {
  Container,
  ContainerDetail,
  ContainerImagePullReq,
  ContainerImageSummary,
  ContainerImageTask,
  ContainerLogsResp,
  ContainerNetwork,
  ContainerRuntimeState,
} from "@landscape-router/types/api/schemas";

export async function list_containers(): Promise<ContainerDetail[]> {
  return listContainers();
}

export async function get_container(id: string): Promise<ContainerDetail> {
  return getContainer(id);
}

export async function upsert_container(
  container: Container,
): Promise<Container> {
  return upsertContainer(container);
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

export async function get_container_logs(
  id: string,
  tail_bytes?: number,
): Promise<ContainerLogsResp> {
  return getContainerLogs(
    id,
    tail_bytes !== undefined ? { tail_bytes } : undefined,
  );
}

export async function list_container_networks(): Promise<ContainerNetwork[]> {
  return listContainerNetworks();
}

export async function get_container_network(
  id: string,
): Promise<ContainerNetwork> {
  return getContainerNetwork(id);
}

export async function upsert_container_network(
  network: ContainerNetwork,
): Promise<ContainerNetwork> {
  return upsertContainerNetwork(network);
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
