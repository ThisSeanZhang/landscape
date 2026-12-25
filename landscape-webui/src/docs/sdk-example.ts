import axios from "axios";
import { setAxiosInstance } from "@landscape-router/types/mutator.ts";
import { loginHandler } from "@landscape-router/types/api/auth/auth.ts";
import { getBasicSysInfo } from "@landscape-router/types/api/system-info/system-info.ts";

const http = axios.create({ baseURL: "https://router.example:6443" });
http.interceptors.response.use((response) => response.data);
setAxiosInstance(http);

export async function readRouterInfo(username: string, password: string) {
  const { token } = await loginHandler({ username, password });
  http.defaults.headers.common.Authorization = `Bearer ${token}`;
  return getBasicSysInfo();
}
