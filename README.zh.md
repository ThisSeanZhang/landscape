<div align="center">

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-green.svg)](https://www.gnu.org/licenses/gpl-3.0)  

**Landscape 按域名路由流量——不止 IP。每个 flow 拥有独立 DNS 服务器**

**DNS 应答填充内核 eBPF map。数据包通过 XDP/TC 导向**

**无用户态数据路径。无 iptables**

> 基于 Rust / eBPF 开发。

</div>

[简体中文](./README.zh.md) | [繁體中文](./README.zh-Hant.md) | [English](./README.md) | [文档](https://landscape.whileaway.dev/)

## 截图
![Landscape Web UI](./assets/main.zh.png)

## 架构

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/arch-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/arch-light.svg">
  <img alt="Landscape 架构图" src="./assets/arch-light.svg">
</picture>

Landscape 将流量导向分为两层：

**DNS 平面（用户态）。** flow 即策略组，设备通过 IP/MAC 加入。每个 flow 拥有独立的 Hickory DNS 服务器，独立缓存、上游（UDP/DoH/DoT/DoQ）和规则。DNS 应答填充对应流的 eBPF map。

**数据平面（内核态）。** XDP 与 TC 钩子读取 eBPF map，直接在内核中导向数据包。命中 flow 的数据包按策略导向，其余流量直接通过，不产生用户态切换开销。

DNS 解析 → eBPF 流 map → TC/XDP 内核导向 → 接口路由

DNS 平面决策。内核执行。

## 核心特性
* DNS 驱动 eBPF 分流 — DNS 应答填充对应流的 kernel map
* 细粒度 NAT — 默认采用比对称型 NAT 更严格的策略，按域名/IP 放通全锥型 NAT（[详情](https://landscape.whileaway.dev/zh/features/nat.html)）
* 每流独立 DNS 隔离 — 独立缓存与上游配置，无跨流泄漏
* 命中 flow 的数据包导入 Docker 容器 — 可运行任意 TProxy 兼容程序
* 地理数据库管理 — 支持 DAT/TXT 格式
* 完整 REST API — UI 所有功能均可脚本化

## 为什么选择 Landscape

**标准 Linux，不被锁定。** Debian、Arch、openSUSE。不仅是你的“路由”，更是“你的”路由。

**升级无忧。** 单目录管理。替换二进制即升级，配置自动迁移，降级同样支持。

**NAT，按需开放。** BT/PT 按需使用全锥型 NAT，其余默认使用严格 NAT — 域名/IP 级控制，不搞一刀切。

**故障不扩散。** 每流独立 DNS 和分流策略。容器挂了？只有经过它的流量受影响。

## 使用 lkit 安装

[Landscape Kit](https://github.com/landscape-router/landscape-kit) 提供 `lkit` 控制台与 CLI，用于安装和管理 Landscape —— 首次部署、更新、版本切换、备份/恢复、修复以及网络接管。

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/landscape-router/landscape-kit/releases/latest/download/install.sh | sudo sh
# 或者：
wget -qO- https://github.com/landscape-router/landscape-kit/releases/latest/download/install.sh | sudo sh
```

然后启动控制台：

```bash
sudo lkit
```

`sudo lkit` 会打开交互式控制台。自动化场景请使用明确的子命令，例如 `sudo lkit --non-interactive install --password-file /root/lkit-password`。发布二进制支持基于 glibc 的 Linux `x86_64` 与 `aarch64`；不支持 Alpine 等 musl 发行版。

如果你希望手动安装，仍可使用下面的步骤。

## 快速开始

### 前提条件

- Linux 内核 ≥ 6.12，启用 BTF/BPF，需要 `root` 权限；不支持非 Linux 内核（FreeBSD、macOS）
- Docker（可选，用于容器导流）

### 1. 创建配置目录

```bash
mkdir -p /root/.landscape-router
```

### 2. 下载发布资源

- 从 [Releases](https://github.com/ThisSeanZhang/landscape/releases)（后端二进制和前端静态资源分开发布）
  - 下载 `static.zip`
  - 下载对应架构的 `landscape-webserver` 二进制文件
- 解压到 `/root/.landscape-router/static`（可额外指定，此为默认路径）

### 3. 启动 Landscape

使用 `root` 运行：

```bash
./landscape-webserver
```

默认配置目录为 `/root/.landscape-router`，HTTPS 端口为 `6443`。全新安装时，如未配置凭据，Landscape 会为 `root` 生成随机密码。请以 root 身份运行 `./landscape-webserver auth info` 查看密码，首次登录时按提示修改。

**从旧版升级时**，Landscape 会将当次生效的用户名和密码哈希保存为本地账号，包括启动参数或环境变量指定的凭据。之前使用 `root/root` 的用户仍可用它登录，进入管理界面前必须改密。请在可信网络中完成首次登录。

使用 `--pass` 或 `LANDSCAPE_ADMIN_PASS` 启动时，WebUI 会提示当前使用临时凭据。迁移完成后，再次指定临时密码不会覆盖本地密码。忘记本地密码时，可用新的临时密码启动，登录 WebUI 重置本地密码，然后移除临时参数或环境变量并重启。

如需通过 WebUI 创建首个管理员，请在首次启动前将 `landscape.toml` 中 `[auth]` 下的 `allow_web_init` 设为 `true`，并在可信网络中完成初始化。

Landscape 可以在没有预置配置文件的情况下直接启动。如果你想通过 `landscape_init.toml` 进行初始化，请查看文档站中的配置说明。

更多参数可通过 `./landscape-webserver --help` 查看。

### 4. 打开管理界面

- `http://landscape.local:6300` 会自动跳转到 HTTPS
- `https://landscape.local:6443` 打开 Web UI
- `https://landscape.local:6443/docs/` 打开 REST API 文档，旧地址 `/api/docs` 会跳转到这里。
- 下载当前服务的 OpenAPI 文档（[JSON](https://landscape.local:6443/api/openapi.json) 或 [YAML](https://landscape.local:6443/api/openapi.yaml)），可用于自定义文档展示或生成客户端。

## systemd 服务

确认服务运行正常后，可以把它配置成 `systemd` 服务：

```ini
[Unit]
Description=Landscape Router

[Service]
ExecStart=/root/landscape-webserver
Restart=always
User=root
LimitMEMLOCK=infinity

[Install]
WantedBy=multi-user.target
```

请把 `ExecStart` 改成你实际的二进制路径。

## 开发

构建指南：[BUILD.md](./BUILD.md) | [BUILD.zh.md](./BUILD.zh.md)

## License

- `landscape-ebpf`：[GNU General Public License v2.0](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html)
- 其他部分：[GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.html)

如果你有建议或遇到问题，请在这里提交 Issue：<https://github.com/ThisSeanZhang/landscape/issues>
