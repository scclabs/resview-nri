# resview-nri

面向 containerd 与 CRI-O 的零端口 NRI 插件（`05-resview-nri`），在 PSA `baseline` 安全标准下为非特权 Kubernetes Pod 提供精准的容器级 `free`、`lscpu`、`iostat`、`top`、`uptime`、`/proc/loadavg`、`/proc/swaps` 与 `/proc/pressure/*` 资源视图（业务 Pod **零 `hostPath` 卷**、**零 Mutating Webhook**），并支持可选的按容器单进程 OOM 隔离。

## 核心特性

- **无侵入与安全合规**：无需修改业务 Pod 权限，无需挂载 `hostPath`，无需部署 Webhook，天然兼容 Pod Security Admission `baseline`。
- **容器级 `/proc` 与 `/sys` 虚拟化**：统一由宿主机独立 FUSE v7 数据面按调用方 cgroup v2 与 `state.slab` 实时渲染，磁盘零每容器临时文件，支持原地垂直扩缩容（In-Place Pod Vertical Scaling）即时生效。
- **模块化按需开关**：支持按全局、Pod 或容器粒度灵活启用/禁用 12 个虚拟化模块，支持 `container` / `pod` 视图范围及 `virtual` / `host` CPU/NUMA 拓扑模式。
- **零停机平滑升级**：DaemonSet 滚动更新时通过 Unix Socket `SCM_RIGHTS` 移交 `/dev/fuse` 文件描述符，运行中容器不断连、不出现 `ENOTCONN`。
- **单进程 OOM 隔离**：支持通过注解配置 cgroup v2 `memory.oom.group=0`，使 OOM 时仅终止单个子进程而非杀死 PID 1。

## 快速开始

### 1. 安装 DaemonSet（默认按需开启）

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system --version 1.0.0
```

如需启用 Prometheus 指标（端口 `9402`）并对带有 `resview=enabled` 标签的 Pod 自动开启虚拟化：

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system --version 1.0.0 \
  --set metrics.addr=:9402 \
  --set policy.defaultEnabled=true \
  --set policy.podLabelSelector.resview=enabled
```

如环境中存在固定的数据盘挂载路径，可将其映射为稳定的虚拟磁盘名（如 `vda`、`vdb`）：

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system --version 1.0.0 \
  --set 'blockDevices.priorityMounts={/mnt/data,/mnt/cache}'
```

更多 Helm 部署参数请参见 [Helm Chart 文档](charts/resview-nri/README.md)。

### 2. 为 Pod 启用资源视图

在默认模式（`--default-enabled=false`）下，通过 Pod 或容器注解即可按需启用：

```yaml
metadata:
  annotations:
    resview.nri.scclabs.dev/enable: "true"
    # 可选：为指定容器开启单进程 OOM 隔离
    resview.nri.scclabs.dev/single-process-oom.app: "true"
```

所有注解、模块开关及 CLI 参数详见 [配置参考](docs/configuration.md)。

## 虚拟化视图一览

| 类别 | 容器内路径 | 数据来源与行为 |
| --- | --- | --- |
| 按调用方 `/proc` 视图 | `/proc/meminfo`、`/proc/cpuinfo`、`/proc/stat`、`/proc/uptime`、`/proc/loadavg`、`/proc/diskstats`、`/proc/swaps`、`/proc/pressure/{cpu,memory,io}` | 由 `<runtimeRoot>/fuse/` 按调用方 PID 所属 cgroup v2 实时渲染，绝不回退泄露宿主机 `/proc` 值。 |
| 按容器动态子树 | `/sys/devices/system/cpu`、`/sys/devices/system/node`、`/sys/block`、`/proc/partitions` | 由 `<runtimeRoot>/fuse/c/<container-key>/` 根据 `state.slab` 记录按需合成，资源变更下次读取即生效。 |

详细字段说明与模块列表请参见 [配置参考](docs/configuration.md)。

## 运行时与架构支持

- **containerd 与 CRI-O 兼容**：通过标准 NRI Unix Socket（默认 `/var/run/nri/nri.sock`，可在 Helm 中通过 `nriSocketPath` 配置）同时支持 containerd 和 CRI-O。cgroup v2 路径解析兼容 systemd 与 cgroupfs 两种驱动（`cri-containerd-<id>.scope`、`crio-<id>.scope` 且排除 `crio-conmon-*`、`pod<uid>/<id>`、`pod<uid>/crio-<id>`），并严格在 Pod UID 段之后定位外层容器 ID。
- **Raw Block PVC（`volumeMode: Block`）支持**：除文件系统挂载的 PVC 外，块设备发现还支持将原始块设备节点解析为整盘 `(major, minor)`，在 `/proc/diskstats`、`/proc/partitions` 和 `/sys/block` 中暴露为 `vda`+，不泄露宿主机磁盘。
- **ARM64 支持**：同时支持 `linux/amd64` 与 `linux/arm64`。`/proc/cpuinfo` 兼容 ARM64 字段（`processor`、`BogoMIPS`、`Features`、`CPU implementer/architecture/variant/part/revision`），`/sys/devices/system/cpu` 保留 ARM64 `regs/identification` 属性。
- **多容器 Pod 隔离**：每个容器拥有独立的 `state.slab` 记录与 `fuse/c/<container-key>/` 视图子树，可分别配置 `scope`、CPU/内存覆盖值、取整方式、模块集合与块设备列表。

## 文档导航

| 文档 | 内容说明 |
| --- | --- |
| [架构与工作原理](docs/architecture.md) | 整体架构、NRI 控制面、`state.slab` 共享内存表、FUSE 数据面、OCI Hook 与零停机升级机制 |
| [配置参考](docs/configuration.md) | 虚拟化文件详解、模块化开关、Pod/容器注解参考与完整 CLI 参数说明 |
| [运维与诊断指南](docs/operations.md) | `--status` 状态查询、`--health-check` 健康检查、Prometheus 监控指标与 `--cleanup` 节点清理卸载 |
| [安全模型](docs/security.md) | DaemonSet 最小权限、FUSE 权限降级与 Fail-Closed 隔离、OCI Hook 防符号链接劫持与通信校验 |
| [Helm Chart 文档](charts/resview-nri/README.md) | Helm 安装升级示例与完整 `values.yaml` 参数参考 |
