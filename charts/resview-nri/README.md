# resview-nri Helm Chart

用于在 Kubernetes 集群中以 DaemonSet 方式部署 `resview-nri` NRI 插件。

## 安装与升级

### 默认安装（按 Pod/容器注解启用）

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system
```

### 按策略自动启用并开启 Prometheus 监控

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system \
  --set metrics.addr=:9402 \
  --set policy.defaultEnabled=true \
  --set policy.podLabelSelector.resview=enabled
```

### 固定数据盘虚拟设备命名

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system \
  --set 'blockDevices.priorityMounts={/mnt/data,/mnt/cache}'
```

## 参数参考（`values.yaml`）

完整默认配置见 [values.yaml](values.yaml)。

| 参数键 | 默认值 | 说明 |
| --- | --- | --- |
| `image.repository` | `ghcr.io/scclabs/resview-nri` | 容器镜像仓库地址 |
| `image.tag` | `""`（默认使用 `Chart.appVersion`） | 容器镜像标签覆盖值 |
| `image.pullPolicy` | `IfNotPresent` | 镜像拉取策略 |
| `imagePullSecrets` | `[]` | 私有镜像拉取凭证列表 |
| `nriSocketPath` | `/var/run/nri/nri.sock` | 宿主机 NRI Socket 路径（containerd 或 CRI-O） |
| `optDir` | `/opt/resview-nri` | 宿主机静态二进制安装目录 |
| `runtimeRoot` | `/run/resview-nri` | 宿主机运行时目录，存放 FUSE 挂载与 `state.slab` |
| `pluginName` | `resview-nri` | NRI 插件名称 |
| `pluginIdx` | `"05"` | NRI 插件槽位索引 |
| `logLevel` | `info` | 日志级别（`--log-level`） |
| `logFormat` | `text` | 日志格式（`--log-format`） |
| `fuseWorkers` | `4` | 并发 FUSE 工作协程数（`--fuse-workers`） |
| `disableLoadAvg` | `false` | 已弃用：`policy.disabledModules: [loadavg]` 的别名 |
| `policy.defaultEnabled` | `false` | 对匹配策略条件的 Pod 默认启用虚拟化（`--default-enabled`） |
| `policy.includeNamespaces` | `[]` | 命名空间白名单（`--include-namespaces`） |
| `policy.excludeNamespaces` | `["kube-system","kube-public","kube-node-lease"]` | 命名空间黑名单（`--exclude-namespaces`；始终渲染，设为 `[]` 表示不排除任何命名空间） |
| `policy.podLabelSelector` | `{}` | Pod 标签选择器（`k: v` 映射，按确定顺序格式化为 `--pod-label-selector`） |
| `policy.defaultScope` | `container` | 默认视图统计范围（`container` 或 `pod`） |
| `policy.cpuRounding` | `ceil` | 默认 CPU 配额取整方式（`ceil`、`round` 或 `floor`） |
| `policy.cpuFallbackRequests` | `false` | 未设置 CPU limit 时回退使用 CPU requests |
| `policy.topologyMode` | `virtual` | 默认 sysfs CPU/NUMA 拓扑模式（`virtual` 单 Socket/单 NUMA，或 `host` 在配置 `cpuset` 时反映真实宿主机拓扑） |
| `policy.disabledModules` | `[]` | 全局禁用的虚拟化模块列表（`--disabled-modules`） |
| `blockDevices.priorityMounts` | `[]` | 优先编号（`vda`、`vdb`、...）的挂载目标路径（`--priority-mounts`） |
| `blockDevices.ignoreMounts` | `[]` | 从块设备发现中排除的挂载目标路径（`--ignore-mounts`） |
| `blockDevices.allowHostRootMounts` | `[]` | 允许暴露宿主机根盘的挂载目标路径（`--allow-host-root-mounts`） |
| `blockDevices.diskNamePrefix` | `vd` | 虚拟磁盘名前缀（`--disk-name-prefix`） |
| `metrics.enabled` | `false` | 是否启用 Prometheus `/metrics` 端点与 metrics `Service` |
| `metrics.addr` | `""` | Prometheus HTTP 监听地址覆盖值（如 `":9402"`）。非空或 `metrics.enabled=true` 时自动启用容器端口、`Service` 及 Pod 抓取注解 |
| `metrics.port` | `9402` | Prometheus 监听端口（当 `metrics.addr` 为空且 `metrics.enabled=true` 时使用） |
| `metrics.serviceMonitor.enabled` | `false` | 是否创建 Prometheus Operator `ServiceMonitor`（需同时开启 `metrics.enabled` 或 `metrics.addr`） |
| `admissionPolicy.enabled` | `false` | 是否部署 Kubernetes `ValidatingAdmissionPolicy` 与 Binding 以限制非豁免调用方设置或修改 `resview.nri.scclabs.dev/*` Pod 注解 |
| `admissionPolicy.exemptGroups` | `["system:masters"]` | 允许设置/修改 `resview.nri.scclabs.dev/*` 注解的用户组列表（支持显式设为空列表 `[]`） |
| `admissionPolicy.exemptServiceAccounts` | `[]` | 允许设置/修改 `resview.nri.scclabs.dev/*` 注解的 ServiceAccount 列表 |
| `priorityClassName` | `system-node-critical` | DaemonSet Pod 优先级类 |
| `nodeSelector` | `{}` | DaemonSet 节点选择器 |
| `tolerations` | `[{"operator":"Exists"}]` | DaemonSet 容忍度配置 |
| `affinity` | `{}` | DaemonSet 亲和性配置 |
| `resources` | `requests: 10m/16Mi`, `limits: 200m/128Mi` | DaemonSet 容器资源请求与限制 |
