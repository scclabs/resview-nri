# 配置参考

本文档详细说明 `resview-nri` 的虚拟化文件、模块化开关、Pod/容器注解以及完整 CLI 参数。Helm 部署参数请参见 [Helm Chart 文档](../charts/resview-nri/README.md)。

## 虚拟化文件

### 按调用方视图（`/proc`）

由 `<runtimeRoot>/fuse/` 按调用方 PID 所属的 cgroup v2 层级实时渲染（绝不回退读取宿主机 `/proc` 值）：

| 容器路径 | FUSE 节点 | 数据来源与行为 |
| --- | --- | --- |
| `/proc/meminfo` | `meminfo` | 读取 cgroup `memory.max`、`memory.current`、`memory.stat` 与 `memory.swap.*`；覆盖会泄露宿主机信息的字段（`CommitLimit`、`Committed_AS`、`HugePages_*`、`DirectMap*` 等）。 |
| `/proc/cpuinfo` | `cpuinfo` | 按容器/Pod vCPU 数量合成逻辑 CPU 段落；同时支持 x86_64 与 ARM64（`processor : N`、`BogoMIPS`、`Features`、`CPU implementer/architecture/variant/part/revision`）。 |
| `/proc/stat` | `stat` | 根据 `cpu.stat` 推导每 vCPU 使用量，并结合实时 cgroup `processes`、`procs_running` 与 `procs_blocked`。 |
| `/proc/uptime` | `uptime` | 基于容器/Pod `StartTimeNS` 计算运行时长，结合 `cpu.stat` 与 vCPU 数量计算空闲时间。 |
| `/proc/loadavg` | `loadavg` | 内核风格 5 秒 EWMA `1m`/`5m`/`15m` 平均负载与 `<running>/<total> <lastPID>`（可通过禁用 `loadavg` 模块关闭）。 |
| `/proc/diskstats` | `diskstats` | 严格过滤为仅包含 Pod/容器自有的虚拟块设备（`vda`、`vdb`、...），数据源自 cgroup `io.stat` 与独占 RWO 设备耗时统计。 |
| `/proc/swaps` | `swaps` | 基于 cgroup v2 `memory.swap.max` / `memory.swap.current` 生成虚拟 Swap 使用量（未配置 Swap 时仅输出表头）。 |
| `/proc/pressure/cpu` | `pressure-cpu` | 读取 cgroup v2 `cpu.pressure` PSI（`some ...`），不可用时安全回退为零值 PSI 行而非宿主机 PSI。 |
| `/proc/pressure/memory` | `pressure-memory` | 读取 cgroup v2 `memory.pressure` PSI（`some ...` / `full ...`），不可用时安全回退为零值 PSI 行。 |
| `/proc/pressure/io` | `pressure-io` | 读取 cgroup v2 `io.pressure` PSI（`some ...` / `full ...`），不可用时安全回退为零值 PSI 行。 |

### 按容器动态子树（`/sys`、`/proc/partitions`）

由 `<runtimeRoot>/fuse/c/<container-key>/` 根据 `state.slab` 记录实时合成，`UpdateContainer` 变更在下一次读取时立即生效。`fuse/c/` 不可列举，容器内仅 bind-mount 自身子树（FUSE 根目录对容器不可见）。

| 容器路径 | 行为说明 |
| --- | --- |
| `/sys/devices/system/cpu` | `virtual` 模式下提供干净的单 Socket CPU 拓扑（`online`、`present`、`possible`、`offline`、`isolated`、`kernel_max`、`cpuN/topology`、`cache`、`cpufreq`、`vulnerabilities`）；`topology-mode=host` 且配置 `cpuset` 时反映真实宿主机 SMT 拓扑；支持 ARM64 `regs/identification`。 |
| `/sys/devices/system/node` | `virtual` 模式下提供与虚拟 CPU 一致的单 NUMA 视图（`node0` 的 `cpulist`、`cpumap`、`distance`、`meminfo`；按各节点 CPU 占比切分容器内存限额，使 `numactl --hardware` 显示正确大小）；`topology-mode=host` 且配置 `cpuset` 时反映真实宿主机 NUMA 拓扑。 |
| `/sys/block` | 仅包含容器自有设备（`vda`+），提供实时 `/sys/block/<dev>/stat`（适配 `iostat >= 12.x`）以及 `size`、`queue/*_block_size`、`dev`、`ro` 属性。 |
| `/proc/partitions` | 过滤后的分区表，仅列出容器/Pod 自有的虚拟块设备。 |

## 模块化开关

上述虚拟化视图对应 12 个独立模块，可通过全局参数 `--disabled-modules` 或 Pod/容器注解 `modules` 灵活控制：

- **模块名称**：`meminfo`、`cpuinfo`、`stat`、`uptime`、`loadavg`、`diskstats`、`swaps`、`pressure`、`sys-cpu`、`sys-node`、`sys-block`、`partitions`。
- **注解语法**：
  - **白名单模式**：例如 `"meminfo,cpuinfo"`，仅启用列出的模块。
  - **增量开关模式**：例如 `"-loadavg,+sys-block"`，在默认启用的模块基础上增减。
  - 注解中的未知模块名会被忽略；CLI 参数 `--disabled-modules` 中的未知模块名会被拒绝并报错。

## Pod 与容器注解

每个注解均同时支持 **Pod 级**（`resview.nri.scclabs.dev/<key>`）和 **容器级**（`resview.nri.scclabs.dev/<key>.<container>`）两种写法。优先级为：**容器级注解 > Pod 级注解 > 守护进程默认策略**。

| 注解 | 可选值 | 说明 |
| --- | --- | --- |
| `resview.nri.scclabs.dev/enable` / `enable.<ctr>` | `"true"` \| `"false"` | 显式启用或禁用 `/proc` 与 `/sys` 资源视图虚拟化。 |
| `resview.nri.scclabs.dev/single-process-oom` / `single-process-oom.<ctr>` | `"true"` \| `"false"` | 设置 cgroup v2 `memory.oom.group=0`，使 OOM 时仅杀死单个子进程而非终止 PID 1。 |
| `resview.nri.scclabs.dev/scope` / `scope.<ctr>` | `"container"` \| `"pod"` | 视图统计范围：调用容器自身 cgroup（`container`，默认）或整个 Pod 聚合 cgroup（`pod`）。 |
| `resview.nri.scclabs.dev/modules` / `modules.<ctr>` | 白名单或 `+`/`-` 开关 | 按 Pod 或容器定制启用的虚拟化模块（参见 [模块化开关](#模块化开关)）。 |
| `resview.nri.scclabs.dev/cpu-rounding` / `cpu-rounding.<ctr>` | `"ceil"` \| `"round"` \| `"floor"` | 将小数 CFS CPU 配额转换为整数 vCPU 时的取整方式（配额 > 0 时最小为 `1`）。 |
| `resview.nri.scclabs.dev/cpu-fallback-requests` / `cpu-fallback-requests.<ctr>` | `"true"` \| `"false"` | 当容器未设置 CPU limit 时，回退使用 CPU requests。 |
| `resview.nri.scclabs.dev/cpu-override` / `cpu-override.<ctr>` | 正整数 | 直接覆盖合成的虚拟 CPU 数量（上限 `8192`）。 |
| `resview.nri.scclabs.dev/mem-override` / `mem-override.<ctr>` | 数量字符串或字节数（如 `"4Gi"`） | 直接覆盖 `/proc/meminfo` 中报告的总内存大小。 |
| `resview.nri.scclabs.dev/topology-mode` / `topology-mode.<ctr>` | `"virtual"` \| `"host"` | `/sys/devices/system/{cpu,node}` 拓扑模式：`"virtual"`（默认）合成单 Socket/单 NUMA 布局；`"host"` 在配置 `cpuset` 时反映真实宿主机 NUMA/SMT 拓扑。 |

## CLI 参数参考

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--socket-path` | `/var/run/nri/nri.sock` | containerd 或 CRI-O 的 NRI Socket 路径 |
| `--ready-file` | `/tmp/resview-nri.ready` | 连接 NRI 成功期间写入的本地就绪标记文件 |
| `--plugin-name` | `resview-nri` | NRI 插件名称 |
| `--plugin-idx` | `05` | NRI 插件索引（两位数字，需排在改写挂载的插件之前） |
| `--opt-dir` | `/opt/resview-nri` | 宿主机静态 `resview-nri` 二进制安装目录 |
| `--runtime-root` | `/run/resview-nri` | 宿主机运行时目录，存放 FUSE 挂载、`state.slab` 与 `handoff.sock` |
| `--serve-fuse` | `false` | 以宿主机独立 FUSE 服务模式运行 |
| `--takeover` | `false` | 通过 `SCM_RIGHTS` 接管已有 `/dev/fuse` fd（仅 `--serve-fuse` 模式） |
| `--oci-hook` | `false` | 以 OCI `CreateContainer` Hook 模式运行（由容器运行时调用） |
| `--container-key` | `""` | 容器 Key（仅 `--oci-hook` 模式） |
| `--modules` | `""` | `0x` 前缀十六进制启用模块掩码（仅 `--oci-hook` 模式） |
| `--pod-key` | `""` | 已弃用：仅用于兼容 v0.2 注入的 Hook（仅 `--oci-hook` 模式） |
| `--health-check` | `false` | 校验 NRI Socket、就绪文件与 FUSE 挂载健康状态 |
| `--status` | `false` | 通过 `handoff.sock` 查询 FUSE 服务实时状态并输出 JSON 诊断信息 |
| `--cleanup` | `false` | 优雅关闭独立 FUSE 服务、卸载 FUSE 挂载并清理 `--runtime-root` |
| `--cleanup-binary` | `false` | 与 `--cleanup` 配合使用，同时删除 `--opt-dir` 下安装的宿主机二进制 |
| `--version` | `false` | 打印版本号并退出 |
| `--log-level` | `info` | 日志级别（`debug`、`info`、`warn`、`error`） |
| `--log-format` | `text` | 日志格式（`text` 或 `json`） |
| `--fuse-workers` | `4` | 并发 FUSE 工作协程数（限制在 `1..32`） |
| `--disable-loadavg` | `false` | 已弃用：等同于将 `loadavg` 加入 `--disabled-modules` |
| `--default-enabled` | `false` | 对匹配策略过滤条件的 Pod 默认启用资源视图虚拟化 |
| `--include-namespaces` | `""` | 策略匹配的命名空间白名单（逗号分隔） |
| `--exclude-namespaces` | `kube-system,kube-public,kube-node-lease` | 策略匹配的命名空间黑名单（逗号分隔；为空表示不排除任何命名空间） |
| `--pod-label-selector` | `""` | 策略匹配的 Pod 标签选择器（逗号分隔 `key=value`） |
| `--default-scope` | `container` | 默认视图统计范围（`container` 或 `pod`） |
| `--cpu-rounding` | `ceil` | 默认小数 CPU 配额取整方式（`ceil`、`round` 或 `floor`） |
| `--cpu-fallback-requests` | `false` | 未设置 CPU limit 时回退使用 CPU requests |
| `--topology-mode` | `virtual` | 默认 `/sys/devices/system/{cpu,node}` 拓扑模式（`virtual` 或 `host`） |
| `--disabled-modules` | `""` | 全局禁用的模块列表（逗号分隔；未知模块名将被拒绝） |
| `--priority-mounts` | `""` | 优先分配磁盘名（`vda`、`vdb`、...）的挂载目标路径列表（逗号分隔） |
| `--ignore-mounts` | `""` | 从块设备发现中排除的挂载目标路径列表（逗号分隔） |
| `--allow-host-root-mounts` | `""` | 允许暴露宿主机根盘的挂载目标路径列表（逗号分隔） |
| `--disk-name-prefix` | `vd` | 虚拟磁盘名前缀（1-15 个字符，范围 `[a-zA-Z0-9_-]`） |
| `--metrics-addr` | `""` | 可选 Prometheus `/metrics` 与 `/healthz` HTTP 监听地址（如 `:9402`，为空时禁用） |
