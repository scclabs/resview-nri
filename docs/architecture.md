# resview-nri 架构与工作原理（v1.0）

`resview-nri` 在不使用 `hostPath` 卷或 Mutating Webhook 的前提下，为容器提供准确的 `/proc` 和 `/sys` 资源视图。整体由三个协同模块构成，共用宿主机上的单一运行时目录 `<runtimeRoot>`（默认 `/run/resview-nri`）：

```text
<runtimeRoot>/
  fuse/          单一 FUSE 挂载点（承载所有虚拟文件）
  state.slab     mmap 容器注册表（NRI 插件单写，FUSE 服务无锁读）
  handoff.sock   FUSE 控制套接字（状态查询、优雅退出、/dev/fuse fd 移交）
```

宿主机磁盘上不产生任何按 Pod 或按容器划分的临时文件或 tmpfs 挂载。

```mermaid
flowchart LR
    subgraph CP["控制面：NRI 插件（DaemonSet Pod）"]
        NRI["Create / Update / Remove / Synchronize"]
    end
    SLAB[("state.slab<br/>Seqlock 槽位表")]
    subgraph DP["数据面：独立 FUSE 服务（宿主机 mntns）"]
        ROOT["fuse/{meminfo,cpuinfo,stat,...}<br/>按调用方 cgroup 渲染"]
        DYN["fuse/c/&lt;ctr-key&gt;/{sys-cpu,sys-node,sys-block,partitions}<br/>计算型 Node ID"]
    end
    HOOK["OCI createContainer Hook<br/>--container-key --modules=0x.."]
    CTR["容器 rootfs<br/>/proc/*, /sys/devices/system/*, /sys/block"]

    NRI -->|"写入 / 释放槽位"| SLAB
    SLAB -.->|"无锁读取"| DP
    NRI -->|"注入 Hook 参数"| HOOK
    HOOK -->|"只读 bind-mount (openat2 RESOLVE_BENEATH)"| CTR
    CTR -->|"open / read"| DP
```

## 控制面：NRI 插件

插件以索引 `05` 注册到 NRI，确保在其他改写挂载的 NRI 插件运行之前看到容器的原始挂载列表。

- **策略引擎**：综合 `--default-enabled`、命名空间白/黑名单、Pod 标签选择器以及 Pod/容器级注解，决定是否纳管目标容器，并计算其生效的 `scope`、CPU 取整模式、拓扑模式、资源覆盖值与启用模块。优先级为：容器级注解 > Pod 级注解 > 守护进程 CLI 参数。
- **`CreateContainer`**：校验 Pod UID 与容器 ID，执行块设备发现，构造 `ContainerRecord` 并写入 `state.slab`，同时向容器注入 OCI `createContainer` Hook：`resview-nri --oci-hook --runtime-root=<root> --container-key=<id> --modules=0x<mask>`。若启用单进程 OOM 隔离，则设置 cgroup v2 `memory.oom.group=0`。
- **`UpdateContainer`**（原地垂直扩缩容 / In-Place Pod Vertical Scaling）：直接原地重写对应槽位中的 CPU 字段。FUSE 服务在下一次读取时即可看到最新值，无需重新挂载或重写文件。
- **`RemoveContainer` / `RemovePodSandbox`**：释放对应容器槽位。
- **`Synchronize`**（插件重启对账）：接管尚未录入 `state.slab` 的存量纳管容器（包括 v0.2 创建的容器），回收已销毁容器的槽位，并清理 v0.2 遗留目录（`pods/`、`state/`）。

### 块设备发现

插件将容器的文件系统挂载与原始块设备（`volumeMode: Block`）解析为整盘 `(major, minor)` 设备号，按 `<prefix>a`、`<prefix>b`、... 命名（`--disk-name-prefix`，默认 `vd`）：

- `--priority-mounts` 中匹配的目标路径优先编号。
- `--ignore-mounts` 以及常见系统路径（`/proc`、`/sys`、`/dev`、`/etc/hosts`、Secret 等）自动跳过。
- 默认绝不暴露宿主机根盘，除非挂载目标明确列在 `--allow-host-root-mounts` 中。
- 每个容器最多记录 48 块虚拟磁盘。

## `state.slab` 共享状态表

`state.slab` 是固定布局、小端序的内存映射表：

| 区域 | 内容 |
| --- | --- |
| Header（4096 B） | 魔数 `RVSLAB01`、版本号、槽位大小、容量、变更计数、活跃槽位数 |
| Slot（每槽 2048 B） | `seq`、`key`（`sha256(ctrID)[:8]`）、`generation` + 模块掩码、启动时间、内存覆盖值、CPU 限额/覆盖值、枚举与长度元信息、Pod UID、容器 ID、磁盘前缀、最多 64 个 cpuset 区间、最多 48 块磁盘 |

- **单写者保护**：仅 NRI 插件写入，并通过独占 `flock` 保护（`OpenSlabWriter` 最多等待 30 秒，确保滚动更新期间新旧插件 Pod 不会并发写入）。
- **Seqlock 无锁读**：所有字段均按 64 位对齐并通过原子指令访问。写者写入前将 `seq` 置为奇数，完成后置为偶数；读者复制槽位后若发现 `seq` 变化则重试，FUSE 服务全程无需加锁且不会读到撕裂数据。
- **代际号（Generation）**：槽位复用时递增 generation。动态 Node ID 嵌入 generation 的低 8 位，因此已删除容器的内核缓存 inode 会返回 `ENOENT`，不会错读到新容器数据。
- **原地扩容**：初始容量为 1024 个槽位，写满时通过 `ftruncate` 与 `mmap` 原地翻倍扩容（保持写者 `flock`），并更新 Header 容量通知读者重新映射。受 Node ID 中槽位字段（23 位）限制，上限为 $2^{23}$ 个槽位。
- **文件安全**：以 `0600` 权限创建并通过 `O_NOFOLLOW` 打开，强制校验必须为普通文件，若魔数、版本或槽位大小不匹配则拒绝加载。

## 数据面：FUSE 服务

`--serve-fuse` 脱离 DaemonSet 容器，运行在宿主机的 mount 与 cgroup 命名空间中，使用原生 FUSE v7 协议挂载 `<runtimeRoot>/fuse`，并在完成初始化后丢弃除 `CAP_DAC_READ_SEARCH` 之外的所有 Capabilities（可在 `--status` 的 `capabilitiesDropped` 字段中确认）。

### Node ID 编码

```text
根目录文件： 1 root, 2 meminfo, 3 cpuinfo, 4 stat, 5 uptime, 6 diskstats,
             7 loadavg, 8-10 pressure-{cpu,memory,io}, 11 swaps, 12 c/
兼容节点：   100..125 blockstat-vda..vdz（隐藏，用于兼容 v0.2 Hook）
动态节点：   bit 63      1
             bits 62..40 slab 槽位号
             bits 39..32 槽位 generation（低 8 位）
             bits 31..16 条目索引（CPU 序号、NUMA 节点、磁盘序号）
             bits 15..0  template<<6 | sub
```

动态 Node ID 完全通过计算得出而非动态分配，因此无需维护 inode 映射表，且在 `/dev/fuse` fd 移交升级后依然持续有效。模板编号采用只追加（append-only）ABI 约定。

### 根目录文件（按调用方渲染）

- 在 `OPEN` 阶段一次性解析调用方 PID 对应的容器与 Pod cgroup，并将该身份冻结在文件句柄上，后续同一句柄上的 `READ`（即使发生 PID 复用或 fd 传递）始终渲染同一视图。
- 来自 Kubernetes 容器 cgroup 之外的调用直接返回 `EACCES`，绝不回退到宿主机数据。
- 每个 cgroup 限制最多 512 个并发打开句柄（全局上限 65536），防止单个容器耗尽同节点其他容器的句柄配额。
- 渲染结果按 `(node, cgroup, slot, seq)` 缓存 50 ms，多线程并发读取 `/proc/meminfo` 时只需执行一次 cgroup 读取；宿主机 `/proc/diskstats` 在每个缓存周期内最多采样一次。
- 当 `loadavg` 模块禁用时，`/proc/stat` 的进程数直接读取 `pids.current`，免去进程遍历开销。

### 按容器动态子树

`fuse/c/<container-key>/` 下包含 `sys-cpu`、`sys-node`、`sys-block` 与 `partitions`，由 `state.slab` 记录结合懒缓存的宿主机 sysfs 拓扑信息实时合成：

- `topology-mode=virtual`：合成单 Socket、每核单线程、单 NUMA 节点视图，保留宿主机缓存大小，L3 缓存由所有虚拟 CPU 共享。
- `topology-mode=host`（配置了 `cpuset` 时）：将绑定的宿主机 CPU 重新编号为 `0..n-1`，保留真实的 SMT、Die、Socket 与 NUMA 分组及宿主机 NUMA 距离；`/proc/cpuinfo` 使用同一映射，确保 `lscpu` 与 `/proc/cpuinfo` 一致。
- `sys-node/node<N>/meminfo`：按调用方实时渲染，使用与 `/proc/meminfo` 相同的 cgroup 内存来源，并按各 NUMA 节点所占虚拟 CPU 比例切分内存，使 `numactl --hardware` 能准确显示容量。
- `sys-block/<dev>/stat`：按调用方从 `io.stat`（独占设备辅以宿主机耗时统计）实时渲染；其余属性取自 `state.slab` 记录。

`c/` 目录本身不可列举；容器内部仅被 Hook bind-mount 了自身的子树，看不到 FUSE 根目录或其他容器目录。

### 模块掩码

模块采用 32 位只追加（append-only）位掩码，涵盖：`meminfo`、`cpuinfo`、`stat`、`uptime`、`loadavg`、`diskstats`、`swaps`、`pressure`、`sys-cpu`、`sys-node`、`sys-block`、`partitions`。生效掩码按 `CLI --disabled-modules` → Pod 注解 → 容器注解的顺序计算，并通过 `--modules=0x...` 传递给 OCI Hook。当全局禁用 `loadavg` 模块时，后台 EWMA 采样器也会自动停止。

## OCI Hook

OCI Hook 在容器运行时的 `createContainer` 阶段执行，运行于容器的 mount 命名空间与 rootfs 环境中，按启用的模块将 FUSE 源只读 bind-mount 到容器 rootfs 内：

| 容器目标路径 | FUSE 源路径 |
| --- | --- |
| `/proc/{meminfo,cpuinfo,stat,uptime,loadavg,diskstats,swaps}`、`/proc/pressure/*` | `fuse/<name>` |
| `/proc/partitions` | `fuse/c/<key>/partitions` |
| `/sys/devices/system/cpu`、`/sys/devices/system/node`、`/sys/block` | `fuse/c/<key>/sys-{cpu,node,block}` |

目标路径通过相对于 rootfs 的 `openat2(O_PATH, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` 打开，并经由 `/proc/self/fd/<n>` 执行挂载，彻底阻断恶意镜像利用符号链接将挂载重定向至容器外（不支持 `openat2` 的内核会回退至逐级 `O_NOFOLLOW` 遍历）。Bundle 的 `config.json` 也使用 `O_NOFOLLOW` 并限制读取大小。

针对 v0.2 注入的旧 Hook（携带 `--pod-key` 且无 `--modules`），依然保持兼容：若 `fuse/c/<key>` 不存在，则自动回退到 v0.2 静态视图布局。

## 零停机升级流程

1. 新 DaemonSet Pod 先校验 `--opt-dir` 及其所有祖先目录的归属与权限（必须由 root 或自身拥有，且不可组/全局可写），随后原子安装新版静态二进制，并以 `--takeover` 启动新 FUSE 服务。
2. 新 FUSE 服务通过 `handoff.sock`（校验对端 UID）经由 `SCM_RIGHTS` 接收正在运行的 `/dev/fuse` fd；旧 FUSE 服务在排空在途请求后退出。运行中的容器始终保持挂载有效，不会出现 `ENOTCONN`。
3. 新 NRI 插件获取 `state.slab` 独占锁并执行 `Synchronize` 完成状态对账。

如需卸载节点上的运行状态，可执行 `--cleanup` 关闭 FUSE 服务、卸载挂载点并清理运行时文件（详见 [运维与诊断指南](operations.md)）。
