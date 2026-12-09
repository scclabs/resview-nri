# 安全模型

`resview-nri` 在设计上遵循最小权限与纵深防御原则，确保业务 Pod 保持非特权状态（兼容 PSA `baseline`），同时严格限制自身控制面与数据面的攻击面。

## DaemonSet 安全配置

- **零网络暴露（默认）**：`hostNetwork: false`、`enableServiceLinks: false`。当 `metrics.addr` 为空（默认）时，不监听任何 TCP/UDP 端口。
- **零 Kubernetes API 权限**：`automountServiceAccountToken: false`，不创建也不依赖任何 RBAC（Role / ClusterRole）对象。
- **只读根文件系统**：容器自身启用 `readOnlyRootFilesystem: true`，仅挂载必要宿主机路径，且宿主机 `/sys/fs/cgroup` 以只读（`readOnly: true`）方式挂载。
- **必要特权说明**：DaemonSet 需配置 `hostPID: true`、`privileged: true` 以及 `runtimeRoot` 的 `Bidirectional` 挂载传播，仅用于 `setns` 进入 `/proc/1/ns/mnt`、打开 `/dev/fuse`、读取 `/proc/<pid>/cgroup` 并将 FUSE 挂载传播至宿主机命名空间。

## FUSE 数据面隔离与权限收敛

- **全线程权限降级**：独立 FUSE 服务（`--serve-fuse`）在完成挂载与初始化后，在所有 OS 线程上设置 `PR_SET_NO_NEW_PRIVS`，清空 bounding 与 ambient 权限集，仅保留 `CAP_DAC_READ_SEARCH`（用于跨容器读取 `/proc` 与 cgroup 文件），丢弃其余全部 Capabilities（可通过 `--status` 的 `capabilitiesDropped` 字段或指标 `resview_nri_fuse_capabilities_dropped` 验证）。
- **Fail-Closed cgroup 解析**：不在合法 Kubernetes 容器 cgroup 内的调用方一律返回 `EACCES`，绝不回退读取宿主机 `/proc/meminfo`、`/proc/diskstats` 或宿主机 PSI 数据。
- **防容器 ID 伪造**：解析 cgroup v2 路径时严格在 Pod UID 段之后查找容器 ID，防止嵌套容器伪造外层容器身份。
- **租户视图隔离**：`fuse/c/` 目录不可列举；容器内仅 bind-mount 自身专属子树，无法访问 FUSE 根目录或其他容器目录。槽位复用时通过 generation 校验，避免旧内核缓存 inode 读到新容器数据。
- **资源与句柄限流**：限制每个 cgroup 最多 512 个并发打开句柄（全局上限 65536），并对虚拟 CPU 数量（上限 8192）与 loadavg 追踪数量设限，防止单容器耗尽节点资源。
- **控制面鉴权**：`handoff.sock` 严格通过 `SO_PEERCRED` 校验对端 UID，防止非授权本地进程接管 `/dev/fuse` 或触发关闭。

## OCI Hook 与宿主机文件安全

- **防符号链接挂载劫持**：OCI Hook 在挂载目标路径前，使用 `openat2(O_PATH, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`（不支持 `openat2` 的内核回退至逐级 `O_NOFOLLOW` 路径遍历）打开目标并通过 `/proc/self/fd/<n>` 挂载，彻底防止恶意容器镜像在 `/proc` 或 `/sys` 下植入符号链接将挂载重定向至宿主机路径。
- **只读与标志位锁定**：所有容器内视图挂载均重新锁定 `MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`。
- **受信任目录校验**：安装宿主机 Hook 二进制（`--opt-dir/bin/resview-nri`）前，逐级校验目标目录及其所有祖先目录均由 root 或当前进程拥有且非组/全局可写，防止低权限宿主机用户篡改 runc/crun 执行的二进制。
- **敏感文件防护**：`state.slab` 与轮转日志 `fused.log` 均使用 `0600` 权限与 `O_NOFOLLOW` 打开；`config.json` 读取采用 `O_NOFOLLOW` 与大小上限限制；FUSE 进程设置 `oom_score_adj` 提供 OOM 保护。
