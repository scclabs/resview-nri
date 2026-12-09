# 运维与诊断指南

本文档介绍 `resview-nri` 的状态巡检、健康检查、Prometheus 监控指标以及节点清理卸载流程。

## 状态诊断（`--status`）

在节点上执行以下命令，可通过 `<runtimeRoot>/handoff.sock` 查询独立 FUSE 服务与 NRI 插件的实时状态，并输出 JSON 报告：

```bash
/opt/resview-nri/bin/resview-nri --status --runtime-root=/run/resview-nri
```

输出示例：

```json
{
  "version": "1.0.0",
  "nriReady": true,
  "nriSocket": true,
  "fuseAlive": true,
  "fuseStatus": {
    "version": "1.0.0",
    "pid": 1234,
    "uptimeSeconds": 12.5,
    "workers": 4,
    "openHandles": 2,
    "totalRequests": 50,
    "totalErrors": 0,
    "eaccesErrors": 0,
    "emfileErrors": 0,
    "renderCacheHits": 10,
    "trackedLoadAvgCgroups": 3,
    "registeredContainers": 2,
    "slabCapacity": 1024,
    "loadAvgEnabled": true,
    "defaultScope": "container",
    "capabilitiesDropped": true,
    "nodeRequests": {
      "meminfo": 40
    }
  }
}
```

当 FUSE 服务不可达时，报告中会填充 `fuseError` 字段，且命令返回退出码 `1`。

## 健康检查与自愈

- **CLI 探针（`--health-check`）**：DaemonSet 的 `livenessProbe` 与 `readinessProbe` 均调用 `/resview-nri --health-check`，依次检查就绪文件、NRI Socket、`handoff.sock` 心跳以及 `<runtimeRoot>/fuse/meminfo` 可访问性。
- **HTTP `/healthz`**：当启用 `--metrics-addr` 时，HTTP 服务同时提供 `/healthz` 端点。
- **FUSE 看门狗**：DaemonSet 内置 30 秒周期看门狗，绕过内核 60 秒 dentry 缓存直接通过 `handoff.sock` 校验 FUSE 存活与配置一致性，异常时自动拉起自愈。
- **NRI 断线重连**：containerd 或 CRI-O 重启时，插件自动重试重连并在恢复后执行 `Synchronize` 对账，无需重启 DaemonSet Pod。

## Prometheus 监控指标

通过 `--metrics-addr=:9402`（或 Helm 参数 `--set metrics.addr=:9402`）启用 HTTP 指标采集。Helm Chart 会自动暴露容器端口并注入 `prometheus.io/scrape`、`prometheus.io/port` 与 `prometheus.io/path` 注解。

主要导出指标（`/metrics`）：

| 指标名 | 类型 | 说明 |
| --- | --- | --- |
| `resview_nri_create_container_total` | counter | NRI `CreateContainer` 回调总次数 |
| `resview_nri_update_container_total` | counter | NRI `UpdateContainer` 回调总次数 |
| `resview_nri_remove_container_total` | counter | NRI `RemoveContainer` 回调总次数 |
| `resview_nri_remove_pod_total` | counter | NRI `RemovePodSandbox` 回调总次数 |
| `resview_nri_errors_total` | counter | NRI 插件处理错误总次数 |
| `resview_nri_fuse_up` | gauge | 独立 FUSE 服务是否可达（`1` 可达，`0` 不可达） |
| `resview_nri_fuse_uptime_seconds` | gauge | FUSE 服务运行时长（秒） |
| `resview_nri_fuse_workers` | gauge | 配置的 FUSE 工作协程数 |
| `resview_nri_fuse_open_handles` | gauge | 当前打开的 FUSE 文件句柄数 |
| `resview_nri_fuse_requests_total` | counter | FUSE 处理请求总数 |
| `resview_nri_fuse_errors_total` | counter | FUSE 返回错误总数 |
| `resview_nri_fuse_eacces_errors_total` | counter | Fail-Closed 返回 `EACCES` 的总次数 |
| `resview_nri_fuse_emfile_errors_total` | counter | 触发单 cgroup 句柄上限返回 `EMFILE` 的总次数 |
| `resview_nri_fuse_tracked_loadavg_cgroups` | gauge | 当前纳入 loadavg 采样的 cgroup 数量 |
| `resview_nri_fuse_registered_containers` | gauge | `state.slab` 中已注册的容器数量 |
| `resview_nri_fuse_slab_capacity` | gauge | `state.slab` 当前已分配的槽位容量 |
| `resview_nri_fuse_render_cache_hits_total` | counter | 命中 50 ms 渲染缓存的 FUSE 读取总次数 |
| `resview_nri_fuse_capabilities_dropped` | gauge | FUSE 服务是否已完成权限降级（仅保留 `CAP_DAC_READ_SEARCH`） |
| `resview_nri_fuse_node_requests_total{node="..."}` | counter | 按虚拟节点统计的 FUSE 读取请求总数 |

## 节点清理与彻底卸载（`--cleanup`）

删除 Helm Release 后，宿主机上独立运行的 FUSE 服务不会随 DaemonSet 终止（以保障正在运行的业务容器不受影响）。如需彻底清理节点状态并卸载：

```bash
/opt/resview-nri/bin/resview-nri --cleanup --cleanup-binary \
  --runtime-root=/run/resview-nri --opt-dir=/opt/resview-nri
```

该命令将按顺序执行：
1. 向独立 FUSE 进程发送 `SHUTDOWN` 指令并等待工作协程排空退出；
2. 对 `<runtimeRoot>/fuse` 执行 `MNT_DETACH` 安全卸载；
3. 删除 `--runtime-root` 下的 `state.slab` 与 Socket 文件；
4. 若指定了 `--cleanup-binary`，同时移除 `--opt-dir` 下安装的宿主机二进制文件。
