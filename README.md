# resview-nri

Zero-port containerd NRI plugin (`05-resview-nri`) that gives unprivileged Kubernetes Pods accurate, container-scoped views for `free`, `lscpu`, `iostat`, `top`, and `uptime` under PSA `baseline` (zero `hostPath` volumes, zero Mutating Webhook), plus optional per-container single-process OOM isolation.

## How it works

1. **Pod opt-in annotations**:
   - `resview.nri.scclabs.dev/enable.<container>: "true"` — enables `/proc` and `/sys` resource-view virtualization for `<container>`.
   - `resview.nri.scclabs.dev/single-process-oom.<container>: "true"` — sets cgroup v2 `memory.oom.group=0` on `<container>` so an OOMing child process is killed individually without terminating PID 1.
2. **Static `tmpfs` topologies via OCI hook**: `CreateContainer` (and `UpdateContainer` for Kubernetes In-Place Pod Vertical Scaling) synthesizes clean, read-only views for `/sys/devices/system/cpu`, `/sys/devices/system/node`, `/sys/block`, `/proc/swaps`, and `/proc/partitions`, and injects an OCI `CreateContainer` hook (`--oci-hook`) to bind-mount them inside the container's mount namespace.
3. **PID-aware read-only FUSE + zero-downtime upgrades**: A detached host-level FUSE v7 server (`--serve-fuse`) renders `/proc/{meminfo,cpuinfo,stat,uptime,diskstats}` and per-disk `/sys/block/<dev>/stat` (`blockstat-vd*`) on demand from the calling process's Cgroup v2 (`memory.max`/`memory.stat`, `cpu.max`/`cpu.stat`, `io.stat`). DaemonSet rolling updates hand off the open `/dev/fuse` fd via Unix socket `SCM_RIGHTS` so running containers never see `ENOTCONN`.
4. **Automatic block device discovery for `iostat`**: Registered at slot `05` (before `10-overlay-nri` and `20-docker-nri`), `resview-nri` resolves block-backed PVC mounts (`rootdisk` -> `vda`, `docker-data` -> `vdb`, extra block PVCs -> `vdc+`) to whole-disk `(major, minor)` pairs and filters `/proc/diskstats`, `/proc/partitions`, and `/sys/block` strictly to Pod-owned disks.

## Quick start

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system --version 0.1.3
```

## CLI flags

| Flag | Default | Description |
| --- | --- | --- |
| `--socket-path` | `/var/run/nri/nri.sock` | Path to containerd NRI socket |
| `--ready-file` | `/tmp/resview-nri.ready` | Local readiness file written while connected to NRI |
| `--plugin-name` | `resview-nri` | NRI plugin name |
| `--plugin-idx` | `05` | NRI plugin index (must run before `10-overlay-nri`) |
| `--opt-dir` | `/opt/resview-nri` | Host directory where static `resview-nri` binary is installed |
| `--runtime-root` | `/run/resview-nri` | Host runtime directory for FUSE mount, static sysfs views, and state |
| `--serve-fuse` | `false` | Run detached host-scoped FUSE server |
| `--takeover` | `false` | Take over `/dev/fuse` fd via `SCM_RIGHTS` (`--serve-fuse` mode) |
| `--oci-hook` | `false` | Run as OCI `CreateContainer` hook (invoked by `runc`) |
| `--pod-key` | `""` | Per-Pod key (`--oci-hook` mode) |
| `--health-check` | `false` | Verify NRI socket, readiness file, and FUSE mount health |
| `--version` | `false` | Print version and exit |

## Helm values

See [`charts/resview-nri/values.yaml`](charts/resview-nri/values.yaml) for configurable keys (`image`, `nriSocketPath`, `optDir`, `runtimeRoot`, `pluginName`, `pluginIdx`, `priorityClassName`, `nodeSelector`, `tolerations`, `affinity`, `resources`).

## Security model

- **DaemonSet**: Runs with `hostNetwork: false`, `automountServiceAccountToken: false` (no Kubernetes API permissions or RBAC objects), `enableServiceLinks: false`, and `readOnlyRootFilesystem: true`. `hostPID: true`, `privileged: true`, and `Bidirectional` mount propagation on `runtimeRoot` are required to `setns` into `/proc/1/ns/mnt`, open `/dev/fuse`, read `/proc/<pid>/cgroup`, and propagate FUSE mounts to the host namespace.
- **FUSE & OCI hook isolation**: Fail-closed cgroup resolution (never falls back to host `/proc/meminfo` or `/proc/diskstats`), `O_NOFOLLOW` symlink-safe OCI bind mounts, `MS_PRIVATE` isolation on `/sys/block` mounts, bounded CPU/handle limits, and `SO_PEERCRED` UID verification on `handoff.sock`.
