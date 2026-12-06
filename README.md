# resview-nri

Zero-port containerd NRI plugin (`05-resview-nri`) that gives unprivileged Kubernetes Pods accurate, container-scoped views for `free`, `lscpu`, `iostat`, `top`, and `uptime` under PSA `baseline` (zero `hostPath` volumes, zero Mutating Webhook).

## How it works

1. **Pod opt-in annotation**: Add `resview.nri.scclabs.dev/enable.<container>: "true"` to any Pod.
2. **Static `tmpfs` topologies (zero FUSE overhead)**: `CreateContainer` (and `UpdateContainer` for Kubernetes In-Place Pod Vertical Scaling) synthesizes clean, read-only views for `/sys/devices/system/cpu`, `/sys/devices/system/node`, `/sys/block`, `/proc/swaps`, and `/proc/partitions`.
3. **5-file PID-aware read-only FUSE + zero-downtime upgrades**: A detached host-level FUSE v7 server renders `/proc/{meminfo,cpuinfo,stat,uptime,diskstats}` on demand from the calling process's Cgroup v2 (`memory.max`/`memory.stat`, `cpu.max`/`cpu.stat`, `io.stat`). DaemonSet rolling updates hand off the open `/dev/fuse` fd via Unix socket `SCM_RIGHTS` so running containers never see `ENOTCONN`.
4. **Automatic block device discovery for `iostat`**: Registered at slot `05` (before `10-overlay-nri` and `20-docker-nri`), `resview-nri` resolves block-backed PVC mounts (`rootdisk` -> `vda`, `docker-data` -> `vdb`, extra block PVCs -> `vdc+`) to whole-disk `(major, minor)` pairs and filters `/proc/diskstats` and `/sys/block` strictly to Pod-owned disks.

## Quick start

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system --version 0.1.0
```
