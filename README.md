# resview-nri

Zero-port containerd and CRI-O NRI plugin (`05-resview-nri`) that gives unprivileged Kubernetes Pods accurate, container-scoped views for `free`, `lscpu`, `iostat`, `top`, `uptime`, `/proc/loadavg`, `/proc/swaps`, and `/proc/pressure/*` under PSA `baseline` (zero `hostPath` volumes in workload Pods, zero Mutating Webhook), plus optional per-container single-process OOM isolation.

## How it works

1. **Pod & container policy / opt-in annotations**:
   - By default (`--default-enabled=false`), containers opt in via `resview.nri.scclabs.dev/enable: "true"` or `resview.nri.scclabs.dev/enable.<container>: "true"`.
   - Alternatively, set `--default-enabled` with `--include-namespaces`, `--exclude-namespaces`, and `--pod-label-selector` to enable virtualization across matching workloads automatically while allowing per-Pod/per-container overrides.
   - `resview.nri.scclabs.dev/single-process-oom.<container>: "true"` (or Pod-level `single-process-oom: "true"`) sets cgroup v2 `memory.oom.group=0` on `<container>` so an OOMing child process is killed individually without terminating PID 1.
2. **Static per-container `tmpfs` topologies via OCI hook**: `CreateContainer` (and `UpdateContainer` for Kubernetes In-Place Pod Vertical Scaling) synthesizes clean, read-only per-container views for `/sys/devices/system/cpu` (including ARM64 `regs/identification`), `/sys/devices/system/node`, `/sys/block`, and `/proc/partitions`, and injects an OCI `CreateContainer` hook (`--oci-hook` with `--pod-key` and `--container-key`) to bind-mount them inside the container's mount namespace.
3. **Multi-worker PID-aware read-only FUSE + zero-downtime upgrades**: A detached host-level FUSE v7 server (`--serve-fuse`) renders `/proc/{meminfo,cpuinfo,stat,uptime,loadavg,diskstats,swaps}`, `/proc/pressure/{cpu,memory,io}`, and per-disk `/sys/block/<dev>/stat` (`blockstat-vd*`) on demand from the calling process's Cgroup v2 (`memory.*`, `cpu.*`, `io.stat`, `pids.current`, PSI, and kernel-style 5s EWMA load average tracking). DaemonSet rolling updates hand off the open `/dev/fuse` fd via Unix socket `SCM_RIGHTS` (`handoff.sock`) so running containers never see `ENOTCONN`.
4. **Automatic block device discovery for `iostat` (including Raw Block PVCs)**: Registered at slot `05` (before `10-overlay-nri` and `20-docker-nri`), `resview-nri` resolves filesystem-backed and Raw Block (`volumeMode: Block`) PVC mounts (`--priority-mounts`, defaulting in Helm to `/mnt/.devbox-rootdisk` -> `vda`, `/mnt/.devbox-docker` -> `vdb`, extra block PVCs -> `vdc+`) to whole-disk `(major, minor)` pairs and filters `/proc/diskstats`, `/proc/partitions`, and `/sys/block` strictly to Pod/container-owned disks.

## Quick start

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system --version 0.2.0
```

To enable Prometheus metrics scraping on port `9402` and policy-driven enablement for Pods labeled `app=devbox`:

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system --version 0.2.0 \
  --set metrics.addr=:9402 \
  --set policy.defaultEnabled=true \
  --set policy.podLabelSelector.app=devbox
```

## Virtualized files

### FUSE dynamic views

Served dynamically per caller PID from `<runtimeRoot>/fuse/` using the caller's cgroup v2 hierarchy (never falling back to host `/proc` values):

| Container Path | FUSE Node | Source & Behavior |
| --- | --- | --- |
| `/proc/meminfo` | `meminfo` | Cgroup `memory.max`, `memory.current`, `memory.stat`, and `memory.swap.*`; overrides host-leaking fields (`CommitLimit`, `Committed_AS`, `HugePages_*`, `DirectMap*`, etc.). |
| `/proc/cpuinfo` | `cpuinfo` | Synthesized logical CPU stanzas up to container/Pod vCPU count; supports both x86_64 and ARM64 (`processor : N`, `BogoMIPS`, `Features`, `CPU implementer/architecture/variant/part/revision`). |
| `/proc/stat` | `stat` | Per-vCPU usage derived from `cpu.stat` plus live cgroup `processes`, `procs_running`, and `procs_blocked`. |
| `/proc/uptime` | `uptime` | Container/Pod uptime from `StartTimeNS` and idle time derived from `cpu.stat` and vCPU count. |
| `/proc/loadavg` | `loadavg` | Kernel-style 5s EWMA `1m`/`5m`/`15m` load averages plus `<running>/<total> <lastPID>` (disableable via `--disable-loadavg` or module config). |
| `/proc/diskstats` | `diskstats` | Filtered strictly to Pod/container-owned virtual block devices (`vda`, `vdb`, ...) from cgroup `io.stat` and exclusive RWO device timings. |
| `/proc/swaps` | `swaps` | Virtual swap usage from cgroup v2 `memory.swap.max` / `memory.swap.current` (emits header-only when swap is not configured). |
| `/proc/pressure/cpu` | `pressure-cpu` | Cgroup v2 `cpu.pressure` PSI (`some ...`), falling back to safe zero PSI lines rather than host PSI. |
| `/proc/pressure/memory` | `pressure-memory` | Cgroup v2 `memory.pressure` PSI (`some ...` / `full ...`), falling back to safe zero PSI lines. |
| `/proc/pressure/io` | `pressure-io` | Cgroup v2 `io.pressure` PSI (`some ...` / `full ...`), falling back to safe zero PSI lines. |
| `/sys/block/<dev>/stat` | `blockstat-vd*` | Per-device FUSE node (`blockstat-vda` .. `blockstat-vdz`) bind-mounted read-only for `iostat >= 12.x`. |

### Static per-container views

Synthesized per container on `CreateContainer` (and updated in place on `UpdateContainer`) and bind-mounted read-only by `--oci-hook`:

| Container Path | Behavior |
| --- | --- |
| `/sys/devices/system/cpu` | Clean single-socket CPU topology in `virtual` mode (`online`, `present`, `possible`, `offline`, `isolated`, `kernel_max`, `cpuN/topology`, `cache`, `cpufreq`, `vulnerabilities`), or real host SMT topology when `topology-mode=host` with `cpuset`; includes ARM64 `regs/identification` support. |
| `/sys/devices/system/node` | Coherent NUMA view (`node0` `cpulist`, `cpumap`, `distance`) matching the container's virtual CPUs in `virtual` mode, or real host NUMA topology when `topology-mode=host` with `cpuset`. |
| `/sys/block` | Clean block directory containing only container/Pod-owned devices (`vda`+); mounted with `MS_PRIVATE` so per-device `/sys/block/<dev>/stat` mounts stay isolated. |
| `/proc/partitions` | Filtered partition table listing only container/Pod-owned virtual block devices. |

## Pod & container annotations

Every annotation supports both Pod-level (`resview.nri.scclabs.dev/<key>`) and container-specific (`resview.nri.scclabs.dev/<key>.<container>`) forms. Container-specific annotations take precedence over Pod-level annotations, which take precedence over daemon policy defaults.

| Annotation | Values | Description |
| --- | --- | --- |
| `resview.nri.scclabs.dev/enable` / `enable.<ctr>` | `"true"` \| `"false"` | Explicitly enable or disable `/proc` and `/sys` virtualization. |
| `resview.nri.scclabs.dev/single-process-oom` / `single-process-oom.<ctr>` | `"true"` \| `"false"` | Set cgroup v2 `memory.oom.group=0` so OOM kills individual child processes rather than PID 1. |
| `resview.nri.scclabs.dev/scope` / `scope.<ctr>` | `"pod"` \| `"container"` | Aggregate dynamic FUSE stats across the Pod cgroup (`pod`) or isolate stats to the calling container cgroup (`container`). |
| `resview.nri.scclabs.dev/modules` / `modules.<ctr>` | comma-separated module list | Override active virtualization modules (such as `loadavg`, `swaps`) per Pod or container. |
| `resview.nri.scclabs.dev/cpu-rounding` / `cpu-rounding.<ctr>` | `"ceil"` \| `"round"` \| `"floor"` | Rounding mode when converting fractional CFS CPU quota to integer vCPUs (minimum `1` when quota > 0). |
| `resview.nri.scclabs.dev/cpu-fallback-requests` / `cpu-fallback-requests.<ctr>` | `"true"` \| `"false"` | Fall back to CPU requests when no CPU limit is set on the container. |
| `resview.nri.scclabs.dev/cpu-override` / `cpu-override.<ctr>` | positive integer | Override the synthesized virtual CPU count directly (capped at `8192`). |
| `resview.nri.scclabs.dev/mem-override` / `mem-override.<ctr>` | quantity or bytes (e.g. `"4Gi"`) | Override the total memory reported in `/proc/meminfo`. |
| `resview.nri.scclabs.dev/topology-mode` / `topology-mode.<ctr>` | `"virtual"` \| `"host"` | `/sys/devices/system/{cpu,node}` topology mode: `"virtual"` (default) synthesizes a single-socket/single-NUMA layout; `"host"` reflects real host NUMA/SMT topology when `cpuset` is configured. |

## CLI flags

| Flag | Default | Description |
| --- | --- | --- |
| `--socket-path` | `/var/run/nri/nri.sock` | Path to containerd or CRI-O NRI socket |
| `--ready-file` | `/tmp/resview-nri.ready` | Local readiness file written while connected to NRI |
| `--plugin-name` | `resview-nri` | NRI plugin name |
| `--plugin-idx` | `05` | NRI plugin index (must run before `10-overlay-nri`) |
| `--opt-dir` | `/opt/resview-nri` | Host directory where static `resview-nri` binary is installed |
| `--runtime-root` | `/run/resview-nri` | Host runtime directory for FUSE mount, static sysfs views, and state |
| `--serve-fuse` | `false` | Run detached host-scoped FUSE server |
| `--takeover` | `false` | Take over `/dev/fuse` fd via `SCM_RIGHTS` (`--serve-fuse` mode) |
| `--oci-hook` | `false` | Run as OCI `CreateContainer` hook (invoked by the OCI runtime) |
| `--pod-key` | `""` | Per-Pod key (`--oci-hook` mode) |
| `--container-key` | `""` | Per-container key for multi-container Pod isolation (`--oci-hook` mode) |
| `--health-check` | `false` | Verify NRI socket, readiness file, and FUSE mount health |
| `--status` | `false` | Query live FUSE server status via `handoff.sock` and print JSON diagnostics |
| `--cleanup` | `false` | Gracefully shut down the detached FUSE server, unmount FUSE, and clean `--runtime-root` |
| `--cleanup-binary` | `false` | With `--cleanup`, also remove the host binary installed under `--opt-dir` |
| `--version` | `false` | Print version and exit |
| `--log-level` | `info` | Log verbosity level |
| `--log-format` | `text` | Log output format (`text` or `json`) |
| `--fuse-workers` | `4` | Concurrent FUSE worker goroutines (clamped `1..32`) |
| `--disable-loadavg` | `false` | Disable `/proc/loadavg` EWMA sampling and virtualization |
| `--default-enabled` | `false` | Enable virtualization by default for Pods matching policy filters |
| `--include-namespaces` | `""` | Comma-separated namespace allowlist for policy matching |
| `--exclude-namespaces` | `""` (`kube-system,kube-public,kube-node-lease` in Helm) | Comma-separated namespace denylist for policy matching |
| `--pod-label-selector` | `""` | Comma-separated `key=value` Pod label selector filter |
| `--default-scope` | `pod` | Default FUSE view scope (`pod` or `container`) |
| `--cpu-rounding` | `ceil` | Default fractional CPU quota rounding (`ceil`, `round`, or `floor`) |
| `--cpu-fallback-requests` | `false` | Fall back to CPU requests when CPU limit is unset |
| `--topology-mode` | `virtual` | Default `/sys/devices/system/{cpu,node}` topology mode (`virtual` single-socket/single-NUMA or `host` reflecting real host NUMA/SMT topology when `cpuset` is configured) |
| `--disabled-modules` | `""` | Comma-separated list of virtualization modules to disable globally (e.g. `loadavg,swaps`) |
| `--priority-mounts` | `""` (`/mnt/.devbox-rootdisk,/mnt/.devbox-docker` in Helm) | Comma-separated mount destinations prioritized as `vda`, `vdb`, ... |
| `--ignore-mounts` | `""` | Comma-separated mount destinations to exclude from block device discovery |
| `--metrics-addr` | `""` | Optional HTTP listen address for Prometheus `/metrics` (e.g. `:9402`; disabled when empty) |

## Operations & diagnostics (`--status`, `--cleanup`)

- **Inspect FUSE daemon status**:
  ```bash
  /opt/resview-nri/bin/resview-nri --status --runtime-root=/run/resview-nri
  ```
  Connects to `<runtimeRoot>/handoff.sock` and prints the JSON `ServerStatus` payload (`version`, `pid`, `uptimeSeconds`, `workers`, `openHandles`, `totalRequests`, `totalErrors`, `eaccesErrors`, `emfileErrors`, `trackedLoadAvgCgroups`, `registeredStates`, `loadAvgEnabled`, `nodeRequests`).

- **Clean node teardown / uninstall**:
  ```bash
  /opt/resview-nri/bin/resview-nri --cleanup --cleanup-binary \
    --runtime-root=/run/resview-nri --opt-dir=/opt/resview-nri
  ```
  Issues a `SHUTDOWN` command to the detached FUSE daemon, waits for workers to drain, performs a clean `MNT_DETACH` unmount of `<runtimeRoot>/fuse`, removes runtime state/socket files under `--runtime-root`, and (when `--cleanup-binary` is set) deletes the installed binary under `--opt-dir`.

## Runtime & architecture support

- **CRI-O compatibility**: `resview-nri` works over the standard NRI Unix socket (`--socket-path=/var/run/nri/nri.sock`, configurable via `nriSocketPath` in Helm) for both containerd and CRI-O. Cgroup v2 path parsing handles both systemd and cgroupfs drivers (`cri-containerd-<id>.scope`, `crio-<id>.scope` excluding `crio-conmon-*`, `pod<uid>/<id>`, and `pod<uid>/crio-<id>`), walking segments strictly after the Pod UID segment so nested containers resolve to the outer Kubernetes container ID.
- **Raw Block PVC (`volumeMode: Block`) support**: In addition to filesystem-mounted PVCs, block device discovery resolves raw block PVC device nodes (`volumeMode: Block`) to whole-disk `(major, minor)` entries, exposing them as `vda`+ in `/proc/diskstats`, `/proc/partitions`, and `/sys/block` without leaking host disks.
- **ARM64 support**: Supports `linux/amd64` and `linux/arm64`. `/proc/cpuinfo` rendering handles ARM64 stanza fields (`processor`, `BogoMIPS`, `Features`, `CPU implementer/architecture/variant/part/revision`), and `/sys/devices/system/cpu` synthesis preserves ARM64 `regs/identification` attributes.
- **Multi-container Pod isolation**: Each container in a Pod receives isolated state (`PodState.Containers` keyed by container ID) and isolated static views keyed by `--pod-key` + `--container-key`. Independent `scope`, CPU/memory overrides, rounding, module toggles, and block device lists apply per container, and `/sys/block` is mounted `MS_PRIVATE` so per-device `stat` bind mounts never leak across sibling containers.

## Helm values

See [`charts/resview-nri/values.yaml`](charts/resview-nri/values.yaml) for the full configuration file:

| Key | Default | Description |
| --- | --- | --- |
| `image.repository` | `ghcr.io/scclabs/resview-nri` | Container image repository |
| `image.tag` | `""` (uses `Chart.appVersion`) | Container image tag override |
| `image.pullPolicy` | `IfNotPresent` | Container image pull policy |
| `imagePullSecrets` | `[]` | Image pull secrets |
| `nriSocketPath` | `/var/run/nri/nri.sock` | Host NRI socket path (containerd or CRI-O) |
| `optDir` | `/opt/resview-nri` | Host directory where static binary is installed |
| `runtimeRoot` | `/run/resview-nri` | Host runtime directory for FUSE mount, static views, and state |
| `pluginName` | `resview-nri` | NRI plugin name |
| `pluginIdx` | `"05"` | NRI plugin slot index |
| `logLevel` | `info` | Log verbosity (`--log-level`) |
| `logFormat` | `text` | Log format (`--log-format`) |
| `fuseWorkers` | `4` | Concurrent FUSE worker goroutines (`--fuse-workers`) |
| `disableLoadAvg` | `false` | Disable `/proc/loadavg` tracking (`--disable-loadavg`) |
| `policy.defaultEnabled` | `false` | Enable virtualization by default for matching Pods (`--default-enabled`) |
| `policy.includeNamespaces` | `[]` | Namespace allowlist (`--include-namespaces`) |
| `policy.excludeNamespaces` | `["kube-system","kube-public","kube-node-lease"]` | Namespace denylist (`--exclude-namespaces`) |
| `policy.podLabelSelector` | `{}` | Map of `k: v` Pod labels formatted deterministically into `--pod-label-selector` |
| `policy.defaultScope` | `pod` | Default FUSE scope (`pod` or `container`) |
| `policy.cpuRounding` | `ceil` | Default CPU quota rounding (`ceil`, `round`, or `floor`) |
| `policy.cpuFallbackRequests` | `false` | Fall back to CPU requests when limits are unset |
| `policy.topologyMode` | `virtual` | Default sysfs CPU/NUMA topology mode (`virtual` single-socket/single-NUMA, or `host` reflecting real host NUMA/SMT topology when `cpuset` is configured) |
| `policy.disabledModules` | `[]` | Virtualization modules to disable globally (`--disabled-modules`) |
| `blockDevices.priorityMounts` | `["/mnt/.devbox-rootdisk","/mnt/.devbox-docker"]` | Priority mount destinations mapped to `vda`, `vdb`, ... (`--priority-mounts`) |
| `blockDevices.ignoreMounts` | `[]` | Mount destinations excluded from block device discovery (`--ignore-mounts`) |
| `metrics.addr` | `""` | Prometheus HTTP listen address (e.g. `":9402"`). When non-empty, passes `--metrics-addr`, adds container port `metrics`, and adds `prometheus.io/scrape`, `prometheus.io/port`, and `prometheus.io/path` annotations to the Pod template |
| `priorityClassName` | `system-node-critical` | DaemonSet Pod priority class |
| `nodeSelector` | `{}` | DaemonSet node selector |
| `tolerations` | `[{"operator":"Exists"}]` | DaemonSet tolerations |
| `affinity` | `{}` | DaemonSet affinity |
| `resources` | `requests: 10m/16Mi`, `limits: 200m/128Mi` | DaemonSet container resource requests/limits |

## Security model

- **DaemonSet**: Runs with `hostNetwork: false`, `automountServiceAccountToken: false` (no Kubernetes API permissions or RBAC objects), `enableServiceLinks: false`, and `readOnlyRootFilesystem: true`. `hostPID: true`, `privileged: true`, and `Bidirectional` mount propagation on `runtimeRoot` are required to `setns` into `/proc/1/ns/mnt`, open `/dev/fuse`, read `/proc/<pid>/cgroup`, and propagate FUSE mounts to the host namespace. When `metrics.addr` is empty (default), no listening ports are exposed.
- **FUSE & OCI hook isolation**: Fail-closed cgroup resolution (never falls back to host `/proc/meminfo`, `/proc/diskstats`, or host PSI), anti-spoofing outer container ID resolution (walks cgroup segments strictly after the Pod UID segment), `O_NOFOLLOW` symlink-safe OCI bind mounts, `MS_PRIVATE` isolation on `/sys/block` mounts, bounded CPU/handle/tracker limits, rotated `fused.log` (`0o600` with `O_NOFOLLOW`), OOM protection (`oom_score_adj`), and `SO_PEERCRED` UID verification on `handoff.sock`.
