# resview-nri

Zero-port containerd and CRI-O NRI plugin (`05-resview-nri`) that gives unprivileged Kubernetes Pods accurate, container-scoped views for `free`, `lscpu`, `iostat`, `top`, `uptime`, `/proc/loadavg`, `/proc/swaps`, and `/proc/pressure/*` under PSA `baseline` (zero `hostPath` volumes in workload Pods, zero Mutating Webhook), plus optional per-container single-process OOM isolation.

## How it works

1. **Pod & container policy / opt-in annotations**:
   - By default (`--default-enabled=false`), containers opt in via `resview.nri.scclabs.dev/enable: "true"` or `resview.nri.scclabs.dev/enable.<container>: "true"`.
   - Alternatively, set `--default-enabled` with `--include-namespaces`, `--exclude-namespaces`, and `--pod-label-selector` to enable virtualization across matching workloads automatically while allowing per-Pod/per-container overrides.
   - `resview.nri.scclabs.dev/single-process-oom.<container>: "true"` (or Pod-level `single-process-oom: "true"`) sets cgroup v2 `memory.oom.group=0` on `<container>` so an OOMing child process is killed individually without terminating PID 1.
2. **Single dynamic FUSE data plane**: A detached host-level FUSE v7 server (`--serve-fuse`) serves every virtual file, including the per-container `/sys/devices/system/{cpu,node}`, `/sys/block`, and `/proc/partitions` trees, from `<runtimeRoot>/fuse/`. Root files (`/proc/{meminfo,cpuinfo,stat,uptime,loadavg,diskstats,swaps}`, `/proc/pressure/*`) are rendered per caller PID from its cgroup v2 (`memory.*`, `cpu.*`, `io.stat`, `pids.current`, PSI, and a kernel-style 5s EWMA load average). Per-container trees live under `fuse/c/<container-key>/` and are synthesized on demand from the container's record in `state.slab`; there are no per-container tmpfs mounts or files on disk. After setup the server drops every capability except `CAP_DAC_READ_SEARCH`.
3. **`state.slab` control plane**: The NRI plugin is the single writer of `<runtimeRoot>/state.slab`, a fixed-record mmap table (one slot per container, seqlock-protected, `flock`-guarded). `CreateContainer`, `UpdateContainer` (In-Place Pod Vertical Scaling), `RemoveContainer`, and `RemovePodSandbox` update slots in place, and the FUSE server reads them lock-free, so resizes are visible immediately with no remount. `Synchronize` reconciles the table with the runtime after restarts.
4. **OCI hook**: `CreateContainer` injects an OCI `createContainer` hook (`--oci-hook --runtime-root=... --container-key=<id> --modules=0x<mask>`) that bind-mounts the enabled views into the container rootfs. Targets are opened with `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)` (falling back to an `O_NOFOLLOW` component walk), so a hostile image cannot redirect mounts via symlinks.
5. **Zero-downtime upgrades**: DaemonSet rolling updates hand off the open `/dev/fuse` fd via Unix socket `SCM_RIGHTS` (`handoff.sock`) so running containers never see `ENOTCONN`. Hooks injected by v0.2 (`--pod-key`) keep working, and their containers are adopted into `state.slab` on the first `Synchronize`.
6. **Block device discovery for `iostat` (including Raw Block PVCs)**: Registered at slot `05` so it runs before other mount-adjusting NRI plugins, `resview-nri` resolves filesystem-backed and Raw Block (`volumeMode: Block`) PVC mounts to whole-disk `(major, minor)` pairs, names them `<prefix>a`, `<prefix>b`, ... (`--disk-name-prefix`, default `vd`; `--priority-mounts` are named first), and filters `/proc/diskstats`, `/proc/partitions`, and `/sys/block` to container-owned disks. The host root disk is never exposed unless the mount destination is listed in `--allow-host-root-mounts`.

See [`docs/architecture.md`](docs/architecture.md) for the full design.

## Quick start

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system --version 1.0.0
```

To enable Prometheus metrics scraping on port `9402` and policy-driven enablement for Pods labeled `resview=enabled`:

```bash
helm upgrade --install resview-nri oci://ghcr.io/scclabs/charts/resview-nri \
  --namespace kube-system --version 1.0.0 \
  --set metrics.addr=:9402 \
  --set policy.defaultEnabled=true \
  --set policy.podLabelSelector.resview=enabled
```

Environments with well-known data-disk mounts can map them to stable names, e.g. `--set 'blockDevices.priorityMounts={/mnt/data,/mnt/cache}'` (`vda`, `vdb`).

## Virtualized files

### Per-caller views (`/proc`)

Served per caller PID from `<runtimeRoot>/fuse/` using the caller's cgroup v2 hierarchy (never falling back to host `/proc` values):

| Container Path | FUSE Node | Source & Behavior |
| --- | --- | --- |
| `/proc/meminfo` | `meminfo` | Cgroup `memory.max`, `memory.current`, `memory.stat`, and `memory.swap.*`; overrides host-leaking fields (`CommitLimit`, `Committed_AS`, `HugePages_*`, `DirectMap*`, etc.). |
| `/proc/cpuinfo` | `cpuinfo` | Synthesized logical CPU stanzas up to container/Pod vCPU count; supports both x86_64 and ARM64 (`processor : N`, `BogoMIPS`, `Features`, `CPU implementer/architecture/variant/part/revision`). |
| `/proc/stat` | `stat` | Per-vCPU usage derived from `cpu.stat` plus live cgroup `processes`, `procs_running`, and `procs_blocked`. |
| `/proc/uptime` | `uptime` | Container/Pod uptime from `StartTimeNS` and idle time derived from `cpu.stat` and vCPU count. |
| `/proc/loadavg` | `loadavg` | Kernel-style 5s EWMA `1m`/`5m`/`15m` load averages plus `<running>/<total> <lastPID>` (disable with the `loadavg` module). |
| `/proc/diskstats` | `diskstats` | Filtered strictly to Pod/container-owned virtual block devices (`vda`, `vdb`, ...) from cgroup `io.stat` and exclusive RWO device timings. |
| `/proc/swaps` | `swaps` | Virtual swap usage from cgroup v2 `memory.swap.max` / `memory.swap.current` (emits header-only when swap is not configured). |
| `/proc/pressure/cpu` | `pressure-cpu` | Cgroup v2 `cpu.pressure` PSI (`some ...`), falling back to safe zero PSI lines rather than host PSI. |
| `/proc/pressure/memory` | `pressure-memory` | Cgroup v2 `memory.pressure` PSI (`some ...` / `full ...`), falling back to safe zero PSI lines. |
| `/proc/pressure/io` | `pressure-io` | Cgroup v2 `io.pressure` PSI (`some ...` / `full ...`), falling back to safe zero PSI lines. |

### Per-container trees (`/sys`, `/proc/partitions`)

Served from `<runtimeRoot>/fuse/c/<container-key>/` and synthesized from the container's `state.slab` record, so `UpdateContainer` changes take effect on the next read. `fuse/c/` cannot be listed, and a container only sees its own subtrees because the hook bind-mounts just those (the FUSE root is never visible inside containers).

| Container Path | Behavior |
| --- | --- |
| `/sys/devices/system/cpu` | Clean single-socket CPU topology in `virtual` mode (`online`, `present`, `possible`, `offline`, `isolated`, `kernel_max`, `cpuN/topology`, `cache`, `cpufreq`, `vulnerabilities`), or real host SMT topology when `topology-mode=host` with `cpuset`; includes ARM64 `regs/identification` support. |
| `/sys/devices/system/node` | Coherent NUMA view (`node0` `cpulist`, `cpumap`, `distance`, `meminfo`; per-node memory is the container limit split by each node's share of CPUs, so `numactl --hardware` shows sizes) matching the container's virtual CPUs in `virtual` mode, or real host NUMA topology when `topology-mode=host` with `cpuset`. |
| `/sys/block` | Block directory containing only container-owned devices (`vda`+), with live `/sys/block/<dev>/stat` for `iostat >= 12.x` and `size`, `queue/*_block_size`, `dev`, and `ro` attributes. |
| `/proc/partitions` | Filtered partition table listing only container/Pod-owned virtual block devices. |

### Modules

Each row above is a module that can be disabled globally (`--disabled-modules`) or per Pod/container (`modules` annotation): `meminfo`, `cpuinfo`, `stat`, `uptime`, `loadavg`, `diskstats`, `swaps`, `pressure`, `sys-cpu`, `sys-node`, `sys-block`, `partitions`. The `modules` annotation accepts either a whitelist (`"meminfo,cpuinfo"` enables exactly those) or toggles applied to the defaults (`"-loadavg,+sys-block"`). Unknown names are ignored.

## Pod & container annotations

Every annotation supports both Pod-level (`resview.nri.scclabs.dev/<key>`) and container-specific (`resview.nri.scclabs.dev/<key>.<container>`) forms. Container-specific annotations take precedence over Pod-level annotations, which take precedence over daemon policy defaults.

| Annotation | Values | Description |
| --- | --- | --- |
| `resview.nri.scclabs.dev/enable` / `enable.<ctr>` | `"true"` \| `"false"` | Explicitly enable or disable `/proc` and `/sys` virtualization. |
| `resview.nri.scclabs.dev/single-process-oom` / `single-process-oom.<ctr>` | `"true"` \| `"false"` | Set cgroup v2 `memory.oom.group=0` so OOM kills individual child processes rather than PID 1. |
| `resview.nri.scclabs.dev/scope` / `scope.<ctr>` | `"container"` \| `"pod"` | Report the calling container's own cgroup (`container`, default) or the Pod's aggregate cgroup (`pod`). |
| `resview.nri.scclabs.dev/modules` / `modules.<ctr>` | whitelist or `+`/`-` toggles | Select modules per Pod or container (see [Modules](#modules)). |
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
| `--plugin-idx` | `05` | NRI plugin index (two digits; run before other mount-adjusting plugins) |
| `--opt-dir` | `/opt/resview-nri` | Host directory where static `resview-nri` binary is installed |
| `--runtime-root` | `/run/resview-nri` | Host runtime directory for the FUSE mount, `state.slab`, and `handoff.sock` |
| `--serve-fuse` | `false` | Run detached host-scoped FUSE server |
| `--takeover` | `false` | Take over `/dev/fuse` fd via `SCM_RIGHTS` (`--serve-fuse` mode) |
| `--oci-hook` | `false` | Run as OCI `CreateContainer` hook (invoked by the OCI runtime) |
| `--container-key` | `""` | Container key (`--oci-hook` mode) |
| `--modules` | `""` | Enabled module mask as `0x`-prefixed hex (`--oci-hook` mode) |
| `--pod-key` | `""` | Deprecated: set only by hooks injected by v0.2 (`--oci-hook` mode) |
| `--health-check` | `false` | Verify NRI socket, readiness file, and FUSE mount health |
| `--status` | `false` | Query live FUSE server status via `handoff.sock` and print JSON diagnostics |
| `--cleanup` | `false` | Gracefully shut down the detached FUSE server, unmount FUSE, and clean `--runtime-root` |
| `--cleanup-binary` | `false` | With `--cleanup`, also remove the host binary installed under `--opt-dir` |
| `--version` | `false` | Print version and exit |
| `--log-level` | `info` | Log verbosity level |
| `--log-format` | `text` | Log output format (`text` or `json`) |
| `--fuse-workers` | `4` | Concurrent FUSE worker goroutines (clamped `1..32`) |
| `--disable-loadavg` | `false` | Deprecated shorthand for adding `loadavg` to `--disabled-modules` |
| `--default-enabled` | `false` | Enable virtualization by default for Pods matching policy filters |
| `--include-namespaces` | `""` | Comma-separated namespace allowlist for policy matching |
| `--exclude-namespaces` | `kube-system,kube-public,kube-node-lease` | Comma-separated namespace denylist for policy matching (empty excludes nothing) |
| `--pod-label-selector` | `""` | Comma-separated `key=value` Pod label selector filter |
| `--default-scope` | `container` | Default view scope (`container` or `pod`) |
| `--cpu-rounding` | `ceil` | Default fractional CPU quota rounding (`ceil`, `round`, or `floor`) |
| `--cpu-fallback-requests` | `false` | Fall back to CPU requests when CPU limit is unset |
| `--topology-mode` | `virtual` | Default `/sys/devices/system/{cpu,node}` topology mode (`virtual` single-socket/single-NUMA or `host` reflecting real host NUMA/SMT topology when `cpuset` is configured) |
| `--disabled-modules` | `""` | Comma-separated [modules](#modules) to disable globally (unknown names are rejected) |
| `--priority-mounts` | `""` | Comma-separated mount destinations named first (`vda`, `vdb`, ...) |
| `--ignore-mounts` | `""` | Comma-separated mount destinations to exclude from block device discovery |
| `--allow-host-root-mounts` | `""` | Comma-separated mount destinations allowed to expose the host root disk |
| `--disk-name-prefix` | `vd` | Virtual disk name prefix (1-15 chars in `[a-zA-Z0-9_-]`) |
| `--metrics-addr` | `""` | Optional HTTP listen address for Prometheus `/metrics` (e.g. `:9402`; disabled when empty) |

## Operations & diagnostics (`--status`, `--cleanup`)

- **Inspect FUSE daemon status**:
  ```bash
  /opt/resview-nri/bin/resview-nri --status --runtime-root=/run/resview-nri
  ```
  Connects to `<runtimeRoot>/handoff.sock` and prints a JSON report:
  ```json
  {"version": "...", "nriReady": true, "nriSocket": true, "fuseAlive": true,
   "fuseStatus": {"version": "...", "pid": 1234, "uptimeSeconds": 12.5, "workers": 4,
     "openHandles": 2, "totalRequests": 50, "totalErrors": 0, "eaccesErrors": 0,
     "emfileErrors": 0, "renderCacheHits": 10, "trackedLoadAvgCgroups": 3,
     "registeredContainers": 2, "slabCapacity": 1024, "loadAvgEnabled": true,
     "defaultScope": "container", "capabilitiesDropped": true,
     "nodeRequests": {"meminfo": 40}}}
  ```
  `fuseError` is set (and the exit code is `1`) when the FUSE server is unreachable. With `--metrics-addr`, the same counters are exported as `resview_nri_*` Prometheus metrics, including `resview_nri_fuse_registered_containers`, `resview_nri_fuse_slab_capacity`, `resview_nri_fuse_render_cache_hits_total`, and `resview_nri_fuse_capabilities_dropped`.

- **Clean node teardown / uninstall**:
  ```bash
  /opt/resview-nri/bin/resview-nri --cleanup --cleanup-binary \
    --runtime-root=/run/resview-nri --opt-dir=/opt/resview-nri
  ```
  Issues a `SHUTDOWN` command to the detached FUSE daemon, waits for workers to drain, performs a clean `MNT_DETACH` unmount of `<runtimeRoot>/fuse`, removes `state.slab` and socket files under `--runtime-root`, and (when `--cleanup-binary` is set) deletes the installed binary under `--opt-dir`.

## Runtime & architecture support

- **CRI-O compatibility**: `resview-nri` works over the standard NRI Unix socket (`--socket-path=/var/run/nri/nri.sock`, configurable via `nriSocketPath` in Helm) for both containerd and CRI-O. Cgroup v2 path parsing handles both systemd and cgroupfs drivers (`cri-containerd-<id>.scope`, `crio-<id>.scope` excluding `crio-conmon-*`, `pod<uid>/<id>`, and `pod<uid>/crio-<id>`), walking segments strictly after the Pod UID segment so nested containers resolve to the outer Kubernetes container ID.
- **Raw Block PVC (`volumeMode: Block`) support**: In addition to filesystem-mounted PVCs, block device discovery resolves raw block PVC device nodes (`volumeMode: Block`) to whole-disk `(major, minor)` entries, exposing them as `vda`+ in `/proc/diskstats`, `/proc/partitions`, and `/sys/block` without leaking host disks.
- **ARM64 support**: Supports `linux/amd64` and `linux/arm64`. `/proc/cpuinfo` rendering handles ARM64 stanza fields (`processor`, `BogoMIPS`, `Features`, `CPU implementer/architecture/variant/part/revision`), and `/sys/devices/system/cpu` synthesis preserves ARM64 `regs/identification` attributes.
- **Multi-container Pod isolation**: Each container has its own `state.slab` record and `fuse/c/<container-key>/` tree. Independent `scope`, CPU/memory overrides, rounding, modules, and block device lists apply per container.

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
| `runtimeRoot` | `/run/resview-nri` | Host runtime directory for the FUSE mount and `state.slab` |
| `pluginName` | `resview-nri` | NRI plugin name |
| `pluginIdx` | `"05"` | NRI plugin slot index |
| `logLevel` | `info` | Log verbosity (`--log-level`) |
| `logFormat` | `text` | Log format (`--log-format`) |
| `fuseWorkers` | `4` | Concurrent FUSE worker goroutines (`--fuse-workers`) |
| `disableLoadAvg` | `false` | Deprecated alias for `policy.disabledModules: [loadavg]` |
| `policy.defaultEnabled` | `false` | Enable virtualization by default for matching Pods (`--default-enabled`) |
| `policy.includeNamespaces` | `[]` | Namespace allowlist (`--include-namespaces`) |
| `policy.excludeNamespaces` | `["kube-system","kube-public","kube-node-lease"]` | Namespace denylist (`--exclude-namespaces`; always rendered, so `[]` excludes nothing) |
| `policy.podLabelSelector` | `{}` | Map of `k: v` Pod labels formatted deterministically into `--pod-label-selector` |
| `policy.defaultScope` | `container` | Default view scope (`container` or `pod`) |
| `policy.cpuRounding` | `ceil` | Default CPU quota rounding (`ceil`, `round`, or `floor`) |
| `policy.cpuFallbackRequests` | `false` | Fall back to CPU requests when limits are unset |
| `policy.topologyMode` | `virtual` | Default sysfs CPU/NUMA topology mode (`virtual` single-socket/single-NUMA, or `host` reflecting real host NUMA/SMT topology when `cpuset` is configured) |
| `policy.disabledModules` | `[]` | Virtualization modules to disable globally (`--disabled-modules`) |
| `blockDevices.priorityMounts` | `[]` | Mount destinations named first (`vda`, `vdb`, ...) (`--priority-mounts`) |
| `blockDevices.ignoreMounts` | `[]` | Mount destinations excluded from block device discovery (`--ignore-mounts`) |
| `blockDevices.allowHostRootMounts` | `[]` | Mount destinations allowed to expose the host root disk (`--allow-host-root-mounts`) |
| `blockDevices.diskNamePrefix` | `vd` | Virtual disk name prefix (`--disk-name-prefix`) |
| `metrics.addr` | `""` | Prometheus HTTP listen address (e.g. `":9402"`). When non-empty, passes `--metrics-addr`, adds container port `metrics`, and adds `prometheus.io/scrape`, `prometheus.io/port`, and `prometheus.io/path` annotations to the Pod template |
| `priorityClassName` | `system-node-critical` | DaemonSet Pod priority class |
| `nodeSelector` | `{}` | DaemonSet node selector |
| `tolerations` | `[{"operator":"Exists"}]` | DaemonSet tolerations |
| `affinity` | `{}` | DaemonSet affinity |
| `resources` | `requests: 10m/16Mi`, `limits: 200m/128Mi` | DaemonSet container resource requests/limits |

## Security model

- **DaemonSet**: Runs with `hostNetwork: false`, `automountServiceAccountToken: false` (no Kubernetes API permissions or RBAC objects), `enableServiceLinks: false`, and `readOnlyRootFilesystem: true`. `hostPID: true`, `privileged: true`, and `Bidirectional` mount propagation on `runtimeRoot` are required (the host `/sys/fs/cgroup` is mounted read-only) to `setns` into `/proc/1/ns/mnt`, open `/dev/fuse`, read `/proc/<pid>/cgroup`, and propagate FUSE mounts to the host namespace. When `metrics.addr` is empty (default), no listening ports are exposed.
- **FUSE & OCI hook isolation**: Fail-closed cgroup resolution (callers outside a Kubernetes Pod cgroup get `EACCES`; never falls back to host `/proc/meminfo`, `/proc/diskstats`, or host PSI), anti-spoofing outer container ID resolution (walks cgroup segments strictly after the Pod UID segment), `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` symlink-safe OCI bind mounts, only the container's own subtrees bind-mounted (non-enumerable `fuse/c/`), capability drop to `CAP_DAC_READ_SEARCH` after setup, bounded CPU/handle (512 per cgroup)/tracker limits, a trusted-directory check before installing the host hook binary, rotated `fused.log` (`0o600` with `O_NOFOLLOW`), OOM protection (`oom_score_adj`), and `SO_PEERCRED` UID verification on `handoff.sock`.
