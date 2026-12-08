# resview-nri architecture (v1.0)

`resview-nri` gives containers accurate `/proc` and `/sys` resource views without
hostPath volumes or webhooks. It has three cooperating parts that share one host
directory, `<runtimeRoot>` (default `/run/resview-nri`):

```text
<runtimeRoot>/
  fuse/          single FUSE mount (all virtual files)
  state.slab     mmap container registry (NRI plugin writes, FUSE server reads)
  handoff.sock   FUSE control socket (status, shutdown, /dev/fuse fd takeover)
```

There are no per-Pod or per-container files on disk.

```mermaid
flowchart LR
    subgraph CP["Control plane: NRI plugin (DaemonSet Pod)"]
        NRI["Create / Update / Remove / Synchronize"]
    end
    SLAB[("state.slab<br/>seqlock slots")]
    subgraph DP["Data plane: detached FUSE server (host mntns)"]
        ROOT["fuse/{meminfo,cpuinfo,stat,...}<br/>per-caller cgroup rendering"]
        DYN["fuse/c/&lt;ctr-key&gt;/{sys-cpu,sys-node,sys-block,partitions}<br/>computed node IDs"]
    end
    HOOK["OCI createContainer hook<br/>--container-key --modules=0x.."]
    CTR["container rootfs<br/>/proc/*, /sys/devices/system/*, /sys/block"]

    NRI -->|"upsert / delete slot"| SLAB
    SLAB -.->|"lock-free read"| DP
    NRI -->|"inject hook args"| HOOK
    HOOK -->|"read-only bind mounts (openat2 RESOLVE_BENEATH)"| CTR
    CTR -->|"open/read"| DP
```

## Control plane: NRI plugin

The plugin registers at index `05` so it sees the original container mounts
before other mount-rewriting NRI plugins run.

- **Policy.** `--default-enabled`, namespace allow/deny lists, a Pod label
  selector, and Pod/container annotations decide whether a container is managed
  and with which scope, CPU rounding, topology mode, overrides, and modules.
  Container-level annotations override Pod-level ones, which override flags.
- **`CreateContainer`.** Validates the Pod UID and container ID, discovers
  container-owned block devices, builds a `ContainerRecord`, upserts it into
  `state.slab`, and injects the OCI hook
  `resview-nri --oci-hook --runtime-root=<root> --container-key=<id> --modules=0x<mask>`.
- **`UpdateContainer`** (In-Place Pod Vertical Scaling) rewrites the CPU fields
  of the existing slot. The FUSE server sees the change on the next read, with
  no remount and no file rewrites.
- **`RemoveContainer` / `RemovePodSandbox`** free the slot(s).
- **`Synchronize`** (plugin restart) adopts live managed containers missing from
  the slab (including containers created by v0.2), frees slots of dead
  containers, and prunes v0.2 leftovers (`pods/`, `state/`).

### Block device discovery

Filesystem mounts and raw block devices (`volumeMode: Block`) are resolved to
whole-disk `(major, minor)` pairs and named `<prefix>a`, `<prefix>b`, ...
(`--disk-name-prefix`, default `vd`). `--priority-mounts` are named first,
`--ignore-mounts` plus generic system paths (`/proc`, `/sys`, `/dev`,
`/etc/hosts`, secrets, ...) are skipped, and the host root disk is never exposed
unless the destination is listed in `--allow-host-root-mounts`. Up to 48 disks
are stored per container.

## state.slab

A fixed-layout, little-endian, memory-mapped table:

| Region | Content |
| --- | --- |
| header (4096 B) | magic `RVSLAB01`, version, slot size, capacity, change counter, active count |
| slot (2048 B each) | seq, key (`sha256(ctrID)[:8]`), generation + module mask, start time, memory override, CPU limit/override, enums, Pod UID, container ID, disk prefix, up to 64 cpuset ranges, up to 48 disks |

- **Single writer.** Only the NRI plugin writes, holding an exclusive `flock`
  (`OpenSlabWriter` waits up to 30 s, so an old and new plugin Pod never write
  concurrently during a rolling update).
- **Seqlock readers.** Every field is an aligned 64-bit word accessed
  atomically. Writers make `seq` odd, write, then make it even. Readers copy the
  slot and retry if `seq` changed, so the FUSE server never takes a lock and
  never sees a torn record.
- **Generations.** Reusing a slot bumps its generation. Dynamic node IDs embed
  the low 8 bits, so a cached kernel inode for a removed container returns
  `ENOENT` instead of another container's data.
- **Growth.** Capacity starts at 1024 slots and doubles in place via
  `ftruncate` and `mmap` (preserving the writer `flock`), then bumps the header
  capacity so readers remap. The hard limit is 2^23 slots, set by the node ID
  slot field.
- **Safety.** The file is created `0600` and opened with `O_NOFOLLOW`; it must
  be a regular file and is rejected on bad magic, version, or slot size.

## Data plane: FUSE server

`--serve-fuse` runs detached in the host mount and cgroup namespaces, serves
`<runtimeRoot>/fuse` with a raw FUSE v7 implementation, and then drops every
capability except `CAP_DAC_READ_SEARCH` (`capabilitiesDropped` in `--status`).

### Node IDs

```text
root files:  1 root, 2 meminfo, 3 cpuinfo, 4 stat, 5 uptime, 6 diskstats,
             7 loadavg, 8-10 pressure-{cpu,memory,io}, 11 swaps, 12 c/
legacy:      100..125 blockstat-vda..vdz (hidden, for v0.2 hooks)
dynamic:     bit 63      1
             bits 62..40 slab slot
             bits 39..32 slot generation (low 8 bits)
             bits 31..16 item (CPU index, NUMA node, disk index)
             bits 15..0  template<<6 | sub
```

Dynamic IDs are computed, not allocated, so no inode table is kept and IDs stay
valid across a `/dev/fuse` takeover. Template numbers are append-only ABI.

### Root files (per caller)

`OPEN` resolves the caller PID to its container and Pod cgroups once and
freezes that identity on the handle, so later `READ`s on the same handle (even
after PID reuse or fd passing) render the same view. Callers outside a
Kubernetes container cgroup get `EACCES`; there is never a fallback to host
values. Each cgroup is limited to 512 open handles (65536 overall), so one
container cannot exhaust handles for its neighbours.

Rendered content is cached per `(node, cgroup, slot, seq)` for 50 ms, so many
threads reading `/proc/meminfo` at once cost one set of cgroup reads. The host
`/proc/diskstats` is sampled at most once per cache period for all callers.
With `loadavg` disabled, `/proc/stat` process counts come from `pids.current`
instead of a process scan.

### Per-container trees

`fuse/c/<container-key>/` holds `sys-cpu`, `sys-node`, `sys-block`, and
`partitions`, synthesized from the slab record and a lazily cached read of the
host sysfs topology:

- `topology-mode=virtual`: one socket, one thread per core, one NUMA node, host
  cache sizes, L3 shared by all virtual CPUs.
- `topology-mode=host` with a cpuset: the pinned host CPUs are renumbered
  `0..n-1` keeping their real SMT, die, socket, and NUMA grouping and the
  host NUMA distances. `/proc/cpuinfo` uses the same mapping so `lscpu` and
  `/proc/cpuinfo` agree.
- `sys-node/node<N>/meminfo` is rendered per caller from the same cgroup
  memory inputs as `/proc/meminfo`, split by the node's share of virtual CPUs.
- `sys-block/<dev>/stat` is rendered per caller from `io.stat` (plus host
  timings for exclusive devices); the other attributes come from the record.

`c/` cannot be listed. Inside a container only its own subtrees are visible,
because the hook bind-mounts just those.

### Modules

A 32-bit append-only mask: `meminfo`, `cpuinfo`, `stat`, `uptime`, `loadavg`,
`diskstats`, `swaps`, `pressure`, `sys-cpu`, `sys-node`, `sys-block`,
`partitions`. The effective mask is
`flags --disabled-modules` → Pod annotation → container annotation (whitelist or
`+`/`-` toggles) and is passed to the hook as `--modules=0x...`. A disabled
`loadavg` module everywhere also stops the background EWMA sampler.

## OCI hook

Runs in the runtime's `createContainer` phase with the container's mount
namespace and rootfs. For each enabled module it bind-mounts the FUSE source
read-only onto the target inside the rootfs:

| Target | Source |
| --- | --- |
| `/proc/{meminfo,cpuinfo,stat,uptime,loadavg,diskstats,swaps}`, `/proc/pressure/*` | `fuse/<name>` |
| `/proc/partitions` | `fuse/c/<key>/partitions` |
| `/sys/devices/system/cpu`, `/sys/devices/system/node`, `/sys/block` | `fuse/c/<key>/sys-{cpu,node,block}` |

Targets are opened with `openat2(O_PATH, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
RESOLVE_NO_MAGICLINKS)` relative to the rootfs and mounted via
`/proc/self/fd/<n>`, so symlinks planted in an image cannot redirect a mount
outside the container. Kernels without `openat2` fall back to a per-component
`O_NOFOLLOW` walk. The bundle `config.json` is read with `O_NOFOLLOW` and a size
limit.

Hooks injected by v0.2 (`--pod-key`, no `--modules`) are still honoured: if
`fuse/c/<key>` does not exist they fall back to the v0.2 view layout.

## Upgrades

1. The new DaemonSet Pod installs its binary into `--opt-dir` (only after
   checking that every ancestor directory is root/self-owned and not
   group/world writable) and starts a new FUSE server with `--takeover`.
2. The new server receives the live `/dev/fuse` fd over `handoff.sock`
   (`SCM_RIGHTS`, peer UID checked) and the old server exits after draining.
   Running containers keep their mounts and never see `ENOTCONN`.
3. The new plugin acquires the slab lock and runs `Synchronize`.

`--cleanup` shuts the server down, detaches the mount, and removes the runtime
files.
