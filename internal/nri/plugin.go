/*
Copyright 2026 scclabs.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package nri

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

const (
	// AnnotationEnable is the Pod-level annotation opting all containers in a Pod
	// into resource-view virtualization:
	//   resview.nri.scclabs.dev/enable: "true"
	AnnotationEnable = "resview.nri.scclabs.dev/enable"
	// AnnotationEnablePrefix is the container-scoped annotation prefix that opts
	// a specific container into resource-view virtualization:
	//   resview.nri.scclabs.dev/enable.<container>: "true"
	AnnotationEnablePrefix = "resview.nri.scclabs.dev/enable."

	// AnnotationSingleProcessOOM is the Pod-level annotation setting memory.oom.group=0.
	AnnotationSingleProcessOOM = "resview.nri.scclabs.dev/single-process-oom"
	// AnnotationSingleProcessOOMPrefix is the container-scoped annotation prefix
	// that sets cgroup v2 memory.oom.group=0 on the container so an OOMing child
	// process is killed individually instead of terminating PID 1:
	//   resview.nri.scclabs.dev/single-process-oom.<container>: "true"
	AnnotationSingleProcessOOMPrefix = "resview.nri.scclabs.dev/single-process-oom."

	// AnnotationScope and AnnotationScopePrefix control FUSE stat scope ("pod" or "container").
	AnnotationScope       = "resview.nri.scclabs.dev/scope"
	AnnotationScopePrefix = "resview.nri.scclabs.dev/scope."

	// AnnotationModules and AnnotationModulesPrefix control enabled virtualization modules.
	AnnotationModules       = "resview.nri.scclabs.dev/modules"
	AnnotationModulesPrefix = "resview.nri.scclabs.dev/modules."

	// AnnotationCPURounding and AnnotationCPURoundingPrefix control fractional CPU quota rounding.
	AnnotationCPURounding       = "resview.nri.scclabs.dev/cpu-rounding"
	AnnotationCPURoundingPrefix = "resview.nri.scclabs.dev/cpu-rounding."

	// AnnotationCPUFallbackRequests and AnnotationCPUFallbackRequestsPrefix control
	// falling back to cpu.shares when no CPU limit/cpuset is set.
	AnnotationCPUFallbackRequests       = "resview.nri.scclabs.dev/cpu-fallback-requests"
	AnnotationCPUFallbackRequestsPrefix = "resview.nri.scclabs.dev/cpu-fallback-requests."

	// AnnotationCPUOverride and AnnotationCPUOverridePrefix override reported virtual CPUs.
	AnnotationCPUOverride       = "resview.nri.scclabs.dev/cpu-override"
	AnnotationCPUOverridePrefix = "resview.nri.scclabs.dev/cpu-override."

	// AnnotationMemOverride and AnnotationMemOverridePrefix override reported memory limit.
	AnnotationMemOverride       = "resview.nri.scclabs.dev/mem-override"
	AnnotationMemOverridePrefix = "resview.nri.scclabs.dev/mem-override."

	// AnnotationTopologyMode and AnnotationTopologyModePrefix control sysfs topology ("virtual" or "host").
	AnnotationTopologyMode       = "resview.nri.scclabs.dev/topology-mode"
	AnnotationTopologyModePrefix = "resview.nri.scclabs.dev/topology-mode."

	// DefaultHostOptDir is where the static binary is installed for detached FUSE.
	DefaultHostOptDir = "/opt/resview-nri"
	// DefaultRuntimeRoot holds the shared FUSE mount, state.slab, and handoff.sock.
	DefaultRuntimeRoot = "/run/resview-nri"
)

// PolicyConfig defines default policy filters and resource virtualization options.
type PolicyConfig struct {
	DefaultEnabled      bool
	IncludeNamespaces   []string
	ExcludeNamespaces   []string
	PodLabelSelector    map[string]string
	DefaultScope        fusefs.ViewScope
	CPURounding         fusefs.CPURounding
	CPUFallbackRequests bool
	TopologyMode        string
	// DisabledModules lists module names (see fusefs.ModuleNames) turned off
	// by default; per-Pod annotations may re-enable them.
	DisabledModules []string
}

// BlockConfig controls block device discovery priority, allowlisting, filtering, and naming.
type BlockConfig struct {
	// PriorityMounts orders matching mount destinations first (vda, vdb, ...).
	PriorityMounts []string
	// AllowHostRootMounts lists mount destinations that may expose the host
	// root disk (skipped by default so containers never see the node's disk).
	AllowHostRootMounts []string
	// IgnoreMounts lists mount destinations never treated as block volumes.
	IgnoreMounts []string
	// DiskNamePrefix names virtual disks (<prefix>a, <prefix>b, ...).
	DiskNamePrefix string
}

// DefaultBlockConfig returns the neutral default block device discovery configuration.
func DefaultBlockConfig() BlockConfig {
	return BlockConfig{DiskNamePrefix: "vd"}
}

// PluginMetrics stores atomic lifecycle event counters for observability and /metrics.
type PluginMetrics struct {
	CreateContainer atomic.Uint64
	UpdateContainer atomic.Uint64
	RemoveContainer atomic.Uint64
	RemovePod       atomic.Uint64
	Errors          atomic.Uint64
}

// Plugin implements the containerd / CRI-O NRI callbacks for resview-nri.
// Container state lives in a single mmap'd state.slab table shared with the
// FUSE server; the plugin is its only writer.
type Plugin struct {
	RuntimeRoot string
	HookPath    string
	Policy      PolicyConfig
	BlockCfg    BlockConfig
	HostCPUs    int // optional override for tests; defaults to runtime.NumCPU()
	Metrics     *PluginMetrics
	Logf        func(string, ...any)
	// Slab is the state table writer. When nil it is opened lazily at
	// <RuntimeRoot>/state.slab.
	Slab *fusefs.SlabWriter

	// Optional test hooks (nil/empty in production).
	procRoot          string
	discoverBlockDevs func([]*api.Mount, []*api.LinuxDevice, BlockConfig) []fusefs.BlockDevice

	slabOnce sync.Once
	slabErr  error

	// legacyPods caches whether the v0.2 <RuntimeRoot>/pods tree exists:
	// 0 unknown, 1 present, 2 absent. v1 never creates it, so once it is gone
	// container removal skips the filesystem entirely.
	legacyPods atomic.Int32

	// hookStatic caches the hook binary path and --runtime-root argument.
	hookStaticOnce sync.Once
	hookBin        string
	hookRootArg    string
}

const (
	legacyUnknown int32 = iota
	legacyPresent
	legacyAbsent
)

// removeLegacyView deletes a v0.2 per-Pod (ctr == nil) or per-container
// tmpfs view, and the pods/ tree itself once it is empty.
func (p *Plugin) removeLegacyView(pod *api.PodSandbox, ctr *api.Container) {
	if p.legacyPods.Load() == legacyAbsent {
		return
	}
	podsDir := filepath.Join(p.runtimeRoot(), "pods")
	if p.legacyPods.Load() == legacyUnknown {
		if _, err := os.Lstat(podsDir); errors.Is(err, os.ErrNotExist) {
			p.legacyPods.Store(legacyAbsent)
			return
		}
		p.legacyPods.Store(legacyPresent)
	}
	target := filepath.Join(podsDir, podKey(pod))
	if ctr != nil {
		target = filepath.Join(target, containerKey(ctr))
	}
	_ = os.RemoveAll(target)
	if err := os.Remove(podsDir); err == nil || errors.Is(err, os.ErrNotExist) {
		p.legacyPods.Store(legacyAbsent)
	}
}

func (p *Plugin) slab() (*fusefs.SlabWriter, error) {
	p.slabOnce.Do(func() {
		if p.Slab == nil {
			p.Slab, p.slabErr = fusefs.OpenSlabWriter(filepath.Join(p.runtimeRoot(), fusefs.SlabFileName), 30*time.Second)
		}
	})
	return p.Slab, p.slabErr
}

func (p *Plugin) hookPath() string {
	if p.HookPath != "" {
		return p.HookPath
	}
	return DefaultHostOptDir + "/bin/resview-nri"
}

// hookAdjustment co-allocates everything CreateContainer returns, so a managed
// container costs one allocation for the adjustment instead of seven.
type hookAdjustment struct {
	adj   api.ContainerAdjustment
	hooks api.Hooks
	list  [1]*api.Hook
	hook  api.Hook
	args  [5]string
}

const (
	hookKeyFlag     = "--container-key="
	hookModulesFlag = "--modules=0x"
)

// hookDynamicArgs returns "--container-key=c-<16 hex>" and "--modules=0x<hex>"
// carved out of a single string allocation.
func hookDynamicArgs(ctrID string, mods fusefs.Modules) (keyArg, modArg string) {
	var buf [len(hookKeyFlag) + 2 + 16 + len(hookModulesFlag) + 16]byte
	b := append(buf[:0], hookKeyFlag...)
	b = append(b, "c-"...)
	sum := sha256.Sum256([]byte(ctrID))
	b = hex.AppendEncode(b, sum[:8])
	keyEnd := len(b)
	b = append(b, hookModulesFlag...)
	b = strconv.AppendUint(b, uint64(mods), 16)
	all := string(b)
	return all[:keyEnd], all[keyEnd:]
}

func (p *Plugin) runtimeRoot() string {
	if p.RuntimeRoot != "" {
		return p.RuntimeRoot
	}
	return DefaultRuntimeRoot
}

func (p *Plugin) blockConfig() BlockConfig {
	cfg := p.BlockCfg
	if !fusefs.IsSafeDiskPrefix(cfg.DiskNamePrefix) {
		cfg.DiskNamePrefix = "vd"
	}
	return cfg
}

func (p *Plugin) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

func (p *Plugin) recordError() {
	if p.Metrics != nil {
		p.Metrics.Errors.Add(1)
	}
}

// Configure subscribes to container lifecycle events.
func (p *Plugin) Configure(_ context.Context, _, _, _ string) (api.EventMask, error) {
	return api.ParseEventMask("CreateContainer,UpdateContainer,RemoveContainer,RemovePodSandbox")
}

// Synchronize reconciles state.slab against the runtime's live containers:
// records of vanished containers are dropped, and live opted-in containers
// without a record (e.g. created by a pre-slab plugin version) are registered
// so their FUSE views keep working across upgrades. It also prunes legacy
// pods/ and state/ directories left by older versions.
func (p *Plugin) Synchronize(_ context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	w, err := p.slab()
	if err != nil {
		p.recordError()
		return nil, err
	}
	podByID := make(map[string]*api.PodSandbox, len(pods))
	liveKeys := make(map[string]bool, len(pods))
	for _, pod := range pods {
		if pod == nil {
			continue
		}
		podByID[pod.GetId()] = pod
		liveKeys[podKey(pod)] = true
	}
	live := make(map[string]bool, len(containers))
	liveCtrKeys := make(map[string]bool, len(containers))
	registered := 0
	for _, ctr := range containers {
		if ctr == nil {
			continue
		}
		id := containerIdentifier(ctr)
		live[id] = true
		liveCtrKeys[containerKey(ctr)] = true
		pod := podByID[ctr.GetPodSandboxId()]
		if pod == nil || !p.isEnabled(pod, ctr) || !fusefs.IsValidPodUID(pod.GetUid()) {
			continue
		}
		if _, ok := w.Get(id); ok {
			continue
		}
		var res *api.LinuxResources
		if ctr.GetLinux() != nil {
			res = ctr.GetLinux().GetResources()
		}
		rec := p.buildRecord(pod, ctr, res)
		if len(rec.BlockDevices) == 0 && ctr.GetPid() > 0 {
			var linuxDevs []*api.LinuxDevice
			if ctr.GetLinux() != nil {
				linuxDevs = ctr.GetLinux().GetDevices()
			}
			if synMounts := p.recoverOverlayVolumeMounts(ctr.GetPid(), pod.GetUid()); len(synMounts) > 0 {
				rec.BlockDevices = p.discoverBlockDevices(synMounts, linuxDevs, p.blockConfig())
			}
		}
		if ctr.GetCreatedAt() > 0 {
			rec.StartTimeNS = ctr.GetCreatedAt()
		} else {
			rec.StartTimeNS = 0 // FUSE falls back to the cgroup creation time
		}
		if _, err := w.Upsert(&rec); err != nil {
			p.recordError()
			p.logf("Synchronize: register container %s: %v", id, err)
			continue
		}
		registered++
	}
	removed := w.Retain(func(rec *fusefs.ContainerRecord) bool { return live[rec.ContainerID] })
	p.pruneLegacyDirs(liveKeys, liveCtrKeys)
	if registered > 0 || removed > 0 {
		p.logf("Synchronize: registered=%d removed=%d active=%d", registered, removed, w.Len())
	}
	return nil, nil
}

// pruneLegacyDirs removes v0.2 per-Pod tmpfs views of dead Pods/containers
// (views of live containers stay: their bind mounts still reference them) and
// the obsolete per-Pod JSON state directory.
func (p *Plugin) pruneLegacyDirs(liveKeys, liveCtrKeys map[string]bool) {
	podsDir := filepath.Join(p.runtimeRoot(), "pods")
	entries, err := os.ReadDir(podsDir)
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() || !isValidPodKey(e.Name()) {
				continue
			}
			podDir := filepath.Join(podsDir, e.Name())
			if !liveKeys[e.Name()] {
				_ = os.RemoveAll(podDir)
				continue
			}
			subs, _ := os.ReadDir(podDir)
			for _, ce := range subs {
				if ce.IsDir() && isValidContainerKey(ce.Name()) && !liveCtrKeys[ce.Name()] {
					_ = os.RemoveAll(filepath.Join(podDir, ce.Name()))
				}
			}
		}
		if rest, _ := os.ReadDir(podsDir); len(rest) == 0 {
			_ = os.Remove(podsDir)
		}
	}
	_ = os.RemoveAll(filepath.Join(p.runtimeRoot(), "state"))
	p.legacyPods.Store(legacyUnknown)
}

// buildRecord resolves the policy, annotations and resources of ctr into a
// slab record (without StartTimeNS).
func (p *Plugin) buildRecord(pod *api.PodSandbox, ctr *api.Container, res *api.LinuxResources) fusefs.ContainerRecord {
	rounding := p.resolveCPURounding(pod, ctr)
	cpuOverride := p.resolveCPUOverride(pod, ctr)
	topoMode := p.resolveTopologyMode(pod, ctr)
	limit := cpuLimitFromLinuxResourcesOpts(res, rounding, p.resolveCPUFallbackRequests(pod, ctr))
	var linuxDevs []*api.LinuxDevice
	if ctr.GetLinux() != nil {
		linuxDevs = ctr.GetLinux().GetDevices()
	}
	cfg := p.blockConfig()
	return fusefs.ContainerRecord{
		ContainerID:      containerIdentifier(ctr),
		PodUID:           pod.GetUid(),
		CPULimit:         limit,
		CPUOverride:      cpuOverride,
		MemOverrideBytes: p.resolveMemOverride(pod, ctr),
		CPURounding:      rounding,
		Scope:            p.resolveScope(pod, ctr),
		TopologyMode:     fusefs.ParseTopologyMode(topoMode),
		Modules:          p.resolveModules(pod, ctr),
		CPUSet:           extractEffectiveHostCPUSet(res, topoMode, cpuOverride, limit),
		BlockDevices:     p.discoverBlockDevices(ctr.GetMounts(), linuxDevs, cfg),
		DiskPrefix:       cfg.DiskNamePrefix,
	}
}

func (p *Plugin) discoverBlockDevices(mounts []*api.Mount, devices []*api.LinuxDevice, cfg BlockConfig) []fusefs.BlockDevice {
	if p.discoverBlockDevs != nil {
		return p.discoverBlockDevs(mounts, devices, cfg)
	}
	return DiscoverBlockDevicesWithConfig(mounts, devices, cfg)
}

func (p *Plugin) recoverOverlayVolumeMounts(pid uint32, podUID string) []*api.Mount {
	if pid == 0 || (runtime.GOOS != "linux" && p.procRoot == "") {
		return nil
	}
	procDir := p.procRoot
	if procDir == "" {
		procDir = "/proc"
	}
	pidStr := strconv.FormatUint(uint64(pid), 10)
	raw, err := os.ReadFile(filepath.Join(procDir, pidStr, "mountinfo"))
	if err != nil && p.procRoot == "" {
		raw, err = os.ReadFile(filepath.Join("/proc/1/root/proc", pidStr, "mountinfo"))
	}
	if err != nil || len(raw) == 0 {
		return nil
	}
	return parseOverlayUpperMountsFromMountinfo(raw, podUID)
}

// parseOverlayUpperMountsFromMountinfo inspects a container's /proc/<pid>/mountinfo
// for overlayfs upperdir= paths under /var/lib/kubelet/pods/<podUID>/volumes/
// so cold Synchronize can recover root/data block volumes after downstream NRI
// plugins (10-overlay-nri / 20-docker-nri) stripped the raw PVC mounts.
func parseOverlayUpperMountsFromMountinfo(raw []byte, podUID string) []*api.Mount {
	if len(raw) == 0 || !fusefs.IsValidPodUID(podUID) {
		return nil
	}
	wantPrefix := "/var/lib/kubelet/pods/" + podUID + "/volumes/"
	seen := make(map[string]bool)
	var out []*api.Mount
	for line := range strings.SplitSeq(string(raw), "\n") {
		before, after, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		beforeFields := strings.Fields(before)
		afterFields := strings.Fields(after)
		if len(beforeFields) < 5 || len(afterFields) < 3 || afterFields[0] != "overlay" {
			continue
		}
		mountPoint := fusefs.UnescapeMountinfoField(beforeFields[4])
		for opt := range strings.SplitSeq(afterFields[2], ",") {
			val, ok := strings.CutPrefix(opt, "upperdir=")
			if !ok || val == "" {
				continue
			}
			val = fusefs.UnescapeMountinfoField(val)
			if hasDotDotSegment(val) {
				continue
			}
			cleanUpper := path.Clean(val)
			if !strings.HasPrefix(cleanUpper, wantPrefix) || len(cleanUpper) <= len(wantPrefix) {
				continue
			}
			if seen[cleanUpper] {
				continue
			}
			seen[cleanUpper] = true
			dest := path.Clean(mountPoint)
			if dest == "" || dest == "." || isIgnoredMountDest(dest) {
				dest = fmt.Sprintf("/.resview-overlay-%d", len(out))
			}
			out = append(out, &api.Mount{
				Source:      cleanUpper,
				Destination: dest,
				Type:        "bind",
			})
		}
	}
	return out
}

func hasDotDotSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// isIgnoredMountDest reports runtime-managed mount destinations that are never
// container data volumes.
func isIgnoredMountDest(dest string) bool {
	switch dest {
	case "/", "/dev", "/dev/shm", "/proc", "/sys",
		"/etc/hosts", "/etc/hostname", "/etc/resolv.conf",
		"/dev/termination-log":
		return true
	}
	for _, pfx := range []string{"/proc/", "/sys/", "/dev/", "/var/run/secrets/", "/run/secrets/"} {
		if strings.HasPrefix(dest, pfx) {
			return true
		}
	}
	return false
}

// CreateContainer registers opted-in containers in state.slab and injects an
// OCI CreateContainer hook that bind-mounts the FUSE views into the container.
func (p *Plugin) CreateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	if p.Metrics != nil {
		p.Metrics.CreateContainer.Add(1)
	}
	if pod == nil || ctr == nil {
		return nil, nil, nil
	}

	enableView := p.isEnabled(pod, ctr)
	singleOOM := isSingleProcessOOM(pod, ctr)
	if !enableView && !singleOOM {
		return nil, nil, nil
	}

	ha := &hookAdjustment{}
	adjust := &ha.adj
	if singleOOM {
		adjust.AddLinuxUnified("memory.oom.group", "0")
	}
	if !enableView {
		p.logf("Configured single-process OOM (memory.oom.group=0) pod=%s/%s container=%s",
			pod.GetNamespace(), pod.GetName(), ctr.GetName())
		return adjust, nil, nil
	}

	if !fusefs.IsValidPodUID(pod.GetUid()) || !fusefs.IsValidContainerID(containerIdentifier(ctr)) {
		p.recordError()
		return nil, nil, fmt.Errorf("refusing unsafe Pod UID %q / container ID %q", pod.GetUid(), containerIdentifier(ctr))
	}
	w, err := p.slab()
	if err != nil {
		p.recordError()
		return nil, nil, fmt.Errorf("open state slab: %w", err)
	}
	var res *api.LinuxResources
	if ctr.GetLinux() != nil {
		res = ctr.GetLinux().GetResources()
	}
	rec := p.buildRecord(pod, ctr, res)
	rec.StartTimeNS = time.Now().UnixNano()
	if _, err := w.Upsert(&rec); err != nil {
		p.recordError()
		return nil, nil, fmt.Errorf("register container %s/%s/%s: %w", pod.GetNamespace(), pod.GetName(), ctr.GetName(), err)
	}

	p.hookStaticOnce.Do(func() {
		p.hookBin = p.hookPath()
		p.hookRootArg = "--runtime-root=" + p.runtimeRoot()
	})
	keyArg, modArg := hookDynamicArgs(containerIdentifier(ctr), rec.Modules)
	ha.args = [5]string{p.hookBin, "--oci-hook", p.hookRootArg, keyArg, modArg}
	ha.hook.Path = p.hookBin
	ha.hook.Args = ha.args[:]
	ha.list[0] = &ha.hook
	ha.hooks.CreateContainer = ha.list[:]
	adjust.Hooks = &ha.hooks

	if p.Logf != nil {
		p.logf("Configured resource view pod=%s/%s container=%s ctrKey=%s cpus=%d scope=%s topo=%s modules=%s blockDevs=%d singleProcessOOM=%v",
			pod.GetNamespace(), pod.GetName(), ctr.GetName(), keyArg[len(hookKeyFlag):], rec.VirtualCPUs(), rec.Scope, rec.TopologyMode, rec.Modules, len(rec.BlockDevices), singleOOM)
	}
	return adjust, nil, nil
}

// UpdateContainer refreshes the container's record in place when In-Place Pod
// Vertical Scaling changes its CPU limit or cpuset. Mounted FUSE views pick up
// the change on their next read; nothing is rewritten on disk.
func (p *Plugin) UpdateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container, r *api.LinuxResources) ([]*api.ContainerUpdate, error) {
	if p.Metrics != nil {
		p.Metrics.UpdateContainer.Add(1)
	}
	if pod == nil || ctr == nil || !p.isEnabled(pod, ctr) {
		return nil, nil
	}
	w, err := p.slab()
	if err != nil {
		p.recordError()
		return nil, err
	}
	id := containerIdentifier(ctr)
	existing, ok := w.Get(id)
	if !ok {
		return nil, nil // not registered (opted out at creation)
	}
	rounding := p.resolveCPURounding(pod, ctr)
	cpuOverride := p.resolveCPUOverride(pod, ctr)
	topoMode := p.resolveTopologyMode(pod, ctr)

	var baseCPU, updCPU *api.LinuxCPU
	if ctr.GetLinux() != nil && ctr.GetLinux().GetResources() != nil {
		baseCPU = ctr.GetLinux().GetResources().GetCpu()
	}
	if r != nil {
		updCPU = r.GetCpu()
	}
	quotaExplicitClear := updCPU != nil && updCPU.GetQuota() != nil && updCPU.GetQuota().GetValue() < 0
	hasUpdQuota := updCPU != nil && updCPU.GetQuota() != nil && updCPU.GetQuota().GetValue() != 0
	hasUpdPeriod := updCPU != nil && updCPU.GetPeriod() != nil && updCPU.GetPeriod().GetValue() > 0
	hasUpdShares := updCPU != nil && updCPU.GetShares() != nil && updCPU.GetShares().GetValue() > 0
	hasUpdCpus := updCPU != nil && strings.TrimSpace(updCPU.GetCpus()) != ""
	hasAnyUpdCPU := hasUpdQuota || hasUpdPeriod || hasUpdShares || hasUpdCpus

	var limit int
	var cpuSet []int
	if r != nil && !hasAnyUpdCPU {
		// CRI omitted CPU fields (e.g. memory-only in-place resize): preserve
		// existing slab CPULimit and CPUSet rather than wiping them.
		limit = existing.CPULimit
		if topoMode == "host" && cpuOverride <= 0 && len(existing.CPUSet) > 0 {
			cpuSet = existing.CPUSet
			if limit > 0 && len(cpuSet) > limit {
				cpuSet = cpuSet[:limit]
			}
		}
	} else {
		merged := &api.LinuxCPU{}
		if baseCPU != nil {
			merged.Shares = baseCPU.GetShares()
			merged.Quota = baseCPU.GetQuota()
			merged.Period = baseCPU.GetPeriod()
			merged.Cpus = baseCPU.GetCpus()
			merged.Mems = baseCPU.GetMems()
		}
		if updCPU != nil {
			if quotaExplicitClear {
				merged.Quota = nil
			} else if hasUpdQuota {
				merged.Quota = updCPU.GetQuota()
			}
			if hasUpdPeriod {
				merged.Period = updCPU.GetPeriod()
			}
			if hasUpdShares {
				merged.Shares = updCPU.GetShares()
			}
			if hasUpdCpus {
				merged.Cpus = updCPU.GetCpus()
			}
		}
		mergedRes := &api.LinuxResources{Cpu: merged}
		limit = cpuLimitFromLinuxResourcesOpts(mergedRes, rounding, p.resolveCPUFallbackRequests(pod, ctr))
		if limit == 0 && !quotaExplicitClear && existing.CPULimit > 0 && !hasUpdCpus {
			limit = existing.CPULimit
		}
		cpuSet = extractEffectiveHostCPUSet(mergedRes, topoMode, cpuOverride, limit)
	}

	u := fusefs.CPUUpdate{
		CPULimit:     limit,
		CPUOverride:  cpuOverride,
		CPURounding:  rounding,
		TopologyMode: fusefs.ParseTopologyMode(topoMode),
		CPUSet:       cpuSet,
	}
	if !w.UpdateCPU(id, u) {
		return nil, nil
	}
	if p.Logf != nil {
		v := fusefs.ContainerRecord{CPULimit: u.CPULimit, CPUOverride: u.CPUOverride, TopologyMode: u.TopologyMode, CPUSet: u.CPUSet}
		p.logf("Updated resource view after in-place resize pod=%s/%s container=%s cpus=%d",
			pod.GetNamespace(), pod.GetName(), ctr.GetName(), v.VirtualCPUs())
	}
	return nil, nil
}

// RemoveContainer unregisters the container, preserving its Pod siblings.
func (p *Plugin) RemoveContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	if p.Metrics != nil {
		p.Metrics.RemoveContainer.Add(1)
	}
	if pod == nil || ctr == nil || containerIdentifier(ctr) == "" {
		return nil
	}
	if w, err := p.slab(); err == nil {
		w.Delete(containerIdentifier(ctr))
	}
	// v0.2 per-container tmpfs view (no-op for containers created by v1).
	p.removeLegacyView(pod, ctr)
	return nil
}

// RemovePodSandbox unregisters every container of the Pod.
func (p *Plugin) RemovePodSandbox(_ context.Context, pod *api.PodSandbox) error {
	if p.Metrics != nil {
		p.Metrics.RemovePod.Add(1)
	}
	if pod == nil {
		return nil
	}
	if w, err := p.slab(); err == nil {
		w.DeletePod(pod.GetUid())
	}
	p.removeLegacyView(pod, nil)
	return nil
}

func (p *Plugin) isEnabled(pod *api.PodSandbox, ctr *api.Container) bool {
	if pod == nil || ctr == nil {
		return false
	}
	ann := pod.GetAnnotations()
	if len(ann) > 0 {
		if ctr.GetName() != "" {
			v, _ := lookupPrefixed(ann, AnnotationEnablePrefix, ctr.GetName())
			if val, ok := parseBoolStrict(v); ok {
				return val
			}
		}
		if val, ok := parseBoolStrict(ann[AnnotationEnable]); ok {
			return val
		}
	}
	if !p.Policy.DefaultEnabled {
		return false
	}
	ns := pod.GetNamespace()
	if len(p.Policy.IncludeNamespaces) > 0 && !containsTrimmedString(p.Policy.IncludeNamespaces, ns) {
		return false
	}
	if containsTrimmedString(p.Policy.ExcludeNamespaces, ns) {
		return false
	}
	if len(p.Policy.PodLabelSelector) > 0 {
		labels := pod.GetLabels()
		for k, v := range p.Policy.PodLabelSelector {
			if lv, ok := labels[k]; !ok || lv != v {
				return false
			}
		}
	}
	return true
}

func isSingleProcessOOM(pod *api.PodSandbox, ctr *api.Container) bool {
	if pod == nil || ctr == nil {
		return false
	}
	ann := pod.GetAnnotations()
	if len(ann) == 0 {
		return false
	}
	if ctr.GetName() != "" {
		v, _ := lookupPrefixed(ann, AnnotationSingleProcessOOMPrefix, ctr.GetName())
		if val, ok := parseBoolStrict(v); ok {
			return val
		}
	}
	if val, ok := parseBoolStrict(ann[AnnotationSingleProcessOOM]); ok {
		return val
	}
	return false
}

func (p *Plugin) resolveScope(pod *api.PodSandbox, ctr *api.Container) fusefs.ViewScope {
	if raw, ok := getContainerOrPodAnnotation(pod, ctr, AnnotationScope, AnnotationScopePrefix); ok {
		switch strings.ToLower(raw) {
		case string(fusefs.ViewScopeContainer):
			return fusefs.ViewScopeContainer
		case string(fusefs.ViewScopePod):
			return fusefs.ViewScopePod
		}
	}
	return fusefs.ParseViewScope(string(p.Policy.DefaultScope))
}

func (p *Plugin) resolveCPURounding(pod *api.PodSandbox, ctr *api.Container) fusefs.CPURounding {
	if raw, ok := getContainerOrPodAnnotation(pod, ctr, AnnotationCPURounding, AnnotationCPURoundingPrefix); ok {
		switch strings.ToLower(raw) {
		case string(fusefs.CPURoundingCeil):
			return fusefs.CPURoundingCeil
		case string(fusefs.CPURoundingRound):
			return fusefs.CPURoundingRound
		case string(fusefs.CPURoundingFloor):
			return fusefs.CPURoundingFloor
		}
	}
	return fusefs.ParseCPURounding(string(p.Policy.CPURounding))
}

func (p *Plugin) resolveCPUFallbackRequests(pod *api.PodSandbox, ctr *api.Container) bool {
	if raw, ok := getContainerOrPodAnnotation(pod, ctr, AnnotationCPUFallbackRequests, AnnotationCPUFallbackRequestsPrefix); ok {
		if val, valid := parseBoolStrict(raw); valid {
			return val
		}
	}
	return p.Policy.CPUFallbackRequests
}

func (p *Plugin) maxCPUOverride() int {
	hostCPUs := p.HostCPUs
	if hostCPUs <= 0 {
		hostCPUs = runtime.NumCPU()
	}
	return fusefs.MaxCPUOverrideForHost(hostCPUs)
}

func (p *Plugin) resolveCPUOverride(pod *api.PodSandbox, ctr *api.Container) int {
	if raw, ok := getContainerOrPodAnnotation(pod, ctr, AnnotationCPUOverride, AnnotationCPUOverridePrefix); ok {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			return min(v, p.maxCPUOverride())
		}
	}
	return 0
}

func (p *Plugin) resolveMemOverride(pod *api.PodSandbox, ctr *api.Container) int64 {
	if raw, ok := getContainerOrPodAnnotation(pod, ctr, AnnotationMemOverride, AnnotationMemOverridePrefix); ok {
		if v, valid := ParseMemoryQuantity(raw); valid {
			return v
		}
	}
	return 0
}

func (p *Plugin) resolveTopologyMode(pod *api.PodSandbox, ctr *api.Container) string {
	if raw, ok := getContainerOrPodAnnotation(pod, ctr, AnnotationTopologyMode, AnnotationTopologyModePrefix); ok {
		switch strings.ToLower(raw) {
		case "host":
			return "host"
		case "virtual":
			return "virtual"
		}
	}
	if strings.EqualFold(strings.TrimSpace(p.Policy.TopologyMode), "host") {
		return "host"
	}
	return "virtual"
}

func (p *Plugin) resolveModules(pod *api.PodSandbox, ctr *api.Container) fusefs.Modules {
	mods := fusefs.DisableModules(fusefs.ModAll, p.Policy.DisabledModules)
	if raw, ok := getContainerOrPodAnnotation(pod, ctr, AnnotationModules, AnnotationModulesPrefix); ok {
		mods = fusefs.ApplyModuleSpec(mods, raw)
	}
	return mods
}

// ParseMemoryQuantity parses raw byte counts and Kubernetes binary/SI suffixes
// (Ki, Mi, Gi, Ti, K, M, G, T), rejecting values <= 0 or overflowing int64.
func ParseMemoryQuantity(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}

	var mult int64 = 1
	numStr := s
	switch {
	case strings.HasSuffix(s, "Ki"):
		mult = 1 << 10
		numStr = s[:len(s)-2]
	case strings.HasSuffix(s, "Mi"):
		mult = 1 << 20
		numStr = s[:len(s)-2]
	case strings.HasSuffix(s, "Gi"):
		mult = 1 << 30
		numStr = s[:len(s)-2]
	case strings.HasSuffix(s, "Ti"):
		mult = 1 << 40
		numStr = s[:len(s)-2]
	case strings.HasSuffix(s, "K"):
		mult = 1000
		numStr = s[:len(s)-1]
	case strings.HasSuffix(s, "M"):
		mult = 1000 * 1000
		numStr = s[:len(s)-1]
	case strings.HasSuffix(s, "G"):
		mult = 1000 * 1000 * 1000
		numStr = s[:len(s)-1]
	case strings.HasSuffix(s, "T"):
		mult = 1000 * 1000 * 1000 * 1000
		numStr = s[:len(s)-1]
	}

	if numStr == "" || numStr[0] < '0' || numStr[0] > '9' {
		return 0, false
	}
	for i := 0; i < len(numStr); i++ {
		if numStr[i] < '0' || numStr[i] > '9' {
			return 0, false
		}
	}
	val, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || val <= 0 {
		return 0, false
	}
	if val > math.MaxInt64/mult {
		return 0, false
	}
	return val * mult, true
}

func getContainerOrPodAnnotation(pod *api.PodSandbox, ctr *api.Container, podKeyName, prefix string) (string, bool) {
	if pod == nil {
		return "", false
	}
	ann := pod.GetAnnotations()
	if len(ann) == 0 {
		return "", false
	}
	if ctr != nil && ctr.GetName() != "" {
		if v, exists := lookupPrefixed(ann, prefix, ctr.GetName()); exists {
			trimmed := strings.TrimSpace(v)
			if trimmed != "" {
				return trimmed, true
			}
		}
	}
	if v, exists := ann[podKeyName]; exists {
		trimmed := strings.TrimSpace(v)
		if trimmed != "" {
			return trimmed, true
		}
	}
	return "", false
}

// lookupPrefixed returns ann[prefix+name] without allocating the key.
func lookupPrefixed(ann map[string]string, prefix, name string) (string, bool) {
	var buf [128]byte
	key := append(append(buf[:0], prefix...), name...)
	v, ok := ann[string(key)]
	return v, ok
}

func parseBoolStrict(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func containsTrimmedString(list []string, target string) bool {
	for _, item := range list {
		if strings.TrimSpace(item) == target {
			return true
		}
	}
	return false
}

func podKeyFromRaw(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return "p-" + hex.EncodeToString(sum[:8])
}

func podKey(pod *api.PodSandbox) string {
	raw := pod.GetUid()
	if raw == "" {
		raw = pod.GetId()
	}
	return podKeyFromRaw(raw)
}

func containerIdentifier(ctr *api.Container) string {
	if ctr == nil {
		return ""
	}
	if ctr.GetId() != "" {
		return ctr.GetId()
	}
	return ctr.GetName()
}

func containerKey(ctr *api.Container) string {
	sum := sha256.Sum256([]byte(containerIdentifier(ctr)))
	return "c-" + hex.EncodeToString(sum[:8])
}

func extractEffectiveHostCPUSet(res *api.LinuxResources, topoMode string, cpuOverride, numCPUs int) []int {
	if topoMode != "host" || cpuOverride > 0 || res == nil || res.GetCpu() == nil {
		return nil
	}
	cs := strings.TrimSpace(res.GetCpu().GetCpus())
	if cs == "" {
		return nil
	}
	ids := fusefs.ParseCPUSetList([]byte(cs))
	if numCPUs > 0 && len(ids) > numCPUs {
		ids = ids[:numCPUs]
	}
	return ids
}

func roundQuota(q, p uint64, rounding fusefs.CPURounding) int {
	var n uint64
	switch rounding {
	case fusefs.CPURoundingFloor:
		n = q / p
	case fusefs.CPURoundingRound:
		n = (q + p/2) / p
	default:
		n = (q-1)/p + 1
	}
	if n < 1 {
		n = 1
	}
	if n > fusefs.MaxVirtualCPUs {
		return fusefs.MaxVirtualCPUs
	}
	return int(n)
}

func cpuLimitFromLinuxResourcesOpts(res *api.LinuxResources, rounding fusefs.CPURounding, fallbackRequests bool) int {
	if res == nil || res.GetCpu() == nil {
		return 0
	}
	cpu := res.GetCpu()
	rounding = fusefs.ParseCPURounding(string(rounding))

	var fromQuota int
	if cpu.GetQuota() != nil && cpu.GetQuota().GetValue() > 0 {
		period := uint64(100000)
		if cpu.GetPeriod() != nil && cpu.GetPeriod().GetValue() > 0 {
			period = cpu.GetPeriod().GetValue()
		}
		fromQuota = roundQuota(uint64(cpu.GetQuota().GetValue()), period, rounding)
	}
	var fromCpuset int
	if cs := strings.TrimSpace(cpu.GetCpus()); cs != "" {
		fromCpuset = fusefs.ParseCPUSetCount([]byte(cs))
	}
	switch {
	case fromQuota > 0 && fromCpuset > 0:
		return min(fromQuota, fromCpuset)
	case fromQuota > 0:
		return fromQuota
	case fromCpuset > 0:
		return fromCpuset
	case fallbackRequests && cpu.GetShares() != nil && cpu.GetShares().GetValue() >= 2:
		shares := cpu.GetShares().GetValue()
		if shares/1024 >= fusefs.MaxVirtualCPUs {
			return fusefs.MaxVirtualCPUs
		}
		return roundQuota(shares, 1024, rounding)
	default:
		return 0
	}
}
