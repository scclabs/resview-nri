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
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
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
	// DefaultRuntimeRoot holds the shared FUSE mount, per-Pod/container static sysfs views, and Pod state JSONs.
	DefaultRuntimeRoot = "/run/resview-nri"
)

var allModules = []string{
	"meminfo",
	"cpuinfo",
	"stat",
	"uptime",
	"loadavg",
	"diskstats",
	"swaps",
	"pressure",
	"sys-cpu",
	"sys-node",
	"sys-block",
	"partitions",
}

var validModulesSet = func() map[string]bool {
	m := make(map[string]bool, len(allModules))
	for _, name := range allModules {
		m[name] = true
	}
	return m
}()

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
	DisabledModules     []string
	DisableLoadAvg      bool
}

// BlockConfig controls block device discovery priority, allowlisting, filtering, and naming.
type BlockConfig struct {
	PriorityMounts      []string
	AllowHostRootMounts []string
	IgnoreMounts        []string
	DiskNamePrefix      string
}

// DefaultBlockConfig returns the default block device discovery configuration.
func DefaultBlockConfig() BlockConfig {
	return BlockConfig{
		PriorityMounts:      []string{"/mnt/.devbox-rootdisk", "/mnt/.devbox-docker"},
		AllowHostRootMounts: []string{"/mnt/.devbox-rootdisk", "/mnt/.devbox-docker"},
		DiskNamePrefix:      "vd",
	}
}

// PluginMetrics stores atomic lifecycle event counters for observability and /metrics.
type PluginMetrics struct {
	CreateContainer atomic.Uint64
	UpdateContainer atomic.Uint64
	RemoveContainer atomic.Uint64
	RemovePod       atomic.Uint64
	Errors          atomic.Uint64
}

// Plugin implements the containerd / CRI-O NRI callbacks for 05-resview-nri.
type Plugin struct {
	RuntimeRoot string
	HookPath    string
	HostSysCPU  string
	HostSysNode string
	Policy      PolicyConfig
	BlockCfg    BlockConfig
	Metrics     *PluginMetrics
	Logf        func(string, ...any)

	podLocks  [64]sync.Mutex
	storeOnce sync.Once
	store     *fusefs.StateStore
}

func (p *Plugin) stateStore() *fusefs.StateStore {
	p.storeOnce.Do(func() {
		p.store = fusefs.NewStateStore(filepath.Join(p.runtimeRoot(), "state"))
	})
	return p.store
}

func (p *Plugin) lockPod(key string) func() {
	var h byte
	for i := 0; i < len(key); i++ {
		h = h*31 + key[i]
	}
	mu := &p.podLocks[h&63]
	mu.Lock()
	return mu.Unlock
}

func (p *Plugin) hookPath() string {
	if p.HookPath != "" {
		return p.HookPath
	}
	return filepath.Join(DefaultHostOptDir, "bin", "resview-nri")
}

func (p *Plugin) runtimeRoot() string {
	if p.RuntimeRoot != "" {
		return p.RuntimeRoot
	}
	return DefaultRuntimeRoot
}

func (p *Plugin) hostSysCPU() string {
	if p.HostSysCPU != "" {
		return p.HostSysCPU
	}
	return "/sys/devices/system/cpu"
}

func (p *Plugin) hostSysNode() string {
	if p.HostSysNode != "" {
		return p.HostSysNode
	}
	return "/sys/devices/system/node"
}

func (p *Plugin) blockConfig() BlockConfig {
	if len(p.BlockCfg.PriorityMounts) == 0 &&
		len(p.BlockCfg.AllowHostRootMounts) == 0 &&
		len(p.BlockCfg.IgnoreMounts) == 0 &&
		p.BlockCfg.DiskNamePrefix == "" {
		return DefaultBlockConfig()
	}
	return p.BlockCfg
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

// Synchronize reconciles stale pod directories, stale per-container subdirectories,
// and stale state JSON files against live pods and containers.
func (p *Plugin) Synchronize(_ context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	liveKeys := make(map[string]bool, len(pods))
	liveUIDs := make(map[string]bool, len(pods))
	sandboxToPodKey := make(map[string]string, len(pods))
	sandboxToPodUID := make(map[string]string, len(pods))
	uidToPodKey := make(map[string]string, len(pods))

	for _, pod := range pods {
		if pod == nil {
			continue
		}
		pk := podKey(pod)
		liveKeys[pk] = true
		if pod.GetId() != "" {
			sandboxToPodKey[pod.GetId()] = pk
		}
		if pod.GetUid() != "" {
			liveUIDs[pod.GetUid()] = true
			uidToPodKey[pod.GetUid()] = pk
			if pod.GetId() != "" {
				sandboxToPodUID[pod.GetId()] = pod.GetUid()
			}
		}
	}

	liveCtrKeysByPod := make(map[string]map[string]bool)
	liveCtrIDsByUID := make(map[string]map[string]bool)
	for _, ctr := range containers {
		if ctr == nil {
			continue
		}
		sbID := ctr.GetPodSandboxId()
		if pk := sandboxToPodKey[sbID]; pk != "" {
			if liveCtrKeysByPod[pk] == nil {
				liveCtrKeysByPod[pk] = make(map[string]bool)
			}
			liveCtrKeysByPod[pk][containerKey(ctr)] = true
		}
		if uid := sandboxToPodUID[sbID]; uid != "" {
			cid := containerIdentifier(ctr)
			if liveCtrIDsByUID[uid] == nil {
				liveCtrIDsByUID[uid] = make(map[string]bool)
			}
			liveCtrIDsByUID[uid][cid] = true
		}
	}

	podsDir := filepath.Join(p.runtimeRoot(), "pods")
	if entries, err := os.ReadDir(podsDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pk := e.Name()
			if !liveKeys[pk] {
				_ = os.RemoveAll(filepath.Join(podsDir, pk))
				continue
			}
			unlock := p.lockPod(pk)
			podSubDir := filepath.Join(podsDir, pk)
			if subEntries, subErr := os.ReadDir(podSubDir); subErr == nil {
				liveCtrs := liveCtrKeysByPod[pk]
				for _, ce := range subEntries {
					if ce.IsDir() && isValidContainerKey(ce.Name()) && !liveCtrs[ce.Name()] {
						_ = os.RemoveAll(filepath.Join(podSubDir, ce.Name()))
					}
				}
			}
			unlock()
		}
	}

	stateDir := filepath.Join(p.runtimeRoot(), "state")
	if entries, err := os.ReadDir(stateDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			uid := strings.TrimSuffix(e.Name(), ".json")
			if uid == e.Name() {
				continue
			}
			if !liveUIDs[uid] {
				_ = os.Remove(filepath.Join(stateDir, e.Name()))
				continue
			}
			p.reconcileLivePodState(stateDir, uid, uidToPodKey[uid], liveCtrIDsByUID[uid])
		}
	}
	return nil, nil
}

func (p *Plugin) reconcileLivePodState(stateDir, uid, podKeyHint string, liveCtrIDs map[string]bool) {
	pk := podKeyHint
	if pk == "" {
		pk = podKeyFromRaw(uid)
	}
	unlock := p.lockPod(pk)
	defer unlock()

	st, ok := p.stateStore().Lookup(uid)
	if !ok || len(st.Containers) == 0 || st.PodKey == "" {
		return
	}
	changed := false
	for cid := range st.Containers {
		if !liveCtrIDs[cid] {
			delete(st.Containers, cid)
			changed = true
		}
	}
	if !changed {
		return
	}
	syncTopLevelFallbackFromContainers(&st)
	_ = fusefs.SavePodState(stateDir, st)
}

// CreateContainer intercepts opted-in containers, prepares isolated per-container
// static sysfs/proc views and block-device mappings, persists Pod/Container state,
// and injects an OCI CreateContainer hook (--oci-hook) with --pod-key and --container-key.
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

	adjust := &api.ContainerAdjustment{}
	if singleOOM {
		adjust.AddLinuxUnified("memory.oom.group", "0")
	}
	if !enableView {
		p.logf("Configured single-process OOM (memory.oom.group=0) pod=%s/%s container=%s",
			pod.GetNamespace(), pod.GetName(), ctr.GetName())
		return adjust, nil, nil
	}

	rounding := p.resolveCPURounding(pod, ctr)
	fallbackReq := p.resolveCPUFallbackRequests(pod, ctr)
	cpuOverride := p.resolveCPUOverride(pod, ctr)
	memOverride := p.resolveMemOverride(pod, ctr)
	scope := p.resolveScope(pod, ctr)
	topoMode := p.resolveTopologyMode(pod, ctr)
	mods := p.resolveModules(pod, ctr)

	var res *api.LinuxResources
	if ctr.GetLinux() != nil {
		res = ctr.GetLinux().GetResources()
	}
	numCPUs := cpuLimitFromLinuxResourcesOpts(res, rounding, fallbackReq)
	if cpuOverride > 0 {
		numCPUs = cpuOverride
	}
	if numCPUs < 1 {
		numCPUs = min(runtime.NumCPU(), fusefs.MaxVirtualCPUs)
	}

	cpusetIDs := extractEffectiveHostCPUSet(res, topoMode, cpuOverride, numCPUs)

	key := podKey(pod)
	cKey := containerKey(ctr)
	ctrID := containerIdentifier(ctr)

	unlock := p.lockPod(key)
	defer unlock()

	viewDir := filepath.Join(p.runtimeRoot(), "pods", key, cKey)
	var linuxDevs []*api.LinuxDevice
	if ctr.GetLinux() != nil {
		linuxDevs = ctr.GetLinux().GetDevices()
	}
	blockDevs := DiscoverBlockDevicesWithConfig(ctr.GetMounts(), linuxDevs, p.blockConfig())

	if err := p.writeContainerViews(viewDir, pod, numCPUs, cpusetIDs, topoMode, mods, blockDevs); err != nil {
		p.recordError()
		return nil, nil, err
	}

	stateDir := filepath.Join(p.runtimeRoot(), "state")
	nowNS := time.Now().UnixNano()
	st, ok := p.stateStore().Lookup(pod.GetUid())
	if !ok {
		st = fusefs.PodState{
			PodUID: pod.GetUid(),
			PodKey: key,
		}
	}
	if st.PodKey == "" {
		st.PodKey = key
	}
	if st.Containers == nil {
		st.Containers = make(map[string]fusefs.ContainerState)
	}
	if len(st.Containers) == 0 || st.ContainerID == "" || st.ContainerID == ctrID {
		st.ContainerID = ctrID
		st.StartTimeNS = nowNS
		st.CPULimit = numCPUs
		st.BlockDevices = blockDevs
	}
	st.Containers[ctrID] = fusefs.ContainerState{
		ContainerID:      ctrID,
		ContainerName:    ctr.GetName(),
		ContainerKey:     cKey,
		StartTimeNS:      nowNS,
		CPULimit:         numCPUs,
		CPUOverride:      cpuOverride,
		MemOverrideBytes: memOverride,
		CPURounding:      rounding,
		Scope:            scope,
		TopologyMode:     topoMode,
		BlockDevices:     blockDevs,
	}
	if err := fusefs.SavePodState(stateDir, st); err != nil {
		p.recordError()
		return nil, nil, fmt.Errorf("persist pod state for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}

	hookBin := p.hookPath()
	adjust.AddHooks(&api.Hooks{
		CreateContainer: []*api.Hook{
			{
				Path: hookBin,
				Args: []string{
					hookBin,
					"--oci-hook",
					"--runtime-root=" + p.runtimeRoot(),
					"--pod-key=" + key,
					"--container-key=" + cKey,
				},
			},
		},
	})

	p.logf("Configured resource view hook pod=%s/%s container=%s ctrKey=%s cpus=%d scope=%s topo=%s blockDevs=%d singleProcessOOM=%v",
		pod.GetNamespace(), pod.GetName(), ctr.GetName(), cKey, numCPUs, scope, topoMode, len(blockDevs), singleOOM)
	return adjust, nil, nil
}

func (p *Plugin) writeContainerViews(
	viewDir string,
	pod *api.PodSandbox,
	numCPUs int,
	cpusetIDs []int,
	topoMode string,
	mods map[string]bool,
	blockDevs []fusefs.BlockDevice,
) error {
	if err := os.MkdirAll(viewDir, 0o755); err != nil {
		return fmt.Errorf("mkdir container view %s: %w", viewDir, err)
	}
	sysCPUDir := filepath.Join(viewDir, "sys-cpu")
	sysNodeDir := filepath.Join(viewDir, "sys-node")
	sysBlockDir := filepath.Join(viewDir, "sys-block")
	partitionsFile := filepath.Join(viewDir, "partitions")
	hookManifestFile := filepath.Join(viewDir, "hook.json")

	if err := p.writeCPUNodeViews(sysCPUDir, sysNodeDir, pod, numCPUs, cpusetIDs, topoMode, mods); err != nil {
		return err
	}
	if mods["sys-block"] {
		if err := WriteSysBlock(sysBlockDir, blockDevs); err != nil {
			return fmt.Errorf("prepare sys-block for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
		}
	}
	if mods["partitions"] {
		if err := WriteProcPartitions(partitionsFile, blockDevs); err != nil {
			return fmt.Errorf("prepare partitions for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
		}
	}
	if err := WriteHookManifest(hookManifestFile, HookManifest{Modules: mods}); err != nil {
		return fmt.Errorf("prepare hook manifest for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}
	return nil
}

func (p *Plugin) writeCPUNodeViews(
	sysCPUDir, sysNodeDir string,
	pod *api.PodSandbox,
	numCPUs int,
	cpusetIDs []int,
	topoMode string,
	mods map[string]bool,
) error {
	wantCPU := mods["sys-cpu"]
	wantNode := mods["sys-node"]
	if !wantCPU && !wantNode {
		return nil
	}
	if topoMode == "host" && len(cpusetIDs) > 0 {
		if err := WriteSysTopologyHost(sysCPUDir, sysNodeDir, p.hostSysCPU(), p.hostSysNode(), cpusetIDs); err != nil {
			return fmt.Errorf("prepare host topology for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
		}
		if !wantCPU {
			_ = os.RemoveAll(sysCPUDir)
		}
		if !wantNode {
			_ = os.RemoveAll(sysNodeDir)
		}
		return nil
	}
	if wantCPU {
		if err := WriteSysCPU(sysCPUDir, p.hostSysCPU(), numCPUs); err != nil {
			return fmt.Errorf("prepare sys-cpu for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
		}
	}
	if wantNode {
		if err := WriteSysNode(sysNodeDir, numCPUs); err != nil {
			return fmt.Errorf("prepare sys-node for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
		}
	}
	return nil
}

// UpdateContainer refreshes static sys-cpu and sys-node topologies in place for
// the target container when Kubernetes In-Place Pod Vertical Scaling changes or
// removes a container's CPU limit.
func (p *Plugin) UpdateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container, r *api.LinuxResources) ([]*api.ContainerUpdate, error) {
	if p.Metrics != nil {
		p.Metrics.UpdateContainer.Add(1)
	}
	if pod == nil || ctr == nil || !p.isEnabled(pod, ctr) {
		return nil, nil
	}

	rounding := p.resolveCPURounding(pod, ctr)
	fallbackReq := p.resolveCPUFallbackRequests(pod, ctr)
	cpuOverride := p.resolveCPUOverride(pod, ctr)
	topoMode := p.resolveTopologyMode(pod, ctr)
	mods := p.resolveModules(pod, ctr)

	numCPUs, cpusetIDs := p.resolveUpdatedCPUs(ctr, r, rounding, fallbackReq, cpuOverride, topoMode)
	if numCPUs < 1 {
		return nil, nil
	}

	key := podKey(pod)
	cKey := containerKey(ctr)
	ctrID := containerIdentifier(ctr)

	unlock := p.lockPod(key)
	defer unlock()

	viewDir := filepath.Join(p.runtimeRoot(), "pods", key, cKey)
	if _, err := os.Stat(viewDir); err != nil {
		return nil, nil
	}

	sysCPUDir := filepath.Join(viewDir, "sys-cpu")
	sysNodeDir := filepath.Join(viewDir, "sys-node")
	if err := p.writeCPUNodeViews(sysCPUDir, sysNodeDir, pod, numCPUs, cpusetIDs, topoMode, mods); err != nil {
		p.recordError()
		return nil, err
	}

	stateDir := filepath.Join(p.runtimeRoot(), "state")
	if st, ok := p.stateStore().Lookup(pod.GetUid()); ok {
		if st.Containers == nil {
			st.Containers = make(map[string]fusefs.ContainerState)
		}
		if cs, exists := st.Containers[ctrID]; exists {
			cs.CPULimit = numCPUs
			cs.CPUOverride = cpuOverride
			cs.CPURounding = rounding
			cs.TopologyMode = topoMode
			st.Containers[ctrID] = cs
		} else {
			st.Containers[ctrID] = fusefs.ContainerState{
				ContainerID:   ctrID,
				ContainerName: ctr.GetName(),
				ContainerKey:  cKey,
				StartTimeNS:   st.StartTimeNS,
				CPULimit:      numCPUs,
				CPUOverride:   cpuOverride,
				CPURounding:   rounding,
				Scope:         p.resolveScope(pod, ctr),
				TopologyMode:  topoMode,
			}
		}
		if st.ContainerID == "" || st.ContainerID == ctrID {
			st.ContainerID = ctrID
			st.CPULimit = numCPUs
		}
		if err := fusefs.SavePodState(stateDir, st); err != nil {
			p.recordError()
			return nil, fmt.Errorf("update pod state for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
		}
	}
	p.logf("Updated resource view after in-place resize pod=%s/%s container=%s ctrKey=%s cpus=%d",
		pod.GetNamespace(), pod.GetName(), ctr.GetName(), cKey, numCPUs)
	return nil, nil
}

func (p *Plugin) resolveUpdatedCPUs(
	ctr *api.Container,
	r *api.LinuxResources,
	rounding fusefs.CPURounding,
	fallbackReq bool,
	cpuOverride int,
	topoMode string,
) (numCPUs int, cpusetIDs []int) {
	if cpuOverride > 0 {
		return cpuOverride, nil
	}
	if r != nil && r.GetCpu() != nil {
		numCPUs = cpuLimitFromLinuxResourcesOpts(r, rounding, fallbackReq)
		if numCPUs < 1 {
			// Quota/cpuset explicitly cleared -> fall back to host CPU count.
			numCPUs = min(runtime.NumCPU(), fusefs.MaxVirtualCPUs)
		}
		return numCPUs, extractEffectiveHostCPUSet(r, topoMode, cpuOverride, numCPUs)
	}
	var ctrRes *api.LinuxResources
	if ctr.GetLinux() != nil {
		ctrRes = ctr.GetLinux().GetResources()
	}
	numCPUs = cpuLimitFromLinuxResourcesOpts(ctrRes, rounding, fallbackReq)
	if numCPUs < 1 {
		numCPUs = min(runtime.NumCPU(), fusefs.MaxVirtualCPUs)
	}
	return numCPUs, extractEffectiveHostCPUSet(ctrRes, topoMode, cpuOverride, numCPUs)
}

// RemoveContainer cleans up the removed container's view directory and removes its
// ContainerState entry from PodState while preserving sibling containers.
func (p *Plugin) RemoveContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	if p.Metrics != nil {
		p.Metrics.RemoveContainer.Add(1)
	}
	if pod == nil || ctr == nil {
		return nil
	}
	if ctr.GetId() == "" && ctr.GetName() == "" {
		return nil
	}

	key := podKey(pod)
	cKey := containerKey(ctr)
	ctrID := containerIdentifier(ctr)

	unlock := p.lockPod(key)
	defer unlock()

	podDir := filepath.Join(p.runtimeRoot(), "pods", key)
	stateDir := filepath.Join(p.runtimeRoot(), "state")

	st, hasState := p.stateStore().Lookup(pod.GetUid())
	if !hasState {
		_ = os.RemoveAll(filepath.Join(podDir, cKey))
		return nil
	}

	matchedID := ""
	var matchedState fusefs.ContainerState
	if cs, exists := st.Containers[ctrID]; exists {
		matchedID = ctrID
		matchedState = cs
	} else if ctr.GetName() != "" {
		for id, cs := range st.Containers {
			if cs.ContainerName == ctr.GetName() {
				matchedID = id
				matchedState = cs
				break
			}
		}
	}

	if matchedID != "" {
		if matchedState.ContainerKey != "" && isValidContainerKey(matchedState.ContainerKey) {
			_ = os.RemoveAll(filepath.Join(podDir, matchedState.ContainerKey))
		}
		if ctr.GetId() != "" {
			_ = os.RemoveAll(filepath.Join(podDir, cKey))
		}
		delete(st.Containers, matchedID)
		if st.ContainerID == matchedID {
			syncTopLevelFallbackFromContainers(&st)
		}
		if err := fusefs.SavePodState(stateDir, st); err != nil {
			p.recordError()
			return fmt.Errorf("save pod state after removing container %s: %w", matchedID, err)
		}
	} else if ctr.GetId() != "" {
		_ = os.RemoveAll(filepath.Join(podDir, cKey))
	}
	return nil
}

func syncTopLevelFallbackFromContainers(st *fusefs.PodState) {
	if len(st.Containers) == 0 {
		st.ContainerID = ""
		st.CPULimit = 0
		st.BlockDevices = nil
		return
	}
	keys := make([]string, 0, len(st.Containers))
	for k := range st.Containers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	primary := st.Containers[keys[0]]
	st.ContainerID = primary.ContainerID
	st.StartTimeNS = primary.StartTimeNS
	st.CPULimit = primary.CPULimit
	st.BlockDevices = primary.BlockDevices
}

// RemovePodSandbox cleans up per-Pod static sysfs views and state metadata.
func (p *Plugin) RemovePodSandbox(_ context.Context, pod *api.PodSandbox) error {
	if p.Metrics != nil {
		p.Metrics.RemovePod.Add(1)
	}
	if pod == nil {
		return nil
	}
	key := podKey(pod)
	unlock := p.lockPod(key)
	defer unlock()

	_ = os.RemoveAll(filepath.Join(p.runtimeRoot(), "pods", key))
	fusefs.DeletePodState(filepath.Join(p.runtimeRoot(), "state"), pod.GetUid())
	return nil
}

func (p *Plugin) isEnabled(pod *api.PodSandbox, ctr *api.Container) bool {
	if pod == nil || ctr == nil {
		return false
	}
	ann := pod.GetAnnotations()
	if len(ann) > 0 {
		if ctr.GetName() != "" {
			if val, ok := parseBoolStrict(ann[AnnotationEnablePrefix+ctr.GetName()]); ok {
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
		if val, ok := parseBoolStrict(ann[AnnotationSingleProcessOOMPrefix+ctr.GetName()]); ok {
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

func (p *Plugin) resolveCPUOverride(pod *api.PodSandbox, ctr *api.Container) int {
	if raw, ok := getContainerOrPodAnnotation(pod, ctr, AnnotationCPUOverride, AnnotationCPUOverridePrefix); ok {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			return min(v, fusefs.MaxVirtualCPUs)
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

func (p *Plugin) resolveModules(pod *api.PodSandbox, ctr *api.Container) map[string]bool {
	mods := make(map[string]bool, len(allModules))
	for _, m := range allModules {
		mods[m] = true
	}
	if p.Policy.DisableLoadAvg {
		mods["loadavg"] = false
	}
	for _, raw := range p.Policy.DisabledModules {
		m := strings.ToLower(strings.TrimSpace(raw))
		if validModulesSet[m] {
			mods[m] = false
		}
	}

	rawAnn, ok := getContainerOrPodAnnotation(pod, ctr, AnnotationModules, AnnotationModulesPrefix)
	if !ok {
		return mods
	}

	parts := strings.Split(rawAnn, ",")
	tokens := make([]string, 0, len(parts))
	hasToggle := false
	for _, part := range parts {
		tok := strings.ToLower(strings.TrimSpace(part))
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "+") || strings.HasPrefix(tok, "-") {
			hasToggle = true
		}
		tokens = append(tokens, tok)
	}
	if len(tokens) == 0 {
		return mods
	}

	if hasToggle {
		for _, tok := range tokens {
			if name, cut := strings.CutPrefix(tok, "-"); cut {
				if validModulesSet[name] {
					mods[name] = false
				}
			} else if name, cut := strings.CutPrefix(tok, "+"); cut {
				if validModulesSet[name] {
					mods[name] = true
				}
			} else if validModulesSet[tok] {
				mods[tok] = true
			}
		}
		return mods
	}

	for _, m := range allModules {
		mods[m] = false
	}
	for _, tok := range tokens {
		if validModulesSet[tok] {
			mods[tok] = true
		}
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
		if v, exists := ann[prefix+ctr.GetName()]; exists {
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
