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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

const (
	// AnnotationEnablePrefix is the Pod annotation prefix that opts a container
	// into per-Pod resource-view virtualization:
	//   resview.nri.scclabs.dev/enable.<container>: "true"
	AnnotationEnablePrefix = "resview.nri.scclabs.dev/enable."

	// AnnotationSingleProcessOOMPrefix is the Pod annotation prefix that sets
	// cgroup v2 memory.oom.group=0 on the container so an OOMing child process
	// is killed individually instead of terminating PID 1 and the whole DevBox:
	//   resview.nri.scclabs.dev/single-process-oom.<container>: "true"
	AnnotationSingleProcessOOMPrefix = "resview.nri.scclabs.dev/single-process-oom."

	// DefaultHostOptDir is where the static binary is installed for detached FUSE.
	DefaultHostOptDir = "/opt/resview-nri"
	// DefaultRuntimeRoot holds the shared FUSE mount, per-Pod static sysfs views, and Pod state JSONs.
	DefaultRuntimeRoot = "/run/resview-nri"
)

// Plugin implements the containerd NRI callbacks for 05-resview-nri.
type Plugin struct {
	RuntimeRoot string
	HookPath    string
	HostSysCPU  string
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

func (p *Plugin) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// Configure subscribes to container lifecycle events.
func (p *Plugin) Configure(_ context.Context, _, _, _ string) (api.EventMask, error) {
	return api.ParseEventMask("CreateContainer,UpdateContainer,RemovePodSandbox")
}

// Synchronize reconciles any stale pod directories that no longer exist in containerd.
func (p *Plugin) Synchronize(_ context.Context, pods []*api.PodSandbox, _ []*api.Container) ([]*api.ContainerUpdate, error) {
	liveKeys := make(map[string]bool, len(pods))
	liveUIDs := make(map[string]bool, len(pods))
	for _, pod := range pods {
		if pod == nil {
			continue
		}
		liveKeys[podKey(pod)] = true
		if pod.GetUid() != "" {
			liveUIDs[pod.GetUid()] = true
		}
	}
	podsDir := filepath.Join(p.runtimeRoot(), "pods")
	if entries, err := os.ReadDir(podsDir); err == nil {
		for _, e := range entries {
			if e.IsDir() && !liveKeys[e.Name()] {
				_ = os.RemoveAll(filepath.Join(podsDir, e.Name()))
			}
		}
	}
	stateDir := filepath.Join(p.runtimeRoot(), "state")
	if entries, err := os.ReadDir(stateDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			uid := strings.TrimSuffix(e.Name(), ".json")
			if uid != e.Name() && !liveUIDs[uid] {
				_ = os.Remove(filepath.Join(stateDir, e.Name()))
			}
		}
	}
	return nil, nil
}

// CreateContainer intercepts opted-in containers, prepares per-Pod static
// sysfs/proc views and block-device mappings, persists Pod state, and injects
// an OCI CreateContainer hook (--oci-hook) that bind-mounts the virtualized
// /proc and /sys views inside the container's mount namespace.
func (p *Plugin) CreateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	enableView := isEnabled(pod, ctr)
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

	numCPUs := containerCPULimit(ctr)
	if numCPUs < 1 {
		numCPUs = min(runtime.NumCPU(), fusefs.MaxVirtualCPUs)
	}

	key := podKey(pod)
	unlock := p.lockPod(key)
	defer unlock()

	podDir := filepath.Join(p.runtimeRoot(), "pods", key)
	sysCPUDir := filepath.Join(podDir, "sys-cpu")
	sysNodeDir := filepath.Join(podDir, "sys-node")
	sysBlockDir := filepath.Join(podDir, "sys-block")
	swapsFile := filepath.Join(podDir, "swaps")
	partitionsFile := filepath.Join(podDir, "partitions")

	blockDevs := DiscoverBlockDevices(ctr.GetMounts())

	if err := WriteSysCPU(sysCPUDir, p.hostSysCPU(), numCPUs); err != nil {
		return nil, nil, fmt.Errorf("prepare sys-cpu for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}
	if err := WriteSysNode(sysNodeDir, numCPUs); err != nil {
		return nil, nil, fmt.Errorf("prepare sys-node for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}
	if err := WriteSysBlock(sysBlockDir, blockDevs); err != nil {
		return nil, nil, fmt.Errorf("prepare sys-block for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}
	if err := WriteProcSwaps(swapsFile); err != nil {
		return nil, nil, fmt.Errorf("prepare swaps for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}
	if err := WriteProcPartitions(partitionsFile, blockDevs); err != nil {
		return nil, nil, fmt.Errorf("prepare partitions for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}

	stateDir := filepath.Join(p.runtimeRoot(), "state")
	if err := fusefs.SavePodState(stateDir, fusefs.PodState{
		PodUID:       pod.GetUid(),
		PodKey:       key,
		ContainerID:  ctr.GetId(),
		StartTimeNS:  time.Now().UnixNano(),
		CPULimit:     numCPUs,
		BlockDevices: blockDevs,
	}); err != nil {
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
				},
			},
		},
	})

	p.logf("Configured resource view hook pod=%s/%s container=%s cpus=%d blockDevs=%d singleProcessOOM=%v",
		pod.GetNamespace(), pod.GetName(), ctr.GetName(), numCPUs, len(blockDevs), singleOOM)
	return adjust, nil, nil
}

// UpdateContainer refreshes static sys-cpu and sys-node topologies in place
// when Kubernetes In-Place Pod Vertical Scaling changes a container's CPU limit.
func (p *Plugin) UpdateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container, r *api.LinuxResources) ([]*api.ContainerUpdate, error) {
	if !isEnabled(pod, ctr) {
		return nil, nil
	}
	numCPUs := cpuLimitFromLinuxResources(r)
	if numCPUs < 1 {
		numCPUs = containerCPULimit(ctr)
	}
	if numCPUs < 1 {
		return nil, nil
	}
	key := podKey(pod)
	unlock := p.lockPod(key)
	defer unlock()

	podDir := filepath.Join(p.runtimeRoot(), "pods", key)
	if _, err := os.Stat(podDir); err != nil {
		return nil, nil
	}
	if err := WriteSysCPU(filepath.Join(podDir, "sys-cpu"), p.hostSysCPU(), numCPUs); err != nil {
		return nil, fmt.Errorf("update sys-cpu for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}
	if err := WriteSysNode(filepath.Join(podDir, "sys-node"), numCPUs); err != nil {
		return nil, fmt.Errorf("update sys-node for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}

	stateDir := filepath.Join(p.runtimeRoot(), "state")
	if st, ok := p.stateStore().Lookup(pod.GetUid()); ok {
		st.CPULimit = numCPUs
		if err := fusefs.SavePodState(stateDir, st); err != nil {
			return nil, fmt.Errorf("update pod state for %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
		}
	}
	p.logf("Updated resource view after in-place resize pod=%s/%s container=%s cpus=%d",
		pod.GetNamespace(), pod.GetName(), ctr.GetName(), numCPUs)
	return nil, nil
}

// RemovePodSandbox cleans up per-Pod static sysfs views and state metadata.
func (p *Plugin) RemovePodSandbox(_ context.Context, pod *api.PodSandbox) error {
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

func isEnabled(pod *api.PodSandbox, ctr *api.Container) bool {
	return hasAnnotationTrue(pod, ctr, AnnotationEnablePrefix)
}

func isSingleProcessOOM(pod *api.PodSandbox, ctr *api.Container) bool {
	return hasAnnotationTrue(pod, ctr, AnnotationSingleProcessOOMPrefix)
}

func hasAnnotationTrue(pod *api.PodSandbox, ctr *api.Container, prefix string) bool {
	if pod == nil || ctr == nil {
		return false
	}
	ann := pod.GetAnnotations()
	if len(ann) == 0 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(ann[prefix+ctr.GetName()]), "true")
}

func podKey(pod *api.PodSandbox) string {
	raw := pod.GetUid()
	if raw == "" {
		raw = pod.GetId()
	}
	sum := sha256.Sum256([]byte(raw))
	return "p-" + hex.EncodeToString(sum[:8])
}

func containerCPULimit(ctr *api.Container) int {
	if ctr == nil || ctr.GetLinux() == nil {
		return 0
	}
	return cpuLimitFromLinuxResources(ctr.GetLinux().GetResources())
}

func cpuLimitFromLinuxResources(res *api.LinuxResources) int {
	if res == nil || res.GetCpu() == nil {
		return 0
	}
	cpu := res.GetCpu()
	var fromQuota int
	if cpu.GetQuota() != nil && cpu.GetQuota().GetValue() > 0 {
		period := uint64(100000)
		if cpu.GetPeriod() != nil && cpu.GetPeriod().GetValue() > 0 {
			period = cpu.GetPeriod().GetValue()
		}
		quota := uint64(cpu.GetQuota().GetValue())
		n := (quota-1)/period + 1
		if n > fusefs.MaxVirtualCPUs {
			n = fusefs.MaxVirtualCPUs
		}
		fromQuota = int(n)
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
	default:
		return 0
	}
}
