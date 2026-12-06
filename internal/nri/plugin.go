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
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

const (
	// AnnotationEnablePrefix is the Pod annotation prefix that opts a container
	// into per-Pod resource-view virtualization:
	//   resview.nri.scclabs.dev/enable.<container>: "true"
	AnnotationEnablePrefix = "resview.nri.scclabs.dev/enable."

	// DefaultHostOptDir is where the static binary is installed for detached FUSE.
	DefaultHostOptDir = "/opt/resview-nri"
	// DefaultRuntimeRoot holds the shared FUSE mount, per-Pod static sysfs views, and Pod state JSONs.
	DefaultRuntimeRoot = "/run/resview-nri"
)

// Plugin implements the containerd NRI callbacks for 05-resview-nri.
type Plugin struct {
	RuntimeRoot string
	HostSysCPU  string
	Logf        func(string, ...any)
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
			if !liveKeys[e.Name()] {
				_ = os.RemoveAll(filepath.Join(podsDir, e.Name()))
			}
		}
	}
	stateDir := filepath.Join(p.runtimeRoot(), "state")
	if entries, err := os.ReadDir(stateDir); err == nil {
		for _, e := range entries {
			uid := strings.TrimSuffix(e.Name(), ".json")
			if uid != e.Name() && !liveUIDs[uid] {
				_ = os.Remove(filepath.Join(stateDir, e.Name()))
			}
		}
	}
	return nil, nil
}

// CreateContainer intercepts opted-in containers, prepares per-Pod static
// sysfs/proc views and block-device mappings, and appends read-only bind mounts
// for /proc/{meminfo,cpuinfo,stat,uptime,swaps,diskstats,partitions} and
// /sys/{devices/system/cpu,devices/system/node,block}.
func (p *Plugin) CreateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	if !isEnabled(pod, ctr) {
		return nil, nil, nil
	}

	numCPUs := containerCPULimit(ctr)
	if numCPUs < 1 {
		numCPUs = runtime.NumCPU()
	}

	key := podKey(pod)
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

	fuseDir := filepath.Join(p.runtimeRoot(), "fuse")
	adjust := &api.ContainerAdjustment{}
	roBind := func(src, dst string) {
		adjust.AddMount(&api.Mount{
			Destination: dst,
			Type:        "bind",
			Source:      src,
			Options:     []string{"bind", "ro", "nosuid", "nodev", "noexec"},
		})
	}

	// Dynamic Cgroup v2 FUSE virtual files (5 read-only single files).
	roBind(filepath.Join(fuseDir, "meminfo"), "/proc/meminfo")
	roBind(filepath.Join(fuseDir, "cpuinfo"), "/proc/cpuinfo")
	roBind(filepath.Join(fuseDir, "stat"), "/proc/stat")
	roBind(filepath.Join(fuseDir, "uptime"), "/proc/uptime")
	roBind(filepath.Join(fuseDir, "diskstats"), "/proc/diskstats")

	// Static per-Pod views (zero FUSE overhead, immune to daemon restarts).
	roBind(swapsFile, "/proc/swaps")
	roBind(partitionsFile, "/proc/partitions")
	roBind(sysCPUDir, "/sys/devices/system/cpu")
	roBind(sysNodeDir, "/sys/devices/system/node")
	roBind(sysBlockDir, "/sys/block")

	p.logf("Configured resource view pod=%s/%s container=%s cpus=%d blockDevs=%d",
		pod.GetNamespace(), pod.GetName(), ctr.GetName(), numCPUs, len(blockDevs))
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
	podDir := filepath.Join(p.runtimeRoot(), "pods", key)
	if _, err := os.Stat(podDir); err != nil {
		return nil, nil
	}
	_ = WriteSysCPU(filepath.Join(podDir, "sys-cpu"), p.hostSysCPU(), numCPUs)
	_ = WriteSysNode(filepath.Join(podDir, "sys-node"), numCPUs)

	stateDir := filepath.Join(p.runtimeRoot(), "state")
	store := fusefs.NewStateStore(stateDir)
	if st, ok := store.Lookup(pod.GetUid()); ok {
		st.CPULimit = numCPUs
		_ = fusefs.SavePodState(stateDir, st)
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
	_ = os.RemoveAll(filepath.Join(p.runtimeRoot(), "pods", podKey(pod)))
	fusefs.DeletePodState(filepath.Join(p.runtimeRoot(), "state"), pod.GetUid())
	return nil
}

func isEnabled(pod *api.PodSandbox, ctr *api.Container) bool {
	if pod == nil || ctr == nil {
		return false
	}
	ann := pod.GetAnnotations()
	if len(ann) == 0 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(ann[AnnotationEnablePrefix+ctr.GetName()]), "true")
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
		period := int64(100000)
		if cpu.GetPeriod() != nil && cpu.GetPeriod().GetValue() > 0 {
			period = int64(cpu.GetPeriod().GetValue())
		}
		quota := cpu.GetQuota().GetValue()
		fromQuota = int((quota + period - 1) / period)
		if fromQuota < 1 {
			fromQuota = 1
		}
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
