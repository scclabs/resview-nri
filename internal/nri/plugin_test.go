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
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

func TestFormatCPUMaskAndSysCPU(t *testing.T) {
	if got := FormatCPUMask(1); got != "00000001" {
		t.Fatalf("FormatCPUMask(1) = %q", got)
	}
	if got := FormatCPUMask(8); got != "000000ff" {
		t.Fatalf("FormatCPUMask(8) = %q", got)
	}
	if got := FormatCPUMask(33); got != "00000001,ffffffff" {
		t.Fatalf("FormatCPUMask(33) = %q", got)
	}
	if got := FormatSingleCPUMask(3, 8); got != "00000008" {
		t.Fatalf("FormatSingleCPUMask(3,8) = %q", got)
	}

	dir := t.TempDir()
	hostCPU := filepath.Join(dir, "host-cpu")
	regsDir := filepath.Join(hostCPU, "cpu0", "regs", "identification")
	if err := os.MkdirAll(regsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(regsDir, "midr_el1"), []byte("0x00000000410fd0c0\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(regsDir, "revidr_el1"), []byte("0x0000000000000000\n"), 0o444); err != nil {
		t.Fatal(err)
	}

	sysCPU := filepath.Join(dir, "sys-cpu")
	if err := WriteSysCPU(sysCPU, hostCPU, 4); err != nil {
		t.Fatalf("WriteSysCPU: %v", err)
	}
	online, err := os.ReadFile(filepath.Join(sysCPU, "online"))
	if err != nil || strings.TrimSpace(string(online)) != "0-3" {
		t.Fatalf("online = %q, err = %v", string(online), err)
	}
	if _, err := os.Stat(filepath.Join(sysCPU, "cpu3", "topology", "core_siblings_list")); err != nil {
		t.Fatalf("missing cpu3 topology: %v", err)
	}
	midr, err := os.ReadFile(filepath.Join(sysCPU, "cpu2", "regs", "identification", "midr_el1"))
	if err != nil || strings.TrimSpace(string(midr)) != "0x00000000410fd0c0" {
		t.Fatalf("ARM64 midr_el1 mismatch: %q err=%v", string(midr), err)
	}
	// Shrink in place to 2 CPUs and assert cpu2/cpu3 are pruned.
	if err := WriteSysCPU(sysCPU, hostCPU, 2); err != nil {
		t.Fatalf("WriteSysCPU shrink: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sysCPU, "cpu2")); !os.IsNotExist(err) {
		t.Fatalf("expected cpu2 pruned after shrink, err=%v", err)
	}
}

func TestWriteSysTopologyHostAndFallback(t *testing.T) {
	tmp := t.TempDir()
	hostCPU := filepath.Join(tmp, "host-cpu")
	hostNode := filepath.Join(tmp, "host-node")

	// Build a 4-CPU, 2-NUMA-node, 2-socket, 2-way SMT fake host topology:
	//   node0 (socket 0): cpu0 (core 0, sibs 0,1), cpu1 (core 0, sibs 0,1)
	//   node1 (socket 1): cpu2 (core 0, sibs 2,3), cpu3 (core 0, sibs 2,3)
	type cpuSpec struct {
		id     int
		pkg    string
		core   string
		thread string
		coreS  string
		cache3 string
		midr   string
	}
	specs := []cpuSpec{
		{id: 0, pkg: "0", core: "0", thread: "0-1", coreS: "0-1", cache3: "0-1", midr: "0x410fd0c0"},
		{id: 1, pkg: "0", core: "0", thread: "0-1", coreS: "0-1", cache3: "0-1", midr: "0x410fd0c0"},
		{id: 2, pkg: "1", core: "0", thread: "2-3", coreS: "2-3", cache3: "2-3", midr: "0x410fd0c1"},
		{id: 3, pkg: "1", core: "0", thread: "2-3", coreS: "2-3", cache3: "2-3", midr: "0x410fd0c1"},
	}
	for _, sp := range specs {
		cDir := filepath.Join(hostCPU, "cpu"+string(rune('0'+sp.id)))
		for _, sub := range []string{"topology", "cache/index3", "cpufreq", "regs/identification"} {
			if err := os.MkdirAll(filepath.Join(cDir, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		files := map[string]string{
			"topology/physical_package_id": sp.pkg + "\n",
			"topology/die_id":              "0\n",
			"topology/core_id":             sp.core + "\n",
			"topology/thread_siblings_list": sp.thread + "\n",
			"topology/core_cpus_list":      sp.thread + "\n",
			"topology/core_siblings_list":  sp.coreS + "\n",
			"topology/package_cpus_list": sp.coreS + "\n",
			"topology/die_cpus_list":     sp.coreS + "\n",
			"cache/index3/level":           "3\n",
			"cache/index3/size":            "32768K\n",
			"cache/index3/shared_cpu_list": sp.cache3 + "\n",
			"cpufreq/cpuinfo_max_freq":     "3200000\n",
			"regs/identification/midr_el1": sp.midr + "\n",
		}
		for rel, content := range files {
			if err := os.WriteFile(filepath.Join(cDir, rel), []byte(content), 0o444); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.MkdirAll(filepath.Join(hostCPU, "vulnerabilities"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(hostCPU, "vulnerabilities", "meltdown"), []byte("Not affected\n"), 0o444)

	for _, n := range []struct {
		name string
		list string
		dist string
	}{
		{name: "node0", list: "0-1\n", dist: "10 21\n"},
		{name: "node1", list: "2-3\n", dist: "21 10\n"},
	} {
		nDir := filepath.Join(hostNode, n.name)
		if err := os.MkdirAll(nDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(nDir, "cpulist"), []byte(n.list), 0o444)
		_ = os.WriteFile(filepath.Join(nDir, "distance"), []byte(n.dist), 0o444)
	}

	// Pin container strictly to host CPUs [2, 3] (on host node1 / socket 1).
	// Expect virtual CPUs 0..1 and active NUMA node1 renumbered to node0!
	sysCPU := filepath.Join(tmp, "out-cpu")
	sysNode := filepath.Join(tmp, "out-node")
	if err := WriteSysTopologyHost(sysCPU, sysNode, hostCPU, hostNode, []int{3, 2, 2}); err != nil {
		t.Fatalf("WriteSysTopologyHost: %v", err)
	}

	assertRead := func(p, want string) {
		t.Helper()
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if strings.TrimSpace(string(raw)) != want {
			t.Fatalf("%s = %q, want %q", p, strings.TrimSpace(string(raw)), want)
		}
	}

	assertRead(filepath.Join(sysCPU, "online"), "0-1")
	assertRead(filepath.Join(sysCPU, "cpu0", "topology", "physical_package_id"), "1")
	assertRead(filepath.Join(sysCPU, "cpu0", "topology", "thread_siblings_list"), "0-1")
	assertRead(filepath.Join(sysCPU, "cpu0", "topology", "thread_siblings"), "00000003")
	assertRead(filepath.Join(sysCPU, "cpu0", "cache", "index3", "shared_cpu_list"), "0-1")
	assertRead(filepath.Join(sysCPU, "cpu0", "regs", "identification", "midr_el1"), "0x410fd0c1")
	assertRead(filepath.Join(sysNode, "online"), "0")
	assertRead(filepath.Join(sysNode, "node0", "cpulist"), "0-1")
	assertRead(filepath.Join(sysNode, "node0", "cpumap"), "00000003")
	assertRead(filepath.Join(sysNode, "node0", "distance"), "10")
	if _, err := os.Stat(filepath.Join(sysNode, "node1")); !os.IsNotExist(err) {
		t.Fatalf("expected only node0 when container pinned to host node1, err=%v", err)
	}

	// Cross-NUMA pin [1, 2] -> 2 active nodes renumbered node0 (cpu 0) and node1 (cpu 1).
	if err := WriteSysTopologyHost(sysCPU, sysNode, hostCPU, hostNode, []int{1, 2}); err != nil {
		t.Fatalf("WriteSysTopologyHost cross-NUMA: %v", err)
	}
	assertRead(filepath.Join(sysCPU, "cpu0", "topology", "thread_siblings_list"), "0")
	assertRead(filepath.Join(sysCPU, "cpu1", "topology", "thread_siblings_list"), "1")
	assertRead(filepath.Join(sysNode, "online"), "0-1")
	assertRead(filepath.Join(sysNode, "node0", "cpulist"), "0")
	assertRead(filepath.Join(sysNode, "node0", "distance"), "10 21")
	assertRead(filepath.Join(sysNode, "node1", "cpulist"), "1")
	assertRead(filepath.Join(sysNode, "node1", "distance"), "21 10")

	// Fallback when cpuIDs empty or host topology unavailable.
	fbCPU := filepath.Join(tmp, "fb-cpu")
	fbNode := filepath.Join(tmp, "fb-node")
	if err := WriteSysTopologyHost(fbCPU, fbNode, filepath.Join(tmp, "missing"), filepath.Join(tmp, "missing"), []int{0, 1, 2}); err != nil {
		t.Fatalf("WriteSysTopologyHost fallback: %v", err)
	}
	assertRead(filepath.Join(fbCPU, "online"), "0-2")
	assertRead(filepath.Join(fbNode, "node0", "cpulist"), "0-2")

	emptyCPU := filepath.Join(tmp, "empty-cpu")
	emptyNode := filepath.Join(tmp, "empty-node")
	if err := WriteSysTopologyHost(emptyCPU, emptyNode, hostCPU, hostNode, nil); err != nil {
		t.Fatalf("WriteSysTopologyHost empty: %v", err)
	}
	assertRead(filepath.Join(emptyCPU, "online"), "0")
	assertRead(filepath.Join(emptyNode, "node0", "cpulist"), "0")
}

func TestWriteSysCPUHostToVirtualReset(t *testing.T) {
	tmp := t.TempDir()
	hostCPU := filepath.Join(tmp, "host-cpu")
	hostNode := filepath.Join(tmp, "host-node")

	// cpu0: virtual template source; cpu5: socket 0 core_id=5; cpu6: socket 0 die_id=1 core_id=0.
	for _, sp := range []struct {
		name string
		die  string
		core string
		list string
	}{
		{name: "cpu0", die: "0", core: "0", list: "0"},
		{name: "cpu5", die: "0", core: "5", list: "5"},
		{name: "cpu6", die: "1", core: "0", list: "6"},
	} {
		topo := filepath.Join(hostCPU, sp.name, "topology")
		if err := os.MkdirAll(topo, 0o755); err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{
			"physical_package_id":  "0\n",
			"die_id":               sp.die + "\n",
			"core_id":              sp.core + "\n",
			"thread_siblings_list": sp.list + "\n",
			"core_cpus_list":       sp.list + "\n",
			"core_siblings_list":   sp.list + "\n",
			"package_cpus_list":    sp.list + "\n",
			"die_cpus_list":        sp.list + "\n",
		} {
			if err := os.WriteFile(filepath.Join(topo, k), []byte(v), 0o444); err != nil {
				t.Fatal(err)
			}
		}
	}

	assertTopo := func(dir, file, want string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, "cpu0", "topology", file))
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		if strings.TrimSpace(string(raw)) != want {
			t.Fatalf("%s = %q, want %q", file, strings.TrimSpace(string(raw)), want)
		}
	}

	// Single-CPU socket 0 core_id=5 in host mode, then switch back to virtual mode.
	sysCPU := filepath.Join(tmp, "sys-cpu")
	sysNode := filepath.Join(tmp, "sys-node")
	if err := WriteSysTopologyHost(sysCPU, sysNode, hostCPU, hostNode, []int{5}); err != nil {
		t.Fatalf("WriteSysTopologyHost(cpu5): %v", err)
	}
	assertTopo(sysCPU, "physical_package_id", "0")
	assertTopo(sysCPU, "core_id", "5")
	assertTopo(sysCPU, "thread_siblings_list", "0")

	if err := WriteSysCPU(sysCPU, hostCPU, 1); err != nil {
		t.Fatalf("WriteSysCPU reset from core_id=5: %v", err)
	}
	assertTopo(sysCPU, "core_id", "0")
	assertTopo(sysCPU, "die_id", "0")

	// Single-CPU socket 0 die_id=1 core_id=0 in host mode, then switch back to virtual mode.
	if err := WriteSysTopologyHost(sysCPU, sysNode, hostCPU, hostNode, []int{6}); err != nil {
		t.Fatalf("WriteSysTopologyHost(cpu6): %v", err)
	}
	assertTopo(sysCPU, "die_id", "1")
	assertTopo(sysCPU, "core_id", "0")

	if err := WriteSysCPU(sysCPU, hostCPU, 1); err != nil {
		t.Fatalf("WriteSysCPU reset from die_id=1: %v", err)
	}
	assertTopo(sysCPU, "die_id", "0")
	assertTopo(sysCPU, "core_id", "0")
}

func TestPluginCreateUpdateAndRemove(t *testing.T) {
	root := t.TempDir()
	metrics := &PluginMetrics{}
	p := &Plugin{
		RuntimeRoot: root,
		HostSysCPU:  filepath.Join(root, "none"),
		HostSysNode: filepath.Join(root, "none-node"),
		Metrics:     metrics,
	}

	pod := &api.PodSandbox{
		Id:        "sandbox-1",
		Uid:       "12345678-1234-1234-1234-123456789abc",
		Name:      "devbox",
		Namespace: "default",
		Annotations: map[string]string{
			AnnotationEnablePrefix + "devbox":           "true",
			AnnotationSingleProcessOOMPrefix + "devbox": "true",
		},
	}
	ctr := &api.Container{
		Id:   "ctr-1",
		Name: "devbox",
		Linux: &api.LinuxContainer{
			Resources: &api.LinuxResources{
				Cpu: &api.LinuxCPU{
					Quota:  api.Int64(800000),
					Period: api.UInt64(100000),
				},
			},
		},
	}

	// Verify Configure subscribes to RemoveContainer too.
	mask, err := p.Configure(context.Background(), "", "", "")
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	wantMask, _ := api.ParseEventMask("CreateContainer,UpdateContainer,RemoveContainer,RemovePodSandbox")
	if mask != wantMask {
		t.Fatalf("Configure mask = %v, want %v", mask, wantMask)
	}

	// Unmatched container is bypassed cleanly.
	adjSkip, _, err := p.CreateContainer(context.Background(), pod, &api.Container{Name: "other"})
	if err != nil || adjSkip != nil {
		t.Fatalf("expected nil adjustment for non-opted container, got (%v, %v)", adjSkip, err)
	}

	adj, _, err := p.CreateContainer(context.Background(), pod, ctr)
	if err != nil || adj == nil {
		t.Fatalf("CreateContainer failed: adj=%v err=%v", adj, err)
	}
	if adj.Hooks == nil || len(adj.Hooks.CreateContainer) != 1 {
		t.Fatalf("expected 1 OCI CreateContainer hook, got %+v", adj.Hooks)
	}
	if got := adj.GetLinux().GetResources().GetUnified()["memory.oom.group"]; got != "0" {
		t.Fatalf("expected memory.oom.group=0 when single-process-oom is enabled, got %q", got)
	}
	cKey := containerKey(ctr)
	hook := adj.Hooks.CreateContainer[0]
	if !strings.HasSuffix(hook.Path, "resview-nri") || len(hook.Args) < 5 || hook.Args[1] != "--oci-hook" ||
		!slices.Contains(hook.Args, "--pod-key="+podKey(pod)) ||
		!slices.Contains(hook.Args, "--container-key="+cKey) {
		t.Fatalf("unexpected OCI hook: %+v", hook)
	}

	// Verify per-container view dir + hook.json + state file persisted.
	viewDir := filepath.Join(root, "pods", podKey(pod), cKey)
	if _, err := os.Stat(filepath.Join(viewDir, "hook.json")); err != nil {
		t.Fatalf("missing hook.json: %v", err)
	}
	store := fusefs.NewStateStore(filepath.Join(root, "state"))
	st, ok := store.Lookup(pod.Uid)
	if !ok || st.CPULimit != 8 || st.Containers["ctr-1"].CPULimit != 8 || st.Containers["ctr-1"].ContainerKey != cKey {
		t.Fatalf("persisted state mismatch: %+v, ok=%v", st, ok)
	}

	// In-place resize update.
	if _, err := p.UpdateContainer(context.Background(), pod, ctr, &api.LinuxResources{
		Cpu: &api.LinuxCPU{Quota: api.Int64(400000), Period: api.UInt64(100000)},
	}); err != nil {
		t.Fatalf("UpdateContainer: %v", err)
	}
	online, err := os.ReadFile(filepath.Join(viewDir, "sys-cpu", "online"))
	if err != nil || strings.TrimSpace(string(online)) != "0-3" {
		t.Fatalf("expected updated online 0-3, got %q err=%v", string(online), err)
	}

	// CPU limit removal (Quota=-1) updates static view & state to host CPU count.
	if _, err := p.UpdateContainer(context.Background(), pod, ctr, &api.LinuxResources{
		Cpu: &api.LinuxCPU{Quota: api.Int64(-1), Period: api.UInt64(100000)},
	}); err != nil {
		t.Fatalf("UpdateContainer remove limit: %v", err)
	}
	wantHostCPUs := min(runtime.NumCPU(), fusefs.MaxVirtualCPUs)
	online, err = os.ReadFile(filepath.Join(viewDir, "sys-cpu", "online"))
	if err != nil || strings.TrimSpace(string(online)) != FormatCPURange(wantHostCPUs) {
		t.Fatalf("expected host CPU range %q after limit removal, got %q err=%v", FormatCPURange(wantHostCPUs), string(online), err)
	}
	if cs, ok := store.LookupContainer(pod.Uid, "ctr-1"); !ok || cs.CPULimit != wantHostCPUs {
		t.Fatalf("expected updated ContainerState CPULimit=%d, got %+v ok=%v", wantHostCPUs, cs, ok)
	}

	// RemovePodSandbox cleans up directories and state.
	if err := p.RemovePodSandbox(context.Background(), pod); err != nil {
		t.Fatalf("RemovePodSandbox: %v", err)
	}
	if _, ok := store.Lookup(pod.Uid); ok {
		t.Fatalf("expected state deleted after RemovePodSandbox")
	}
	if metrics.CreateContainer.Load() != 2 || metrics.UpdateContainer.Load() != 2 || metrics.RemovePod.Load() != 1 || metrics.Errors.Load() != 0 {
		t.Fatalf("unexpected PluginMetrics: create=%d update=%d removePod=%d errs=%d",
			metrics.CreateContainer.Load(), metrics.UpdateContainer.Load(), metrics.RemovePod.Load(), metrics.Errors.Load())
	}
}

func TestPluginMultiContainerIsolationAndRemoveContainer(t *testing.T) {
	root := t.TempDir()
	metrics := &PluginMetrics{}
	p := &Plugin{
		RuntimeRoot: root,
		HostSysCPU:  filepath.Join(root, "none"),
		HostSysNode: filepath.Join(root, "none-node"),
		Metrics:     metrics,
	}

	pod := &api.PodSandbox{
		Id:        "sandbox-mc",
		Uid:       "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		Name:      "multi",
		Namespace: "default",
		Annotations: map[string]string{
			AnnotationEnable:                           "true",
			AnnotationScopePrefix + "app":              "container",
			AnnotationScopePrefix + "sidecar":          "pod",
			AnnotationCPUOverridePrefix + "app":        "5",
			AnnotationMemOverridePrefix + "app":        "2Gi",
			AnnotationCPURoundingPrefix + "sidecar":    "floor",
			AnnotationModulesPrefix + "sidecar":        "-loadavg,-swaps",
		},
	}
	ctrApp := &api.Container{
		Id:   "cid-app",
		Name: "app",
		Linux: &api.LinuxContainer{
			Resources: &api.LinuxResources{
				Cpu: &api.LinuxCPU{Quota: api.Int64(200000), Period: api.UInt64(100000)},
			},
		},
	}
	ctrSidecar := &api.Container{
		Id:   "cid-sidecar",
		Name: "sidecar",
		Linux: &api.LinuxContainer{
			Resources: &api.LinuxResources{
				Cpu: &api.LinuxCPU{Quota: api.Int64(250000), Period: api.UInt64(100000)},
			},
		},
	}

	if _, _, err := p.CreateContainer(context.Background(), pod, ctrApp); err != nil {
		t.Fatalf("CreateContainer app: %v", err)
	}
	if _, _, err := p.CreateContainer(context.Background(), pod, ctrSidecar); err != nil {
		t.Fatalf("CreateContainer sidecar: %v", err)
	}

	appView := filepath.Join(root, "pods", podKey(pod), containerKey(ctrApp))
	sideView := filepath.Join(root, "pods", podKey(pod), containerKey(ctrSidecar))

	appOnline, _ := os.ReadFile(filepath.Join(appView, "sys-cpu", "online"))
	sideOnline, _ := os.ReadFile(filepath.Join(sideView, "sys-cpu", "online"))
	if strings.TrimSpace(string(appOnline)) != "0-4" {
		t.Fatalf("app sys-cpu online = %q, want 0-4 (cpu-override=5)", string(appOnline))
	}
	if strings.TrimSpace(string(sideOnline)) != "0-1" {
		t.Fatalf("sidecar sys-cpu online = %q, want 0-1 (floor rounding 250m->2)", string(sideOnline))
	}

	store := fusefs.NewStateStore(filepath.Join(root, "state"))
	csApp, ok1 := store.LookupContainer(pod.Uid, "cid-app")
	csSide, ok2 := store.LookupContainer(pod.Uid, "cid-sidecar")
	if !ok1 || csApp.Scope != fusefs.ViewScopeContainer || csApp.CPUOverride != 5 || csApp.MemOverrideBytes != 2<<30 {
		t.Fatalf("unexpected app ContainerState: %+v ok=%v", csApp, ok1)
	}
	if !ok2 || csSide.Scope != fusefs.ViewScopePod || csSide.CPULimit != 2 || csSide.CPURounding != fusefs.CPURoundingFloor {
		t.Fatalf("unexpected sidecar ContainerState: %+v ok=%v", csSide, ok2)
	}

	// Updating sidecar must not modify app's sys-cpu or ContainerState.
	if _, err := p.UpdateContainer(context.Background(), pod, ctrSidecar, &api.LinuxResources{
		Cpu: &api.LinuxCPU{Quota: api.Int64(390000), Period: api.UInt64(100000)},
	}); err != nil {
		t.Fatalf("UpdateContainer sidecar: %v", err)
	}
	sideOnline, _ = os.ReadFile(filepath.Join(sideView, "sys-cpu", "online"))
	appOnline, _ = os.ReadFile(filepath.Join(appView, "sys-cpu", "online"))
	if strings.TrimSpace(string(sideOnline)) != "0-2" || strings.TrimSpace(string(appOnline)) != "0-4" {
		t.Fatalf("isolation failure after update: app=%q side=%q", string(appOnline), string(sideOnline))
	}

	// CPUOverride prevents CPU limit removal from clobbering app's override.
	if _, err := p.UpdateContainer(context.Background(), pod, ctrApp, &api.LinuxResources{
		Cpu: &api.LinuxCPU{Quota: api.Int64(-1), Period: api.UInt64(100000)},
	}); err != nil {
		t.Fatalf("UpdateContainer app limit removal: %v", err)
	}
	appOnline, _ = os.ReadFile(filepath.Join(appView, "sys-cpu", "online"))
	if strings.TrimSpace(string(appOnline)) != "0-4" {
		t.Fatalf("expected CPUOverride=5 preserved on limit removal, got %q", string(appOnline))
	}

	// RemoveContainer on app removes only app's view dir and state, preserving sidecar and promoting fallback.
	if err := p.RemoveContainer(context.Background(), pod, ctrApp); err != nil {
		t.Fatalf("RemoveContainer app: %v", err)
	}
	if _, err := os.Stat(appView); !os.IsNotExist(err) {
		t.Fatalf("expected app view dir removed, err=%v", err)
	}
	if _, err := os.Stat(sideView); err != nil {
		t.Fatalf("expected sidecar view dir preserved, err=%v", err)
	}
	st, ok := store.Lookup(pod.Uid)
	if !ok || len(st.Containers) != 1 || st.Containers["cid-sidecar"].CPULimit != 3 || st.ContainerID != "cid-sidecar" {
		t.Fatalf("expected sidecar preserved & promoted after RemoveContainer(app): %+v ok=%v", st, ok)
	}
	if metrics.RemoveContainer.Load() != 1 {
		t.Fatalf("expected RemoveContainer metric 1, got %d", metrics.RemoveContainer.Load())
	}
}

func TestPluginSynchronize(t *testing.T) {
	root := t.TempDir()
	p := &Plugin{RuntimeRoot: root, HostSysCPU: filepath.Join(root, "none")}

	livePod := &api.PodSandbox{
		Id:          "sb-live",
		Uid:         "11111111-1111-1111-1111-111111111111",
		Name:        "live",
		Namespace:   "default",
		Annotations: map[string]string{AnnotationEnable: "true"},
	}
	deadPod := &api.PodSandbox{
		Id:          "sb-dead",
		Uid:         "22222222-2222-2222-2222-222222222222",
		Name:        "dead",
		Namespace:   "default",
		Annotations: map[string]string{AnnotationEnable: "true"},
	}
	liveCtr := &api.Container{Id: "cid-live", Name: "app", PodSandboxId: "sb-live"}
	staleCtr := &api.Container{Id: "cid-stale", Name: "old", PodSandboxId: "sb-live"}
	deadPodCtr := &api.Container{Id: "cid-dead", Name: "app", PodSandboxId: "sb-dead"}

	for _, pair := range []struct {
		pod *api.PodSandbox
		ctr *api.Container
	}{
		{livePod, liveCtr},
		{livePod, staleCtr},
		{deadPod, deadPodCtr},
	} {
		if _, _, err := p.CreateContainer(context.Background(), pair.pod, pair.ctr); err != nil {
			t.Fatalf("CreateContainer: %v", err)
		}
	}

	if _, err := p.Synchronize(context.Background(), []*api.PodSandbox{livePod}, []*api.Container{liveCtr}); err != nil {
		t.Fatalf("Synchronize: %v", err)
	}

	if _, err := os.Stat(filepath.Join(root, "pods", podKey(deadPod))); !os.IsNotExist(err) {
		t.Fatalf("expected dead pod dir removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "state", deadPod.Uid+".json")); !os.IsNotExist(err) {
		t.Fatalf("expected dead pod state removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "pods", podKey(livePod), containerKey(staleCtr))); !os.IsNotExist(err) {
		t.Fatalf("expected stale ctr subdir removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "pods", podKey(livePod), containerKey(liveCtr))); err != nil {
		t.Fatalf("expected live ctr subdir kept, err=%v", err)
	}
	store := fusefs.NewStateStore(filepath.Join(root, "state"))
	st, ok := store.Lookup(livePod.Uid)
	if !ok || len(st.Containers) != 1 || st.Containers["cid-live"].ContainerID != "cid-live" {
		t.Fatalf("expected live PodState reconciled to only cid-live, got %+v ok=%v", st, ok)
	}
}

func TestPluginPolicyPrecedence(t *testing.T) {
	p := &Plugin{
		Policy: PolicyConfig{
			DefaultEnabled:    true,
			IncludeNamespaces: []string{"workloads", "devbox"},
			ExcludeNamespaces: []string{"kube-system", "devbox-ignored"},
			PodLabelSelector:  map[string]string{"app": "devbox", "tier": "compute"},
		},
	}

	ctr := &api.Container{Name: "main"}
	matchingPod := &api.PodSandbox{
		Namespace: "workloads",
		Labels:    map[string]string{"app": "devbox", "tier": "compute", "extra": "ok"},
	}
	if !p.isEnabled(matchingPod, ctr) {
		t.Fatalf("expected policy match to enable container")
	}

	// Namespace allowlist miss.
	if p.isEnabled(&api.PodSandbox{Namespace: "other", Labels: matchingPod.Labels}, ctr) {
		t.Fatalf("expected namespace not in IncludeNamespaces to be disabled")
	}
	// Label selector miss.
	if p.isEnabled(&api.PodSandbox{Namespace: "workloads", Labels: map[string]string{"app": "devbox"}}, ctr) {
		t.Fatalf("expected missing label key to be disabled")
	}
	// Pod enable="false" overrides Policy.DefaultEnabled.
	podOptOut := &api.PodSandbox{
		Namespace:   "workloads",
		Labels:      matchingPod.Labels,
		Annotations: map[string]string{AnnotationEnable: "false"},
	}
	if p.isEnabled(podOptOut, ctr) {
		t.Fatalf("expected Pod enable=false to override DefaultEnabled")
	}
	// Container enable.<ctr>="true" overrides Pod enable="false".
	podCtrOptIn := &api.PodSandbox{
		Namespace: "workloads",
		Labels:    matchingPod.Labels,
		Annotations: map[string]string{
			AnnotationEnable:                "false",
			AnnotationEnablePrefix + "main": "true",
		},
	}
	if !p.isEnabled(podCtrOptIn, ctr) {
		t.Fatalf("expected enable.<ctr>=true to override Pod enable=false")
	}
	// Container enable.<ctr>="false" overrides Pod enable="true" and policy.
	podCtrOptOut := &api.PodSandbox{
		Namespace: "workloads",
		Labels:    matchingPod.Labels,
		Annotations: map[string]string{
			AnnotationEnable:                "true",
			AnnotationEnablePrefix + "main": "false",
		},
	}
	if p.isEnabled(podCtrOptOut, ctr) {
		t.Fatalf("expected enable.<ctr>=false to override Pod enable=true")
	}
}

func TestPluginModulesResolution(t *testing.T) {
	p := &Plugin{
		Policy: PolicyConfig{
			DisableLoadAvg:  true,
			DisabledModules: []string{"swaps"},
		},
	}
	ctr := &api.Container{Name: "app"}

	// Global disables applied when no modules annotation is present.
	modsDefault := p.resolveModules(&api.PodSandbox{}, ctr)
	if modsDefault["loadavg"] || modsDefault["swaps"] || !modsDefault["meminfo"] || !modsDefault["sys-cpu"] {
		t.Fatalf("unexpected default modules with global disables: %+v", modsDefault)
	}

	// Toggle mode (-mod/+mod): toggles from policy defaults.
	podToggle := &api.PodSandbox{
		Annotations: map[string]string{
			AnnotationModules:                "-pressure",
			AnnotationModulesPrefix + "app": "+swaps,-partitions",
		},
	}
	modsToggle := p.resolveModules(podToggle, ctr)
	if !modsToggle["swaps"] || modsToggle["partitions"] || modsToggle["loadavg"] || !modsToggle["pressure"] {
		t.Fatalf("unexpected toggle modules (container should override pod): %+v", modsToggle)
	}

	// Explicit allowlist mode.
	podAllow := &api.PodSandbox{
		Annotations: map[string]string{
			AnnotationModules: "meminfo, cpuinfo, sys-cpu",
		},
	}
	modsAllow := p.resolveModules(podAllow, ctr)
	for _, m := range allModules {
		want := m == "meminfo" || m == "cpuinfo" || m == "sys-cpu"
		if modsAllow[m] != want {
			t.Fatalf("allowlist module %s = %v, want %v", m, modsAllow[m], want)
		}
	}
}

func TestParseMemoryQuantity(t *testing.T) {
	valid := []struct {
		in   string
		want int64
	}{
		{"1024", 1024},
		{" 4Ki ", 4 * 1024},
		{"512Mi", 512 * 1024 * 1024},
		{"4Gi", 4 * 1024 * 1024 * 1024},
		{"2Ti", 2 * 1024 * 1024 * 1024 * 1024},
		{"10K", 10_000},
		{"250M", 250_000_000},
		{"8G", 8_000_000_000},
		{"1T", 1_000_000_000_000},
	}
	for _, tc := range valid {
		got, ok := ParseMemoryQuantity(tc.in)
		if !ok || got != tc.want {
			t.Fatalf("ParseMemoryQuantity(%q) = (%d, %v), want (%d, true)", tc.in, got, ok, tc.want)
		}
	}

	invalid := []string{
		"",
		"0",
		"0Gi",
		"-4Gi",
		"+4Gi",
		"4GiB",
		"100m",
		"abc",
		"9000000Ti",
		"9223372036854775808",
	}
	for _, in := range invalid {
		if got, ok := ParseMemoryQuantity(in); ok {
			t.Fatalf("ParseMemoryQuantity(%q) = (%d, true), want false", in, got)
		}
	}
}

func TestCPURoundingAndFallbackRequests(t *testing.T) {
	resFrac := &api.LinuxResources{
		Cpu: &api.LinuxCPU{
			Quota:  api.Int64(250000),
			Period: api.UInt64(100000),
		},
	}
	if got := cpuLimitFromLinuxResourcesOpts(resFrac, fusefs.CPURoundingCeil, false); got != 3 {
		t.Fatalf("ceil 2.5 = %d, want 3", got)
	}
	if got := cpuLimitFromLinuxResourcesOpts(resFrac, fusefs.CPURoundingRound, false); got != 3 {
		t.Fatalf("round 2.5 = %d, want 3", got)
	}
	if got := cpuLimitFromLinuxResourcesOpts(resFrac, fusefs.CPURoundingFloor, false); got != 2 {
		t.Fatalf("floor 2.5 = %d, want 2", got)
	}

	resHalf := &api.LinuxResources{
		Cpu: &api.LinuxCPU{
			Quota:  api.Int64(140000),
			Period: api.UInt64(100000),
		},
	}
	if got := cpuLimitFromLinuxResourcesOpts(resHalf, fusefs.CPURoundingRound, false); got != 1 {
		t.Fatalf("round 1.4 = %d, want 1", got)
	}
	if got := cpuLimitFromLinuxResourcesOpts(resHalf, fusefs.CPURoundingCeil, false); got != 2 {
		t.Fatalf("ceil 1.4 = %d, want 2", got)
	}

	// Shares fallback when neither quota nor cpuset is set.
	resShares := &api.LinuxResources{
		Cpu: &api.LinuxCPU{
			Shares: api.UInt64(1536), // 1.5 CPU
		},
	}
	if got := cpuLimitFromLinuxResourcesOpts(resShares, fusefs.CPURoundingCeil, false); got != 0 {
		t.Fatalf("shares without fallback = %d, want 0", got)
	}
	if got := cpuLimitFromLinuxResourcesOpts(resShares, fusefs.CPURoundingFloor, true); got != 1 {
		t.Fatalf("shares 1536 floor = %d, want 1", got)
	}
	if got := cpuLimitFromLinuxResourcesOpts(resShares, fusefs.CPURoundingRound, true); got != 2 {
		t.Fatalf("shares 1536 round = %d, want 2", got)
	}
	if got := cpuLimitFromLinuxResourcesOpts(resShares, fusefs.CPURoundingCeil, true); got != 2 {
		t.Fatalf("shares 1536 ceil = %d, want 2", got)
	}

	// Quota + cpuset uses the stricter of the two.
	resBoth := &api.LinuxResources{
		Cpu: &api.LinuxCPU{
			Quota:  api.Int64(400000),
			Period: api.UInt64(100000),
			Cpus:   "0-1",
		},
	}
	if got := cpuLimitFromLinuxResourcesOpts(resBoth, fusefs.CPURoundingCeil, true); got != 2 {
		t.Fatalf("quota 4 + cpuset 2 = %d, want 2", got)
	}
}

func TestHookManifestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hook.json")
	in := HookManifest{Modules: map[string]bool{"meminfo": true, "loadavg": false}}
	if err := WriteHookManifest(path, in); err != nil {
		t.Fatalf("WriteHookManifest: %v", err)
	}
	out, ok := ReadHookManifest(path)
	if !ok || !out.Modules["meminfo"] || out.Modules["loadavg"] {
		t.Fatalf("ReadHookManifest mismatch: (%+v, %v)", out, ok)
	}
	sym := filepath.Join(dir, "sym.json")
	if err := os.Symlink(path, sym); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadHookManifest(sym); ok {
		t.Fatalf("expected ReadHookManifest to reject symlink")
	}
}
