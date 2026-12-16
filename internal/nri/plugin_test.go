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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

const (
	testPodUID  = "12345678-1234-1234-1234-123456789abc"
	testPodUID2 = "abcdef01-1234-1234-1234-123456789abc"
)

func newTestPlugin(t testing.TB) (*Plugin, *fusefs.SlabReader) {
	t.Helper()
	root := t.TempDir()
	p := &Plugin{
		RuntimeRoot: root,
		HookPath:    "/opt/resview-nri/bin/resview-nri",
		Policy:      PolicyConfig{DefaultScope: fusefs.ViewScopeContainer},
		HostCPUs:    16,
		Metrics:     &PluginMetrics{},
	}
	if _, err := p.slab(); err != nil {
		t.Fatal(err)
	}
	r := fusefs.NewSlabReader(filepath.Join(root, fusefs.SlabFileName))
	t.Cleanup(func() { r.Close(); p.Slab.Close() })
	return p, r
}

func enabledPod(uid string, ann map[string]string) *api.PodSandbox {
	a := map[string]string{AnnotationEnable: "true"}
	for k, v := range ann {
		a[k] = v
	}
	return &api.PodSandbox{Id: "sb-" + uid[:8], Uid: uid, Name: "pod", Namespace: "default", Annotations: a}
}

func cpuCtr(id, name string, quota int64, cpus string) *api.Container {
	return &api.Container{
		Id: id, Name: name, PodSandboxId: "sb",
		Linux: &api.LinuxContainer{Resources: &api.LinuxResources{Cpu: &api.LinuxCPU{
			Quota: api.Int64(quota), Period: api.UInt64(100000), Cpus: cpus,
		}}},
	}
}

func hookArgs(t *testing.T, adj *api.ContainerAdjustment) []string {
	t.Helper()
	if adj == nil || adj.GetHooks() == nil || len(adj.GetHooks().GetCreateContainer()) != 1 {
		t.Fatalf("expected exactly one CreateContainer hook, got %+v", adj)
	}
	return adj.GetHooks().GetCreateContainer()[0].GetArgs()
}

func TestPluginCreateUpdateAndRemove(t *testing.T) {
	p, r := newTestPlugin(t)
	ctx := context.Background()
	pod := enabledPod(testPodUID, map[string]string{
		AnnotationMemOverride:                "6Gi",
		AnnotationModulesPrefix + "app":      "-loadavg",
		AnnotationTopologyModePrefix + "app": "host",
	})
	ctr := cpuCtr("ctr-app", "app", 250000, "2-5")

	adj, _, err := p.CreateContainer(ctx, pod, ctr)
	if err != nil {
		t.Fatal(err)
	}
	args := hookArgs(t, adj)
	wantMods := (fusefs.ModAll &^ fusefs.ModLoadAvg).Hex()
	want := []string{p.HookPath, "--oci-hook", "--runtime-root=" + p.RuntimeRoot, "--container-key=" + fusefs.ContainerKey("ctr-app"), "--modules=" + wantMods}
	if !slices.Equal(args, want) {
		t.Fatalf("hook args = %v, want %v", args, want)
	}
	sr, ok := r.LookupContainer("ctr-app")
	if !ok {
		t.Fatal("container not registered")
	}
	rec := sr.Rec
	if rec.PodUID != testPodUID || rec.CPULimit != 3 || rec.MemOverrideBytes != 6<<30 ||
		rec.TopologyMode != fusefs.TopologyHost || !slices.Equal(rec.CPUSet, []int{2, 3, 4}) ||
		rec.Modules.Has(fusefs.ModLoadAvg) || rec.Scope != fusefs.ViewScopeContainer || rec.StartTimeNS == 0 || rec.DiskPrefix != "vd" {
		t.Fatalf("unexpected record: %+v", rec)
	}
	gen, slot := sr.Gen, sr.Slot

	// In-place resize keeps the slot and generation (mounted FUSE node IDs stay valid).
	upd := &api.LinuxResources{Cpu: &api.LinuxCPU{Quota: api.Int64(100000), Period: api.UInt64(100000), Cpus: "2"}}
	if _, err := p.UpdateContainer(ctx, pod, ctr, upd); err != nil {
		t.Fatal(err)
	}
	sr2, _ := r.LookupContainer("ctr-app")
	if sr2.Slot != slot || sr2.Gen != gen || sr2.Rec.CPULimit != 1 || !slices.Equal(sr2.Rec.CPUSet, []int{2}) || sr2.Rec.StartTimeNS != rec.StartTimeNS {
		t.Fatalf("after update: %+v", sr2)
	}

	// Memory-only resize (CRI sends an empty LinuxCPU struct) must preserve the
	// existing slab CPULimit and CPUSet rather than wiping them.
	if _, err := p.UpdateContainer(ctx, pod, ctr, &api.LinuxResources{
		Memory: &api.LinuxMemory{Limit: api.Int64(8 << 30)},
		Cpu:    &api.LinuxCPU{},
	}); err != nil {
		t.Fatal(err)
	}
	if srMem, _ := r.LookupContainer("ctr-app"); srMem.Rec.CPULimit != 1 || !slices.Equal(srMem.Rec.CPUSet, []int{2}) {
		t.Fatalf("memory-only resize clobbered CPU record: %+v", srMem.Rec)
	}

	// Partial CPU update (Quota only, omitting Period and Cpus) merges Period
	// and Cpus from ctr.Linux.Resources.Cpu.
	if _, err := p.UpdateContainer(ctx, pod, ctr, &api.LinuxResources{
		Cpu: &api.LinuxCPU{Quota: api.Int64(400000)},
	}); err != nil {
		t.Fatal(err)
	}
	if srPart, _ := r.LookupContainer("ctr-app"); srPart.Rec.CPULimit != 4 || !slices.Equal(srPart.Rec.CPUSet, []int{2, 3, 4, 5}) {
		t.Fatalf("partial CPU update failed to merge ctr fields: %+v", srPart.Rec)
	}

	// Explicit negative Quota (-1) removes the CPU quota on a non-cpuset container.
	ctrQuotaOnly := cpuCtr("ctr-app", "app", 200000, "")
	if _, err := p.UpdateContainer(ctx, enabledPod(testPodUID, nil), ctrQuotaOnly, &api.LinuxResources{
		Cpu: &api.LinuxCPU{Quota: api.Int64(-1)},
	}); err != nil {
		t.Fatal(err)
	}
	if sr3, _ := r.LookupContainer("ctr-app"); sr3.Rec.CPULimit != 0 {
		t.Fatalf("explicit negative quota limit = %d, want 0", sr3.Rec.CPULimit)
	}

	// Update for an unknown container is a no-op.
	if _, err := p.UpdateContainer(ctx, pod, cpuCtr("ctr-unknown", "x", 100000, ""), upd); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.LookupContainer("ctr-unknown"); ok {
		t.Fatal("UpdateContainer must not register unknown containers")
	}

	if err := p.RemoveContainer(ctx, pod, ctr); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.LookupContainer("ctr-app"); ok {
		t.Fatal("container still registered after RemoveContainer")
	}
	if p.Metrics.CreateContainer.Load() != 1 || p.Metrics.UpdateContainer.Load() != 5 || p.Metrics.RemoveContainer.Load() != 1 {
		t.Fatalf("metrics: %+v", p.Metrics)
	}
}

func TestPluginDisabledAndSingleProcessOOM(t *testing.T) {
	p, r := newTestPlugin(t)
	ctx := context.Background()
	plain := &api.PodSandbox{Uid: testPodUID, Namespace: "default"}
	if adj, _, err := p.CreateContainer(ctx, plain, cpuCtr("c1", "app", 100000, "")); err != nil || adj != nil {
		t.Fatalf("disabled pod: adj=%v err=%v", adj, err)
	}
	oomOnly := &api.PodSandbox{Uid: testPodUID, Annotations: map[string]string{AnnotationSingleProcessOOM: "true"}}
	adj, _, err := p.CreateContainer(ctx, oomOnly, cpuCtr("c2", "app", 100000, ""))
	if err != nil || adj == nil || adj.GetLinux().GetResources().GetUnified()["memory.oom.group"] != "0" || adj.GetHooks() != nil {
		t.Fatalf("single-process OOM adj=%+v err=%v", adj, err)
	}
	if r.Count() != 0 {
		t.Fatalf("no container should be registered, got %d", r.Count())
	}
}

func TestPluginMultiContainerIsolationAndRemovePod(t *testing.T) {
	p, r := newTestPlugin(t)
	ctx := context.Background()
	pod := enabledPod(testPodUID, map[string]string{
		AnnotationCPUOverridePrefix + "main": "8",
		AnnotationScopePrefix + "side":       "pod",
	})
	other := enabledPod(testPodUID2, nil)
	for _, c := range []struct {
		pod *api.PodSandbox
		ctr *api.Container
	}{
		{pod, cpuCtr("ctr-main", "main", 200000, "")},
		{pod, cpuCtr("ctr-side", "side", 50000, "")},
		{other, cpuCtr("ctr-other", "main", 100000, "")},
	} {
		if _, _, err := p.CreateContainer(ctx, c.pod, c.ctr); err != nil {
			t.Fatal(err)
		}
	}
	main, _ := r.LookupContainer("ctr-main")
	side, _ := r.LookupContainer("ctr-side")
	if main.Rec.CPUOverride != 8 || main.Rec.VirtualCPUs() != 8 || main.Rec.Scope != fusefs.ViewScopeContainer {
		t.Fatalf("main: %+v", main.Rec)
	}
	if side.Rec.CPUOverride != 0 || side.Rec.CPULimit != 1 || side.Rec.Scope != fusefs.ViewScopePod {
		t.Fatalf("side must not inherit main's override: %+v", side.Rec)
	}
	if err := p.RemovePodSandbox(ctx, pod); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.LookupPod(testPodUID); ok {
		t.Fatal("pod containers still registered")
	}
	if _, ok := r.LookupContainer("ctr-other"); !ok || r.Count() != 1 {
		t.Fatal("other pod's container must survive")
	}
}

func TestPluginSynchronize(t *testing.T) {
	p, r := newTestPlugin(t)
	ctx := context.Background()
	pod := enabledPod(testPodUID, nil)
	pod.Id = "sb-live"
	if _, _, err := p.CreateContainer(ctx, pod, cpuCtr("ctr-live", "app", 100000, "")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.CreateContainer(ctx, pod, cpuCtr("ctr-dead", "old", 100000, "")); err != nil {
		t.Fatal(err)
	}

	// Legacy v0.2 runtime layout.
	root := p.RuntimeRoot
	livePodDir := filepath.Join(root, "pods", podKey(pod))
	liveCtrDir := filepath.Join(livePodDir, fusefs.ContainerKey("ctr-live"))
	deadCtrDir := filepath.Join(livePodDir, fusefs.ContainerKey("ctr-gone"))
	deadPodDir := filepath.Join(root, "pods", podKeyFromRaw("dead-pod"))
	for _, d := range []string{liveCtrDir, deadCtrDir, deadPodDir, filepath.Join(root, "state")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	live := cpuCtr("ctr-live", "app", 100000, "")
	live.PodSandboxId = "sb-live"
	// A v0.2-era container that is live but unregistered must be adopted.
	legacy := cpuCtr("ctr-legacy", "legacy", 300000, "")
	legacy.PodSandboxId = "sb-live"
	legacy.CreatedAt = 1_700_000_000_000_000_000
	// A container of a non-opted-in pod must not be adopted.
	plainPod := &api.PodSandbox{Id: "sb-plain", Uid: testPodUID2, Namespace: "default"}
	plain := cpuCtr("ctr-plain", "app", 100000, "")
	plain.PodSandboxId = "sb-plain"

	if _, err := p.Synchronize(ctx, []*api.PodSandbox{pod, plainPod}, []*api.Container{live, legacy, plain}); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.LookupContainer("ctr-dead"); ok {
		t.Fatal("dead container not pruned")
	}
	if _, ok := r.LookupContainer("ctr-live"); !ok {
		t.Fatal("live container pruned")
	}
	sr, ok := r.LookupContainer("ctr-legacy")
	if !ok || sr.Rec.CPULimit != 3 || sr.Rec.StartTimeNS != legacy.CreatedAt {
		t.Fatalf("legacy container not adopted: %+v %v", sr, ok)
	}
	if _, ok := r.LookupContainer("ctr-plain"); ok {
		t.Fatal("non-opted-in container adopted")
	}
	for _, gone := range []string{deadCtrDir, deadPodDir, filepath.Join(root, "state")} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("%s not pruned", gone)
		}
	}
	if _, err := os.Stat(liveCtrDir); err != nil {
		t.Fatalf("live legacy view removed: %v", err)
	}

	// Removing the last legacy container drops its view and the empty pods/ tree;
	// later removals no longer touch the filesystem.
	if err := p.RemoveContainer(ctx, pod, live); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(liveCtrDir); !os.IsNotExist(err) {
		t.Fatalf("legacy container view not removed: %v", err)
	}
	if err := p.RemovePodSandbox(ctx, pod); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "pods")); !os.IsNotExist(err) {
		t.Fatalf("empty pods/ tree not removed: %v", err)
	}
	if p.legacyPods.Load() != legacyAbsent {
		t.Fatalf("legacy state = %d, want absent", p.legacyPods.Load())
	}
}

func TestPluginBlockConfigPrefix(t *testing.T) {
	p := &Plugin{BlockCfg: BlockConfig{DiskNamePrefix: "../x"}}
	if got := p.blockConfig().DiskNamePrefix; got != "vd" {
		t.Fatalf("unsafe prefix not replaced: %q", got)
	}
	p.BlockCfg.DiskNamePrefix = "xvd"
	if got := p.blockConfig().DiskNamePrefix; got != "xvd" {
		t.Fatalf("prefix = %q", got)
	}
}

func TestPluginConcurrentLifecycle(t *testing.T) {
	p, r := newTestPlugin(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			uid := strings.Replace(testPodUID, "12345678", strings.Repeat(string(rune('a'+i%6)), 8), 1)
			pod := enabledPod(uid, nil)
			id := fmt.Sprintf("ctr-%s-%d", uid[:8], i)
			for range 20 {
				if _, _, err := p.CreateContainer(ctx, pod, cpuCtr(id, "app", 100000, "")); err != nil {
					t.Error(err)
					return
				}
				_, _ = p.UpdateContainer(ctx, pod, cpuCtr(id, "app", 200000, ""), nil)
				_ = p.RemoveContainer(ctx, pod, cpuCtr(id, "app", 0, ""))
			}
		}()
	}
	wg.Wait()
	if r.Count() != 0 || p.Slab.Len() != 0 {
		t.Fatalf("leaked records: reader=%d writer=%d", r.Count(), p.Slab.Len())
	}
}

func TestPluginPolicyPrecedence(t *testing.T) {
	p := &Plugin{
		Policy: PolicyConfig{
			DefaultEnabled:    true,
			IncludeNamespaces: []string{"workloads", "web"},
			ExcludeNamespaces: []string{"kube-system", "ignored"},
			PodLabelSelector:  map[string]string{"app": "web", "tier": "compute"},
		},
	}

	ctr := &api.Container{Name: "main"}
	matchingPod := &api.PodSandbox{
		Namespace: "workloads",
		Labels:    map[string]string{"app": "web", "tier": "compute", "extra": "ok"},
	}
	if !p.isEnabled(matchingPod, ctr) {
		t.Fatalf("expected policy match to enable container")
	}

	// Namespace allowlist miss.
	if p.isEnabled(&api.PodSandbox{Namespace: "other", Labels: matchingPod.Labels}, ctr) {
		t.Fatalf("expected namespace not in IncludeNamespaces to be disabled")
	}
	// Label selector miss.
	if p.isEnabled(&api.PodSandbox{Namespace: "workloads", Labels: map[string]string{"app": "web"}}, ctr) {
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
	p := &Plugin{Policy: PolicyConfig{DisabledModules: []string{"swaps", "loadavg", "bogus"}}}
	ctr := &api.Container{Name: "app"}

	def := p.resolveModules(&api.PodSandbox{}, ctr)
	if def.Has(fusefs.ModLoadAvg) || def.Has(fusefs.ModSwaps) || !def.Has(fusefs.ModMeminfo|fusefs.ModSysCPU) {
		t.Fatalf("defaults with global disables: %s", def)
	}
	toggle := p.resolveModules(&api.PodSandbox{Annotations: map[string]string{
		AnnotationModules:               "-pressure",
		AnnotationModulesPrefix + "app": "+swaps,-partitions",
	}}, ctr)
	if !toggle.Has(fusefs.ModSwaps) || toggle.Has(fusefs.ModPartitions) || toggle.Has(fusefs.ModLoadAvg) || !toggle.Has(fusefs.ModPressure) {
		t.Fatalf("toggle (container annotation wins): %s", toggle)
	}
	allow := p.resolveModules(&api.PodSandbox{Annotations: map[string]string{AnnotationModules: "meminfo, cpuinfo, sys-cpu"}}, ctr)
	if allow != fusefs.ModMeminfo|fusefs.ModCPUInfo|fusefs.ModSysCPU {
		t.Fatalf("allowlist: %s", allow)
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

func TestHookDynamicArgsMatchesKeyAndModules(t *testing.T) {
	for _, m := range []fusefs.Modules{0, 1, fusefs.ModAll, 0xffffffff} {
		for _, id := range []string{"ctr-app", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"} {
			k, mod := hookDynamicArgs(id, m)
			ctr := &api.Container{Id: id}
			if k != "--container-key="+containerKey(ctr) || mod != "--modules="+m.Hex() {
				t.Fatalf("hookDynamicArgs(%q, %#x) = %q %q", id, uint32(m), k, mod)
			}
		}
	}
}

func TestResolveCPUOverrideCap(t *testing.T) {
	p := &Plugin{HostCPUs: 4}
	pod := enabledPod(testPodUID, map[string]string{
		AnnotationCPUOverride: "9999",
	})
	ctr := cpuCtr("ctr-cap", "app", 100000, "")
	if got := p.resolveCPUOverride(pod, ctr); got != 8 {
		t.Fatalf("resolveCPUOverride(hostCPUs=4, raw=9999) = %d, want 8", got)
	}

	p.HostCPUs = 1000
	if got := p.resolveCPUOverride(pod, ctr); got != 1024 {
		t.Fatalf("resolveCPUOverride(hostCPUs=1000, raw=9999) = %d, want 1024", got)
	}
}

func TestPluginSynchronizeOverlayMountinfoFallback(t *testing.T) {
	p, r := newTestPlugin(t)
	procRoot := t.TempDir()
	p.procRoot = procRoot

	upperRoot := "/var/lib/kubelet/pods/" + testPodUID + "/volumes/kubernetes.io~csi/pvc-root/mount/upper"
	upperDocker := "/var/lib/kubelet/pods/" + testPodUID + "/volumes/kubernetes.io~csi/pvc-docker/mount/upper"
	otherPodUpper := "/var/lib/kubelet/pods/" + testPodUID2 + "/volumes/kubernetes.io~csi/pvc-other/mount/upper"
	escapeUpper := "/var/lib/kubelet/pods/" + testPodUID + "/volumes/../../escape/upper"

	mountinfo := strings.Join([]string{
		"501 480 0:120 / / rw,relatime shared:210 - overlay overlay rw,lowerdir=/var/lib/containerd/l1,upperdir=" + upperRoot + ",workdir=/tmp/w1",
		"502 501 0:121 / /var/lib/docker rw,relatime - overlay overlay rw,lowerdir=/l2,upperdir=" + upperDocker + ",workdir=/tmp/w2",
		"503 501 0:122 / /mnt/other rw - overlay overlay rw,lowerdir=/l3,upperdir=" + otherPodUpper + ",workdir=/tmp/w3",
		"504 501 0:123 / /mnt/escape rw - overlay overlay rw,lowerdir=/l4,upperdir=" + escapeUpper + ",workdir=/tmp/w4",
		"505 501 0:124 / /proc rw - proc proc rw",
	}, "\n") + "\n"

	if err := os.MkdirAll(filepath.Join(procRoot, "4242"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "4242", "mountinfo"), []byte(mountinfo), 0o644); err != nil {
		t.Fatal(err)
	}

	p.BlockCfg = BlockConfig{PriorityMounts: []string{"/var/lib/docker"}}
	p.discoverBlockDevs = func(mounts []*api.Mount, _ []*api.LinuxDevice, cfg BlockConfig) []fusefs.BlockDevice {
		if len(mounts) == 0 {
			return nil
		}
		var out []fusefs.BlockDevice
		for i, m := range mounts {
			switch m.Source {
			case upperRoot:
				out = append(out, fusefs.BlockDevice{Name: fusefs.VirtualDiskName("vd", i), Major: 252, Minor: 16, Exclusive: true})
			case upperDocker:
				out = append(out, fusefs.BlockDevice{Name: fusefs.VirtualDiskName("vd", i), Major: 252, Minor: 32, Exclusive: true})
			default:
				t.Errorf("unexpected synthetic mount passed to discovery: %+v", m)
			}
			if isIgnoredMountDest(m.Destination) {
				t.Errorf("synthetic mount destination %q would be skipped by isIgnoredMountDest", m.Destination)
			}
		}
		_ = cfg
		return out
	}

	pod := enabledPod(testPodUID, nil)
	pod.Id = "sb-stripped"
	ctr := cpuCtr("ctr-stripped", "devbox", 200000, "")
	ctr.PodSandboxId = "sb-stripped"
	ctr.Pid = 4242
	ctr.Mounts = nil // simulating raw PVC mounts stripped by 10-overlay-nri / 20-docker-nri

	if _, err := p.Synchronize(context.Background(), []*api.PodSandbox{pod}, []*api.Container{ctr}); err != nil {
		t.Fatal(err)
	}
	sr, ok := r.LookupContainer("ctr-stripped")
	if !ok {
		t.Fatal("ctr-stripped not registered by Synchronize")
	}
	if len(sr.Rec.BlockDevices) != 2 || sr.Rec.BlockDevices[0].Major != 252 || sr.Rec.BlockDevices[0].Minor != 16 || sr.Rec.BlockDevices[1].Minor != 32 {
		t.Fatalf("expected 2 recovered overlay block devices, got %+v", sr.Rec.BlockDevices)
	}
}
