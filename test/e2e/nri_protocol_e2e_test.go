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

package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/adaptation"
	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"

	"github.com/scclabs/resview-nri/internal/fusefs"
	"github.com/scclabs/resview-nri/internal/nri"
)

func makePod(uid, ns, name string, labels, ann map[string]string) *api.PodSandbox {
	return &api.PodSandbox{
		Id:          "sb-" + uid[:8],
		Uid:         uid,
		Namespace:   ns,
		Name:        name,
		Labels:      labels,
		Annotations: ann,
	}
}

func makeCtr(pod *api.PodSandbox, id, name string, quota int64, period uint64, shares uint64, cpus string) *api.Container {
	cpu := &api.LinuxCPU{Cpus: cpus}
	if quota != 0 {
		cpu.Quota = api.Int64(quota)
	}
	if period != 0 {
		cpu.Period = api.UInt64(period)
	}
	if shares != 0 {
		cpu.Shares = api.UInt64(shares)
	}
	return &api.Container{
		Id:           id,
		PodSandboxId: pod.GetId(),
		Name:         name,
		Linux: &api.LinuxContainer{
			Resources: &api.LinuxResources{Cpu: cpu},
		},
	}
}

func podKeyLegacy(uid string) string {
	sum := sha256.Sum256([]byte(uid))
	return "p-" + hex.EncodeToString(sum[:8])
}

func TestE2ENRIWireFullLifecycleAndStateTransitions(t *testing.T) {
	rtRoot := t.TempDir()
	h := newNRIRuntimeHarness(t)

	// Prepare pre-existing slab + legacy v0.2 directories to verify Synchronize reconciliation.
	preSlab, err := fusefs.OpenSlabWriter(filepath.Join(rtRoot, fusefs.SlabFileName), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	const (
		podLiveUID = "11111111-2222-3333-4444-555555555555"
		podDeadUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
		podNewUID  = "22222222-3333-4444-5555-666666666666"
	)
	if _, err := preSlab.Upsert(&fusefs.ContainerRecord{
		ContainerID: "ctr-vanished",
		PodUID:      podDeadUID,
		CPULimit:    2,
		Modules:     fusefs.ModAll,
	}); err != nil {
		t.Fatal(err)
	}
	preSlab.Close()

	// Seed legacy v0.2 pods/ and state/ trees.
	liveLegacyDir := filepath.Join(rtRoot, "pods", podKeyLegacy(podLiveUID), fusefs.ContainerKey("ctr-adopted"))
	deadLegacyCtrDir := filepath.Join(rtRoot, "pods", podKeyLegacy(podLiveUID), fusefs.ContainerKey("ctr-dead-sibling"))
	deadLegacyPodDir := filepath.Join(rtRoot, "pods", podKeyLegacy(podDeadUID), fusefs.ContainerKey("ctr-vanished"))
	legacyStateDir := filepath.Join(rtRoot, "state")
	for _, d := range []string{liveLegacyDir, deadLegacyCtrDir, deadLegacyPodDir, legacyStateDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	livePod := makePod(podLiveUID, "prod", "live-pod", nil, map[string]string{
		nri.AnnotationEnable: "true",
	})
	adoptedCtr := makeCtr(livePod, "ctr-adopted", "app", 200000, 100000, 0, "")
	adoptedCtr.CreatedAt = time.Now().Add(-15 * time.Minute).UnixNano()
	h.SetSyncState([]*api.PodSandbox{livePod}, []*api.Container{adoptedCtr})
	h.Start()

	metrics := &nri.PluginMetrics{}
	plugin := &nri.Plugin{
		RuntimeRoot: rtRoot,
		HookPath:    e2eBinaryPath,
		Policy: nri.PolicyConfig{
			DefaultScope:    fusefs.ViewScopeContainer,
			CPURounding:     fusefs.CPURoundingCeil,
			TopologyMode:    "virtual",
			DisabledModules: []string{"swaps"},
		},
		HostCPUs: 16,
		Metrics:  metrics,
	}
	t.Cleanup(func() {
		if plugin.Slab != nil {
			plugin.Slab.Close()
		}
	})

	connectPlugin(t, h, plugin)

	reader := fusefs.NewSlabReader(filepath.Join(rtRoot, fusefs.SlabFileName))
	t.Cleanup(reader.Close)

	// 1. Verify Synchronize adopted live container, pruned vanished container, and cleaned dead legacy dirs.
	if _, ok := reader.LookupContainer("ctr-vanished"); ok {
		t.Fatal("vanished container remained in state.slab after Synchronize")
	}
	adoptedRec, ok := reader.LookupContainer("ctr-adopted")
	if !ok {
		t.Fatal("live container was not adopted during Synchronize")
	}
	if adoptedRec.Rec.StartTimeNS != adoptedCtr.CreatedAt || adoptedRec.Rec.CPULimit != 2 {
		t.Fatalf("unexpected adopted record: %+v", adoptedRec.Rec)
	}
	if adoptedRec.Rec.Modules.Has(fusefs.ModSwaps) {
		t.Fatal("adopted container should inherit policy DisabledModules=[swaps]")
	}
	if _, err := os.Stat(liveLegacyDir); err != nil {
		t.Fatalf("live legacy container dir must be preserved: %v", err)
	}
	for _, pruned := range []string{deadLegacyCtrDir, deadLegacyPodDir, legacyStateDir} {
		if _, err := os.Stat(pruned); !os.IsNotExist(err) {
			t.Fatalf("expected legacy path %s pruned by Synchronize, err=%v", pruned, err)
		}
	}

	// 2. CreateContainer over real NRI wire protocol with container overrides & single-process-oom.
	ctx := context.Background()
	newPod := makePod(podNewUID, "prod", "app-pod", map[string]string{"tier": "web"}, map[string]string{
		nri.AnnotationEnable:                         "true",
		nri.AnnotationScope:                          "pod",
		nri.AnnotationScopePrefix + "app":            "container",
		nri.AnnotationMemOverridePrefix + "app":      "4Gi",
		nri.AnnotationModulesPrefix + "app":          "-loadavg,+swaps",
		nri.AnnotationTopologyModePrefix + "app":     "host",
		nri.AnnotationSingleProcessOOMPrefix + "app": "true",
		nri.AnnotationCPURoundingPrefix + "side":     "floor",
		nri.AnnotationCPUOverridePrefix + "side":     "3",
	})
	appCtr := makeCtr(newPod, "ctr-app-01", "app", 250000, 100000, 0, "2-5")
	sideCtr := makeCtr(newPod, "ctr-side-01", "side", 150000, 100000, 0, "")

	respApp, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{
		Pod:       newPod,
		Container: appCtr,
	})
	if err != nil {
		t.Fatalf("CreateContainer(app): %v", err)
	}
	adj := respApp.GetAdjust()
	if adj == nil || adj.GetHooks() == nil || len(adj.GetHooks().GetCreateContainer()) != 1 {
		t.Fatalf("expected 1 OCI CreateContainer hook, got %+v", adj)
	}
	gotHook := adj.GetHooks().GetCreateContainer()[0]
	wantMods := (fusefs.ModAll &^ fusefs.ModLoadAvg).Hex()
	wantArgs := []string{
		e2eBinaryPath,
		"--oci-hook",
		"--runtime-root=" + rtRoot,
		"--container-key=" + fusefs.ContainerKey("ctr-app-01"),
		"--modules=" + wantMods,
	}
	if gotHook.GetPath() != e2eBinaryPath || !slices.Equal(gotHook.GetArgs(), wantArgs) {
		t.Fatalf("hook mismatch:\ngot:  path=%q args=%v\nwant: path=%q args=%v", gotHook.GetPath(), gotHook.GetArgs(), e2eBinaryPath, wantArgs)
	}
	if unified := adj.GetLinux().GetResources().GetUnified(); unified["memory.oom.group"] != "0" {
		t.Fatalf("expected memory.oom.group=0 for single-process-oom, got %+v", unified)
	}

	if _, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{
		Pod:       newPod,
		Container: sideCtr,
	}); err != nil {
		t.Fatalf("CreateContainer(side): %v", err)
	}

	srApp, ok := reader.LookupContainer("ctr-app-01")
	if !ok {
		t.Fatal("ctr-app-01 missing from state.slab")
	}
	if srApp.Rec.CPULimit != 3 || srApp.Rec.MemOverrideBytes != 4<<30 ||
		srApp.Rec.Scope != fusefs.ViewScopeContainer ||
		srApp.Rec.TopologyMode != fusefs.TopologyHost ||
		!slices.Equal(srApp.Rec.CPUSet, []int{2, 3, 4}) ||
		srApp.Rec.Modules.Has(fusefs.ModLoadAvg) || !srApp.Rec.Modules.Has(fusefs.ModSwaps) {
		t.Fatalf("unexpected app slab record: %+v", srApp.Rec)
	}
	srSide, ok := reader.LookupContainer("ctr-side-01")
	if !ok {
		t.Fatal("ctr-side-01 missing from state.slab")
	}
	if srSide.Rec.Scope != fusefs.ViewScopePod || srSide.Rec.CPULimit != 1 || srSide.Rec.CPUOverride != 3 || srSide.Rec.CPURounding != fusefs.CPURoundingFloor {
		t.Fatalf("unexpected sidecar slab record: %+v", srSide.Rec)
	}

	// 3. In-place vertical scaling via UpdateContainer preserves slot, gen, and StartTimeNS.
	origSlot, origGen, origStart := srApp.Slot, srApp.Gen, srApp.Rec.StartTimeNS
	if _, err := h.Adaptation().UpdateContainer(ctx, &adaptation.UpdateContainerRequest{
		Pod:       newPod,
		Container: appCtr,
		LinuxResources: &api.LinuxResources{
			Cpu: &api.LinuxCPU{
				Quota:  api.Int64(400000),
				Period: api.UInt64(100000),
				Cpus:   "2-5",
			},
		},
	}); err != nil {
		t.Fatalf("UpdateContainer(cpu resize): %v", err)
	}
	srAppUpd, ok := reader.LookupContainer("ctr-app-01")
	if !ok {
		t.Fatal("ctr-app-01 vanished after UpdateContainer")
	}
	if srAppUpd.Slot != origSlot || srAppUpd.Gen != origGen || srAppUpd.Rec.StartTimeNS != origStart ||
		srAppUpd.Rec.CPULimit != 4 || !slices.Equal(srAppUpd.Rec.CPUSet, []int{2, 3, 4, 5}) {
		t.Fatalf("unexpected record after CPU resize: %+v", srAppUpd)
	}

	// Memory-only in-place resize (empty LinuxCPU) must NOT wipe existing CPU fields.
	if _, err := h.Adaptation().UpdateContainer(ctx, &adaptation.UpdateContainerRequest{
		Pod:       newPod,
		Container: appCtr,
		LinuxResources: &api.LinuxResources{
			Memory: &api.LinuxMemory{Limit: api.Int64(8 << 30)},
			Cpu:    &api.LinuxCPU{},
		},
	}); err != nil {
		t.Fatalf("UpdateContainer(mem-only): %v", err)
	}
	if srMemOnly, _ := reader.LookupContainer("ctr-app-01"); srMemOnly.Rec.CPULimit != 4 || !slices.Equal(srMemOnly.Rec.CPUSet, []int{2, 3, 4, 5}) {
		t.Fatalf("memory-only resize clobbered CPU state: %+v", srMemOnly.Rec)
	}

	// 4. RemoveContainer removes only the target container; sibling survives.
	if err := h.Adaptation().RemoveContainer(ctx, &adaptation.RemoveContainerRequest{
		Pod:       newPod,
		Container: sideCtr,
	}); err != nil {
		t.Fatalf("RemoveContainer(side): %v", err)
	}
	if _, ok := reader.LookupContainer("ctr-side-01"); ok {
		t.Fatal("ctr-side-01 still present after RemoveContainer")
	}
	if _, ok := reader.LookupContainer("ctr-app-01"); !ok {
		t.Fatal("sibling ctr-app-01 should survive RemoveContainer(side)")
	}

	// Re-create a container into freed slot -> generation must increment so stale FUSE inodes return ENOENT.
	freedSlot, freedGen := srSide.Slot, srSide.Gen
	rebornCtr := makeCtr(newPod, "ctr-reborn-01", "side", 100000, 100000, 0, "")
	if _, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{
		Pod:       newPod,
		Container: rebornCtr,
	}); err != nil {
		t.Fatalf("CreateContainer(reborn): %v", err)
	}
	srReborn, ok := reader.LookupContainer("ctr-reborn-01")
	if !ok {
		t.Fatal("ctr-reborn-01 not found")
	}
	if srReborn.Slot != freedSlot || srReborn.Gen <= freedGen {
		t.Fatalf("expected slot reuse with bumped generation: got slot=%d gen=%d, old slot=%d gen=%d",
			srReborn.Slot, srReborn.Gen, freedSlot, freedGen)
	}

	// 5. RemovePodSandbox removes all remaining containers of newPod, leaving adoptedPod intact.
	if err := h.Adaptation().RemovePodSandbox(ctx, &adaptation.RemovePodSandboxRequest{Pod: newPod}); err != nil {
		t.Fatalf("RemovePodSandbox(newPod): %v", err)
	}
	if _, ok := reader.LookupPod(podNewUID); ok {
		t.Fatal("newPod containers survived RemovePodSandbox")
	}
	if _, ok := reader.LookupContainer("ctr-adopted"); !ok || reader.Count() != 1 {
		t.Fatalf("adopted container lost or count wrong: count=%d", reader.Count())
	}

	// Remove adopted pod and verify legacy pods/ tree is cleaned up completely.
	if err := h.Adaptation().RemovePodSandbox(ctx, &adaptation.RemovePodSandboxRequest{Pod: livePod}); err != nil {
		t.Fatalf("RemovePodSandbox(livePod): %v", err)
	}
	if reader.Count() != 0 {
		t.Fatalf("expected 0 active containers, got %d", reader.Count())
	}
	if _, err := os.Stat(filepath.Join(rtRoot, "pods")); !os.IsNotExist(err) {
		t.Fatalf("expected empty legacy pods/ directory removed, err=%v", err)
	}

	// 6. Verify PluginMetrics match exact operations.
	if metrics.CreateContainer.Load() != 3 ||
		metrics.UpdateContainer.Load() != 2 ||
		metrics.RemoveContainer.Load() != 1 ||
		metrics.RemovePod.Load() != 2 ||
		metrics.Errors.Load() != 0 {
		t.Fatalf("unexpected metrics: create=%d update=%d removeCtr=%d removePod=%d errs=%d",
			metrics.CreateContainer.Load(), metrics.UpdateContainer.Load(),
			metrics.RemoveContainer.Load(), metrics.RemovePod.Load(), metrics.Errors.Load())
	}
}

func TestE2ENRIPolicyMatrixAndMaliciousInputs(t *testing.T) {
	rtRoot := t.TempDir()
	h := newNRIRuntimeHarness(t)
	h.Start()

	metrics := &nri.PluginMetrics{}
	plugin := &nri.Plugin{
		RuntimeRoot: rtRoot,
		HookPath:    e2eBinaryPath,
		Policy: nri.PolicyConfig{
			DefaultEnabled:      true,
			IncludeNamespaces:   []string{"workloads", "staging"},
			ExcludeNamespaces:   []string{"kube-system", "staging"},
			PodLabelSelector:    map[string]string{"resview": "on"},
			DefaultScope:        fusefs.ViewScopeContainer,
			CPURounding:         fusefs.CPURoundingRound,
			CPUFallbackRequests: true,
		},
		HostCPUs: 8,
		Metrics:  metrics,
	}
	t.Cleanup(func() {
		if plugin.Slab != nil {
			plugin.Slab.Close()
		}
	})
	connectPlugin(t, h, plugin)

	reader := fusefs.NewSlabReader(filepath.Join(rtRoot, fusefs.SlabFileName))
	t.Cleanup(reader.Close)
	ctx := context.Background()

	// Policy matrix cases.
	policyCases := []struct {
		name        string
		pod         *api.PodSandbox
		ctrID       string
		wantEnabled bool
		wantOOM     bool
		wantCPUs    int
	}{
		{
			name:        "matches policy defaults and falls back to cpu shares",
			pod:         makePod("30000001-0000-0000-0000-000000000001", "workloads", "p1", map[string]string{"resview": "on"}, nil),
			ctrID:       "ctr-policy-match",
			wantEnabled: true,
			wantCPUs:    2, // 2048 shares -> 2 CPUs via CPUFallbackRequests
		},
		{
			name:        "excluded namespace blocks default-enabled",
			pod:         makePod("30000002-0000-0000-0000-000000000002", "staging", "p2", map[string]string{"resview": "on"}, nil),
			ctrID:       "ctr-excluded-ns",
			wantEnabled: false,
		},
		{
			name:        "not in include-namespaces",
			pod:         makePod("30000003-0000-0000-0000-000000000003", "other", "p3", map[string]string{"resview": "on"}, nil),
			ctrID:       "ctr-not-included-ns",
			wantEnabled: false,
		},
		{
			name:        "missing label selector",
			pod:         makePod("30000004-0000-0000-0000-000000000004", "workloads", "p4", map[string]string{"resview": "off"}, nil),
			ctrID:       "ctr-wrong-label",
			wantEnabled: false,
		},
		{
			name:        "explicit annotation overrides excluded namespace",
			pod:         makePod("30000005-0000-0000-0000-000000000005", "kube-system", "p5", nil, map[string]string{nri.AnnotationEnable: "true"}),
			ctrID:       "ctr-explicit-enable",
			wantEnabled: true,
			wantCPUs:    2,
		},
		{
			name: "container disable overrides pod enable, keeps single-process-oom only",
			pod: makePod("30000006-0000-0000-0000-000000000006", "workloads", "p6", map[string]string{"resview": "on"}, map[string]string{
				nri.AnnotationEnable:                         "true",
				nri.AnnotationEnablePrefix + "app":           "false",
				nri.AnnotationSingleProcessOOMPrefix + "app": "true",
			}),
			ctrID:       "ctr-oom-only",
			wantEnabled: false,
			wantOOM:     true,
		},
		{
			name: "invalid/overflow annotation values clamp or ignore safely",
			pod: makePod("30000007-0000-0000-0000-000000000007", "workloads", "p7", map[string]string{"resview": "on"}, map[string]string{
				nri.AnnotationCPUOverride: "9999999",
				nri.AnnotationMemOverride: "99999999999999999999Ti",
				nri.AnnotationCPURounding: "bogus",
				nri.AnnotationScope:       "bogus",
				nri.AnnotationModules:     "-loadavg,bogus_mod",
			}),
			ctrID:       "ctr-clamped",
			wantEnabled: true,
			wantCPUs:    fusefs.MaxCPUOverrideForHost(8),
		},
	}

	for _, tc := range policyCases {
		t.Run(tc.name, func(t *testing.T) {
			ctr := makeCtr(tc.pod, tc.ctrID, "app", 0, 0, 2048, "")
			resp, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{
				Pod:       tc.pod,
				Container: ctr,
			})
			if err != nil {
				t.Fatalf("CreateContainer(%s): %v", tc.ctrID, err)
			}
			adj := resp.GetAdjust()
			hasHook := adj != nil && adj.GetHooks() != nil && len(adj.GetHooks().GetCreateContainer()) == 1
			if hasHook != tc.wantEnabled {
				t.Fatalf("hasHook=%v, want %v (adj=%+v)", hasHook, tc.wantEnabled, adj)
			}
			hasOOM := adj != nil && adj.GetLinux().GetResources().GetUnified()["memory.oom.group"] == "0"
			if hasOOM != tc.wantOOM {
				t.Fatalf("hasOOM=%v, want %v", hasOOM, tc.wantOOM)
			}
			sr, exists := reader.LookupContainer(tc.ctrID)
			if exists != tc.wantEnabled {
				t.Fatalf("slab exists=%v, want %v", exists, tc.wantEnabled)
			}
			if tc.wantEnabled && sr.Rec.VirtualCPUs() != tc.wantCPUs {
				t.Fatalf("VirtualCPUs=%d, want %d (rec=%+v)", sr.Rec.VirtualCPUs(), tc.wantCPUs, sr.Rec)
			}
		})
	}

	// Malicious Pod UID / Container ID must be rejected over NRI wire protocol without poisoning slab.
	badInputs := []struct {
		name   string
		podUID string
		ctrID  string
	}{
		{"traversal pod UID", "../../etc/passwd", "ctr-bad-1"},
		{"slash in pod UID", "pod/escape", "ctr-bad-2"},
		{"empty pod UID", "", "ctr-bad-3"},
		{"traversal container ID", "40000001-0000-0000-0000-000000000001", "../escape"},
		{"dotdot container ID", "40000002-0000-0000-0000-000000000002", "abc..def"},
		{"shell metachar container ID", "40000003-0000-0000-0000-000000000003", "ctr;rm -rf /"},
	}
	beforeErrs := metrics.Errors.Load()
	beforeCount := reader.Count()
	for _, tc := range badInputs {
		pod := &api.PodSandbox{
			Id:          "sb-bad",
			Uid:         tc.podUID,
			Namespace:   "default",
			Name:        "bad-pod",
			Annotations: map[string]string{nri.AnnotationEnable: "true"},
		}
		ctr := makeCtr(pod, tc.ctrID, "app", 100000, 100000, 0, "")
		if _, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: pod, Container: ctr}); err == nil {
			t.Fatalf("expected error for malicious input %s (uid=%q ctr=%q)", tc.name, tc.podUID, tc.ctrID)
		}
	}
	if metrics.Errors.Load() != beforeErrs+uint64(len(badInputs)) {
		t.Fatalf("expected %d plugin errors recorded, got delta %d", len(badInputs), metrics.Errors.Load()-beforeErrs)
	}
	if reader.Count() != beforeCount {
		t.Fatalf("slab count changed from %d to %d after rejected inputs", beforeCount, reader.Count())
	}
}

func TestE2ENRIConcurrentStormAndZeroOrphanCleanup(t *testing.T) {
	rtRoot := t.TempDir()
	h := newNRIRuntimeHarness(t)
	h.Start()

	plugin := &nri.Plugin{
		RuntimeRoot: rtRoot,
		HookPath:    e2eBinaryPath,
		Policy:      nri.PolicyConfig{DefaultScope: fusefs.ViewScopeContainer},
		HostCPUs:    16,
		Metrics:     &nri.PluginMetrics{},
	}
	t.Cleanup(func() {
		if plugin.Slab != nil {
			plugin.Slab.Close()
		}
	})
	connectPlugin(t, h, plugin)

	reader := fusefs.NewSlabReader(filepath.Join(rtRoot, fusefs.SlabFileName))
	t.Cleanup(reader.Close)

	const numPods = 20
	const ctrsPerPod = 3

	stopReaders := make(chan struct{})
	var readerWG sync.WaitGroup
	for rIdx := range 4 {
		readerWG.Add(1)
		go func(id int) {
			defer readerWG.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					_, _ = reader.LookupContainer(fmt.Sprintf("storm-p%02d-c%d", id%numPods, id%ctrsPerPod))
					_ = reader.Count()
				}
			}
		}(rIdx)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, numPods*ctrsPerPod*4)
	ctx := context.Background()

	for p := range numPods {
		wg.Add(1)
		go func(pIdx int) {
			defer wg.Done()
			podUID := fmt.Sprintf("55555555-0000-0000-0000-%012d", pIdx)
			pod := makePod(podUID, "default", fmt.Sprintf("storm-%d", pIdx), nil, map[string]string{
				nri.AnnotationEnable: "true",
			})
			ctrs := make([]*api.Container, ctrsPerPod)
			for c := range ctrsPerPod {
				ctrID := fmt.Sprintf("storm-p%02d-c%d", pIdx, c)
				ctrs[c] = makeCtr(pod, ctrID, fmt.Sprintf("c%d", c), int64((c+1)*100000), 100000, 0, "")
				resp, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: pod, Container: ctrs[c]})
				if err != nil {
					errCh <- fmt.Errorf("create %s: %w", ctrID, err)
					return
				}
				if resp.GetAdjust() == nil || resp.GetAdjust().GetHooks() == nil {
					errCh <- fmt.Errorf("create %s: missing hook", ctrID)
					return
				}
				if _, err := h.Adaptation().UpdateContainer(ctx, &adaptation.UpdateContainerRequest{
					Pod:            pod,
					Container:      ctrs[c],
					LinuxResources: &api.LinuxResources{Cpu: &api.LinuxCPU{Quota: api.Int64(int64((c + 2) * 100000)), Period: api.UInt64(100000)}},
				}); err != nil {
					errCh <- fmt.Errorf("update %s: %w", ctrID, err)
					return
				}
				sr, ok := reader.LookupContainer(ctrID)
				if !ok || sr.Rec.CPULimit != c+2 || sr.Rec.PodUID != podUID {
					errCh <- fmt.Errorf("lookup %s after update: ok=%v rec=%+v", ctrID, ok, sr)
					return
				}
			}
			// Remove first container individually, then remove remaining via RemovePodSandbox.
			if err := h.Adaptation().RemoveContainer(ctx, &adaptation.RemoveContainerRequest{Pod: pod, Container: ctrs[0]}); err != nil {
				errCh <- fmt.Errorf("remove ctr 0 pod %d: %w", pIdx, err)
				return
			}
			if err := h.Adaptation().RemovePodSandbox(ctx, &adaptation.RemovePodSandboxRequest{Pod: pod}); err != nil {
				errCh <- fmt.Errorf("remove pod %d: %w", pIdx, err)
				return
			}
		}(p)
	}

	wg.Wait()
	close(stopReaders)
	readerWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}
	if reader.Count() != 0 {
		t.Fatalf("expected 0 orphan slab records after storm teardown, got %d", reader.Count())
	}
}

func TestE2ENRIDisconnectReconnectAndReconcile(t *testing.T) {
	rtRoot := t.TempDir()
	h := newNRIRuntimeHarness(t)

	pod1 := makePod("66666666-1111-2222-3333-444444444444", "default", "p1", nil, map[string]string{nri.AnnotationEnable: "true"})
	pod2 := makePod("77777777-1111-2222-3333-444444444444", "default", "p2", nil, map[string]string{nri.AnnotationEnable: "true"})
	ctrKeep := makeCtr(pod1, "ctr-keep", "app", 200000, 100000, 0, "")
	ctrDrop := makeCtr(pod1, "ctr-drop", "drop", 100000, 100000, 0, "")
	ctrAddedOffline := makeCtr(pod2, "ctr-offline", "app", 300000, 100000, 0, "")

	h.Start()

	plugin := &nri.Plugin{
		RuntimeRoot: rtRoot,
		HookPath:    e2eBinaryPath,
		Policy:      nri.PolicyConfig{DefaultScope: fusefs.ViewScopeContainer},
		HostCPUs:    8,
		Metrics:     &nri.PluginMetrics{},
	}
	t.Cleanup(func() {
		if plugin.Slab != nil {
			plugin.Slab.Close()
		}
	})

	readyFile := filepath.Join(rtRoot, "resview-nri.ready")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Run a reconnect loop equivalent to cmd/resview-nri's runNRIReconnectLoop over the real socket.
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		for {
			_ = os.Remove(readyFile)
			closed := make(chan struct{})
			var once sync.Once
			s, err := stub.New(plugin,
				stub.WithPluginName("resview-nri"),
				stub.WithPluginIdx("05"),
				stub.WithSocketPath(h.sockPath),
				stub.WithOnClose(func() { once.Do(func() { close(closed) }) }),
			)
			if err != nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(50 * time.Millisecond):
					continue
				}
			}
			if err := s.Start(ctx); err != nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(50 * time.Millisecond):
					continue
				}
			}
			_ = os.WriteFile(readyFile, []byte(testBinaryVersion+"\n"), 0o644)
			waitDone := make(chan struct{})
			go func() { s.Wait(); close(waitDone) }()
			select {
			case <-ctx.Done():
				s.Stop()
				<-waitDone
				_ = os.Remove(readyFile)
				return
			case <-waitDone:
				s.Stop()
			case <-closed:
				s.Stop()
				<-waitDone
			}
			_ = os.Remove(readyFile)
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()

	waitUntil(t, 5*time.Second, "initial readyFile", func() bool {
		_, err := os.Stat(readyFile)
		return err == nil
	})

	// Register two containers while connected.
	for _, ctr := range []*api.Container{ctrKeep, ctrDrop} {
		if _, err := h.Adaptation().CreateContainer(context.Background(), &adaptation.CreateContainerRequest{
			Pod:       pod1,
			Container: ctr,
		}); err != nil {
			t.Fatalf("CreateContainer(%s): %v", ctr.GetId(), err)
		}
	}

	reader := fusefs.NewSlabReader(filepath.Join(rtRoot, fusefs.SlabFileName))
	t.Cleanup(reader.Close)
	if reader.Count() != 2 {
		t.Fatalf("expected 2 registered containers before disconnect, got %d", reader.Count())
	}

	// Simulate containerd/CRI-O crash/restart: stop NRI server -> readyFile must disappear.
	h.Stop()
	waitUntil(t, 5*time.Second, "readyFile removal on NRI disconnect", func() bool {
		_, err := os.Stat(readyFile)
		return os.IsNotExist(err)
	})

	// While runtime was restarting: ctr-drop vanished and ctr-offline started.
	h.SetSyncState([]*api.PodSandbox{pod1, pod2}, []*api.Container{ctrKeep, ctrAddedOffline})
	h.Start()

	// Plugin must automatically reconnect, run Synchronize, reconcile slab, and restore readyFile.
	waitUntil(t, 5*time.Second, "readyFile restoration after NRI reconnect", func() bool {
		_, err := os.Stat(readyFile)
		return err == nil
	})
	h.WaitSyncCount(2, 5*time.Second)

	if _, ok := reader.LookupContainer("ctr-drop"); ok {
		t.Fatal("ctr-drop must be pruned by Synchronize after reconnect")
	}
	if _, ok := reader.LookupContainer("ctr-keep"); !ok {
		t.Fatal("ctr-keep must survive reconnect Synchronize")
	}
	srOffline, ok := reader.LookupContainer("ctr-offline")
	if !ok || srOffline.Rec.CPULimit != 3 {
		t.Fatalf("ctr-offline must be adopted on reconnect Synchronize, got ok=%v sr=%+v", ok, srOffline)
	}
	if reader.Count() != 2 {
		t.Fatalf("expected 2 active records after reconcile, got %d", reader.Count())
	}

	cancel()
	<-loopDone
	if _, err := os.Stat(readyFile); !os.IsNotExist(err) {
		t.Fatalf("expected readyFile removed after graceful stop, err=%v", err)
	}
}
