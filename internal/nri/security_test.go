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
	"sync"
	"testing"

	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

func TestSecurityPluginRejectsUnsafeIdentifiers(t *testing.T) {
	p, r := newTestPlugin(t)
	ctx := context.Background()
	badPod := &api.PodSandbox{
		Id: "sb-bad", Uid: "../../outside", Name: "web", Namespace: "default",
		Annotations: map[string]string{AnnotationEnablePrefix + "web": "true"},
	}
	if _, _, err := p.CreateContainer(ctx, badPod, &api.Container{Id: "c1", Name: "web"}); err == nil {
		t.Fatal("expected CreateContainer to reject an unsafe Pod UID")
	}
	goodPod := enabledPod(testPodUID, nil)
	if _, _, err := p.CreateContainer(ctx, goodPod, &api.Container{Id: "../escape", Name: "web"}); err == nil {
		t.Fatal("expected CreateContainer to reject an unsafe container ID")
	}
	if r.Count() != 0 || p.Metrics.Errors.Load() != 2 {
		t.Fatalf("count=%d errors=%d", r.Count(), p.Metrics.Errors.Load())
	}
	entries, _ := os.ReadDir(p.RuntimeRoot)
	for _, e := range entries {
		if e.Name() != fusefs.SlabFileName {
			t.Fatalf("unexpected runtime root entry %q", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(p.RuntimeRoot), "outside")); !os.IsNotExist(err) {
		t.Fatal("path traversal created a file outside the runtime root")
	}
}

func TestSecurityPluginConcurrentPodLifecycle(t *testing.T) {
	p, r := newTestPlugin(t)
	pod := enabledPod(testPodUID, nil)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			name := "c0"
			if idx%2 == 1 {
				name = "c1"
			}
			ctr := cpuCtr(name, name, 400000, "")
			_, _, _ = p.CreateContainer(context.Background(), pod, ctr)
			_, _ = p.UpdateContainer(context.Background(), pod, ctr, &api.LinuxResources{
				Cpu: &api.LinuxCPU{Quota: api.Int64(200000), Period: api.UInt64(100000)},
			})
		}(i)
	}
	wg.Wait()
	for _, id := range []string{"c0", "c1"} {
		if sr, ok := r.LookupContainer(id); !ok || sr.Rec.CPULimit != 2 {
			t.Fatalf("%s: %+v %v", id, sr, ok)
		}
	}
	if err := p.RemovePodSandbox(context.Background(), pod); err != nil {
		t.Fatalf("RemovePodSandbox: %v", err)
	}
	if r.Count() != 0 {
		t.Fatalf("records left: %d", r.Count())
	}
}
