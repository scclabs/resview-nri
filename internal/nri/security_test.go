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

func TestSecurityPluginRejectsUnsafeUIDAndDevName(t *testing.T) {
	root := t.TempDir()
	p := &Plugin{RuntimeRoot: root, HostSysCPU: filepath.Join(root, "none")}

	// Malicious Pod UID attempting state file path traversal must fail cleanly.
	badPod := &api.PodSandbox{
		Id:        "sb-bad",
		Uid:       "../../outside",
		Name:      "devbox",
		Namespace: "default",
		Annotations: map[string]string{
			AnnotationEnablePrefix + "devbox": "true",
		},
	}
	ctr := &api.Container{Id: "c1", Name: "devbox"}
	if _, _, err := p.CreateContainer(context.Background(), badPod, ctr); err == nil {
		t.Fatalf("expected CreateContainer to reject unsafe Pod UID")
	}
	if _, err := os.Stat(filepath.Join(root, "outside.json")); !os.IsNotExist(err) {
		t.Fatalf("path traversal created file outside stateDir")
	}

	// Unsafe device name in WriteSysBlock must be rejected.
	err := WriteSysBlock(filepath.Join(root, "sys-block"), []fusefs.BlockDevice{
		{Name: "../../escape", Major: 252, Minor: 0},
	})
	if err == nil {
		t.Fatalf("expected WriteSysBlock to reject traversal device name")
	}
}

func TestSecurityPluginConcurrentPodLifecycle(t *testing.T) {
	root := t.TempDir()
	p := &Plugin{RuntimeRoot: root, HostSysCPU: filepath.Join(root, "none")}
	pod := &api.PodSandbox{
		Id:        "sb-race",
		Uid:       "12345678-1234-1234-1234-123456789abc",
		Name:      "devbox",
		Namespace: "default",
		Annotations: map[string]string{
			AnnotationEnablePrefix + "c0": "true",
			AnnotationEnablePrefix + "c1": "true",
		},
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			name := "c0"
			if idx%2 == 1 {
				name = "c1"
			}
			ctr := &api.Container{
				Id:   name,
				Name: name,
				Linux: &api.LinuxContainer{
					Resources: &api.LinuxResources{
						Cpu: &api.LinuxCPU{Quota: api.Int64(400000), Period: api.UInt64(100000)},
					},
				},
			}
			_, _, _ = p.CreateContainer(context.Background(), pod, ctr)
			_, _ = p.UpdateContainer(context.Background(), pod, ctr, &api.LinuxResources{
				Cpu: &api.LinuxCPU{Quota: api.Int64(200000), Period: api.UInt64(100000)},
			})
		}(i)
	}
	wg.Wait()
	if err := p.RemovePodSandbox(context.Background(), pod); err != nil {
		t.Fatalf("RemovePodSandbox: %v", err)
	}
}

func TestWriteSysCPUWordBoundaryResize(t *testing.T) {
	dir := t.TempDir()
	hostSysCPU := filepath.Join(dir, "host-cpu")
	cache0 := filepath.Join(hostSysCPU, "cpu0", "cache", "index0")
	if err := os.MkdirAll(cache0, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache0, "level"), []byte("1\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache0, "shared_cpu_map"), []byte("1\n"), 0o444); err != nil {
		t.Fatal(err)
	}

	sysCPU := filepath.Join(dir, "sys-cpu")
	if err := WriteSysCPU(sysCPU, hostSysCPU, 4); err != nil {
		t.Fatalf("WriteSysCPU(4): %v", err)
	}
	if err := WriteSysCPU(sysCPU, hostSysCPU, 33); err != nil {
		t.Fatalf("WriteSysCPU(33): %v", err)
	}
	got, err := os.ReadFile(filepath.Join(sysCPU, "cpu0", "cache", "index0", "shared_cpu_map"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "00000000,00000001\n" {
		t.Fatalf("cpu0 L1 shared_cpu_map after resize to 33 CPUs = %q, want %q", string(got), "00000000,00000001\n")
	}
}
