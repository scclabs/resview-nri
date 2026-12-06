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
	sysCPU := filepath.Join(dir, "sys-cpu")
	if err := WriteSysCPU(sysCPU, filepath.Join(dir, "nonexistent"), 4); err != nil {
		t.Fatalf("WriteSysCPU: %v", err)
	}
	online, err := os.ReadFile(filepath.Join(sysCPU, "online"))
	if err != nil || strings.TrimSpace(string(online)) != "0-3" {
		t.Fatalf("online = %q, err = %v", string(online), err)
	}
	if _, err := os.Stat(filepath.Join(sysCPU, "cpu3", "topology", "core_siblings_list")); err != nil {
		t.Fatalf("missing cpu3 topology: %v", err)
	}
	// Shrink in place to 2 CPUs and assert cpu2/cpu3 are pruned.
	if err := WriteSysCPU(sysCPU, filepath.Join(dir, "nonexistent"), 2); err != nil {
		t.Fatalf("WriteSysCPU shrink: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sysCPU, "cpu2")); !os.IsNotExist(err) {
		t.Fatalf("expected cpu2 pruned after shrink, err=%v", err)
	}
}

func TestPluginCreateUpdateAndRemove(t *testing.T) {
	root := t.TempDir()
	p := &Plugin{RuntimeRoot: root, HostSysCPU: filepath.Join(root, "none")}

	pod := &api.PodSandbox{
		Id:        "sandbox-1",
		Uid:       "12345678-1234-1234-1234-123456789abc",
		Name:      "devbox",
		Namespace: "default",
		Annotations: map[string]string{
			AnnotationEnablePrefix + "devbox": "true",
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

	// Unmatched container is bypassed cleanly.
	adjSkip, _, err := p.CreateContainer(context.Background(), pod, &api.Container{Name: "other"})
	if err != nil || adjSkip != nil {
		t.Fatalf("expected nil adjustment for non-opted container, got (%v, %v)", adjSkip, err)
	}

	adj, _, err := p.CreateContainer(context.Background(), pod, ctr)
	if err != nil || adj == nil {
		t.Fatalf("CreateContainer failed: adj=%v err=%v", adj, err)
	}
	wantDests := map[string]bool{
		"/proc/meminfo":           false,
		"/proc/cpuinfo":           false,
		"/proc/stat":              false,
		"/proc/uptime":            false,
		"/proc/diskstats":         false,
		"/proc/swaps":             false,
		"/proc/partitions":        false,
		"/sys/devices/system/cpu": false,
		"/sys/devices/system/node": false,
		"/sys/block":              false,
	}
	for _, m := range adj.Mounts {
		if _, ok := wantDests[m.Destination]; ok {
			wantDests[m.Destination] = true
		}
	}
	for dst, seen := range wantDests {
		if !seen {
			t.Errorf("missing expected mount %s", dst)
		}
	}

	// Verify state file persisted.
	store := fusefs.NewStateStore(filepath.Join(root, "state"))
	st, ok := store.Lookup(pod.Uid)
	if !ok || st.CPULimit != 8 {
		t.Fatalf("persisted state mismatch: %+v, ok=%v", st, ok)
	}

	// In-place resize update.
	if _, err := p.UpdateContainer(context.Background(), pod, ctr, &api.LinuxResources{
		Cpu: &api.LinuxCPU{Quota: api.Int64(400000), Period: api.UInt64(100000)},
	}); err != nil {
		t.Fatalf("UpdateContainer: %v", err)
	}
	online, err := os.ReadFile(filepath.Join(root, "pods", podKey(pod), "sys-cpu", "online"))
	if err != nil || strings.TrimSpace(string(online)) != "0-3" {
		t.Fatalf("expected updated online 0-3, got %q err=%v", string(online), err)
	}

	// RemovePodSandbox cleans up directories and state.
	if err := p.RemovePodSandbox(context.Background(), pod); err != nil {
		t.Fatalf("RemovePodSandbox: %v", err)
	}
	if _, ok := store.Lookup(pod.Uid); ok {
		t.Fatalf("expected state deleted after RemovePodSandbox")
	}
}
