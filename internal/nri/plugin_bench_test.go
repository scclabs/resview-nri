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
	"testing"

	"github.com/containerd/nri/pkg/api"
)

func setupFakeHostSysCPU(t testing.TB) string {
	dir := t.TempDir()
	vuln := filepath.Join(dir, "vulnerabilities")
	cache0 := filepath.Join(dir, "cpu0", "cache", "index0")
	cache3 := filepath.Join(dir, "cpu0", "cache", "index3")
	freq := filepath.Join(dir, "cpu0", "cpufreq")
	for _, d := range []string{vuln, cache0, cache3, freq} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(vuln, "spectre_v2"), []byte("Mitigation: Enhanced / Automatic IBRS\n"), 0o444)
	_ = os.WriteFile(filepath.Join(cache0, "level"), []byte("1\n"), 0o444)
	_ = os.WriteFile(filepath.Join(cache0, "size"), []byte("48K\n"), 0o444)
	_ = os.WriteFile(filepath.Join(cache3, "level"), []byte("3\n"), 0o444)
	_ = os.WriteFile(filepath.Join(cache3, "size"), []byte("107520K\n"), 0o444)
	_ = os.WriteFile(filepath.Join(freq, "cpuinfo_max_freq"), []byte("3800000\n"), 0o444)
	return dir
}

func benchmarkPluginLifecycle(b *testing.B, batch int) {
	hostSysCPU := setupFakeHostSysCPU(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		root := b.TempDir()
		p := &Plugin{RuntimeRoot: root, HostSysCPU: hostSysCPU}
		b.StartTimer()
		for j := 0; j < batch; j++ {
			uid := fmt.Sprintf("12345678-1234-1234-1234-%012x", j)
			pod := &api.PodSandbox{
				Id:        fmt.Sprintf("sb-%d", j),
				Uid:       uid,
				Name:      "devbox",
				Namespace: "default",
				Annotations: map[string]string{
					AnnotationEnablePrefix + "devbox": "true",
				},
			}
			ctr := &api.Container{
				Id:   fmt.Sprintf("ctr-%d", j),
				Name: "devbox",
				Linux: &api.LinuxContainer{
					Resources: &api.LinuxResources{
						Cpu: &api.LinuxCPU{
							Quota:  api.Int64(400000),
							Period: api.UInt64(100000),
						},
					},
				},
			}
			if _, _, err := p.CreateContainer(ctx, pod, ctr); err != nil {
				b.Fatalf("CreateContainer: %v", err)
			}
			if _, err := p.UpdateContainer(ctx, pod, ctr, &api.LinuxResources{
				Cpu: &api.LinuxCPU{Quota: api.Int64(800000), Period: api.UInt64(100000)},
			}); err != nil {
				b.Fatalf("UpdateContainer: %v", err)
			}
			if err := p.RemovePodSandbox(ctx, pod); err != nil {
				b.Fatalf("RemovePodSandbox: %v", err)
			}
		}
	}
}

func BenchmarkPluginLifecycle_1(b *testing.B) {
	hostSysCPU := setupFakeHostSysCPU(b)
	root := b.TempDir()
	p := &Plugin{RuntimeRoot: root, HostSysCPU: hostSysCPU}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		uid := fmt.Sprintf("12345678-1234-1234-1234-%012x", i)
		pod := &api.PodSandbox{
			Id:        fmt.Sprintf("sb-%d", i),
			Uid:       uid,
			Name:      "devbox",
			Namespace: "default",
			Annotations: map[string]string{
				AnnotationEnablePrefix + "devbox": "true",
			},
		}
		ctr := &api.Container{
			Id:   fmt.Sprintf("ctr-%d", i),
			Name: "devbox",
			Linux: &api.LinuxContainer{
				Resources: &api.LinuxResources{
					Cpu: &api.LinuxCPU{
						Quota:  api.Int64(400000),
						Period: api.UInt64(100000),
					},
				},
			},
		}
		if _, _, err := p.CreateContainer(ctx, pod, ctr); err != nil {
			b.Fatalf("CreateContainer: %v", err)
		}
		if _, err := p.UpdateContainer(ctx, pod, ctr, &api.LinuxResources{
			Cpu: &api.LinuxCPU{Quota: api.Int64(800000), Period: api.UInt64(100000)},
		}); err != nil {
			b.Fatalf("UpdateContainer: %v", err)
		}
		if err := p.RemovePodSandbox(ctx, pod); err != nil {
			b.Fatalf("RemovePodSandbox: %v", err)
		}
	}
}

func BenchmarkPluginLifecycle_100(b *testing.B) {
	benchmarkPluginLifecycle(b, 100)
}
