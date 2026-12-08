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
	"path/filepath"
	"testing"

	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

func benchPodCtr(i int) (*api.PodSandbox, *api.Container) {
	pod := &api.PodSandbox{
		Id:          fmt.Sprintf("sb-%d", i),
		Uid:         fmt.Sprintf("12345678-1234-1234-1234-%012x", i),
		Name:        "web",
		Namespace:   "default",
		Annotations: map[string]string{AnnotationEnablePrefix + "web": "true"},
	}
	ctr := &api.Container{
		Id:   fmt.Sprintf("ctr-%d", i),
		Name: "web",
		Linux: &api.LinuxContainer{Resources: &api.LinuxResources{
			Cpu: &api.LinuxCPU{Quota: api.Int64(400000), Period: api.UInt64(100000)},
		}},
	}
	return pod, ctr
}

func benchmarkPluginLifecycle(b *testing.B, batch int) {
	root := b.TempDir()
	w, err := fusefs.OpenSlabWriter(filepath.Join(root, fusefs.SlabFileName), 0)
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	p := &Plugin{RuntimeRoot: root, Slab: w}
	ctx := context.Background()
	update := &api.LinuxResources{Cpu: &api.LinuxCPU{Quota: api.Int64(800000), Period: api.UInt64(100000)}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := 0; j < batch; j++ {
			pod, ctr := benchPodCtr(j)
			if _, _, err := p.CreateContainer(ctx, pod, ctr); err != nil {
				b.Fatalf("CreateContainer: %v", err)
			}
			if _, err := p.UpdateContainer(ctx, pod, ctr, update); err != nil {
				b.Fatalf("UpdateContainer: %v", err)
			}
			if err := p.RemovePodSandbox(ctx, pod); err != nil {
				b.Fatalf("RemovePodSandbox: %v", err)
			}
		}
	}
}

func BenchmarkPluginLifecycle_1(b *testing.B) {
	benchmarkPluginLifecycle(b, 1)
}

func BenchmarkPluginLifecycle_100(b *testing.B) {
	benchmarkPluginLifecycle(b, 100)
}
