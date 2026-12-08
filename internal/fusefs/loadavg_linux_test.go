//go:build linux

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

package fusefs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSampleCgroupProcessesDepthAndStates(t *testing.T) {
	if _, _, _, _, ok := SampleCgroupProcesses(filepath.Join(t.TempDir(), "does-not-exist")); ok {
		t.Fatalf("expected ok=false for missing cgroup dir")
	}

	root := t.TempDir()
	cg := filepath.Join(root, "pod")
	proc := filepath.Join(root, "proc")
	depth1 := filepath.Join(cg, "ctr1")
	depth2 := filepath.Join(depth1, "sub")
	depth3 := filepath.Join(depth2, "leaf")
	depth4 := filepath.Join(depth3, "too-deep")
	for _, d := range []string{cg, depth1, depth2, depth3, depth4, proc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Depth 0: empty cgroup.threads (common in pod-level cgroup v2).
	if err := os.WriteFile(filepath.Join(cg, "cgroup.threads"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// Depth 1: cgroup.threads has 101 (running), 102 (blocked); cgroup.procs has 999 which must be ignored when cgroup.threads exists.
	if err := os.WriteFile(filepath.Join(depth1, "cgroup.threads"), []byte("101\n102\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(depth1, "cgroup.procs"), []byte("999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Depth 2: no cgroup.threads -> falls back to cgroup.procs (201 sleeping).
	if err := os.WriteFile(filepath.Join(depth2, "cgroup.procs"), []byte("201\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Depth 3: cgroup.threads with 301 (running).
	if err := os.WriteFile(filepath.Join(depth3, "cgroup.threads"), []byte("301\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Depth 4: beyond maxCgroupWalkDepth (3), must NOT be sampled.
	if err := os.WriteFile(filepath.Join(depth4, "cgroup.threads"), []byte("401\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	stats := map[uint32]string{
		101: "101 (worker ) 1) R 1 101 101 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1\n",
		102: "102 (disk io) D 1 102 102 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1\n",
		201: "201 (sleep) S 1 201 201 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1\n",
		301: "301 (leaf) R 1 301 301 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1\n",
		401: "401 (deep) R 1 401 401 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1\n",
		999: "999 (ignored) R 1 999 999 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1\n",
	}
	for pid, content := range stats {
		pdir := filepath.Join(proc, fmt.Sprintf("%d", pid))
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "stat"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	running, blocked, total, lastPID, ok := sampleCgroupProcessesWithProc(cg, proc)
	if !ok {
		t.Fatalf("expected ok=true")
	}
	if running != 2 || blocked != 1 || total != 4 || lastPID != 301 {
		t.Fatalf("got (running=%d, blocked=%d, total=%d, lastPID=%d), want (2, 1, 4, 301)",
			running, blocked, total, lastPID)
	}
}

func TestSampleCgroupProcessesBounded(t *testing.T) {
	root := t.TempDir()
	cg := filepath.Join(root, "cg")
	proc := filepath.Join(root, "proc")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for tid := 1; tid <= maxSampledTIDs+100; tid++ {
		fmt.Fprintf(&b, "%d\n", tid)
		pdir := filepath.Join(proc, fmt.Sprintf("%d", tid))
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "stat"), []byte(fmt.Sprintf("%d (t) R 1\n", tid)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cg, "cgroup.threads"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	running, _, total, _, ok := sampleCgroupProcessesWithProc(cg, proc)
	if !ok {
		t.Fatalf("expected ok=true")
	}
	if running != maxSampledTIDs || total != maxSampledTIDs {
		t.Fatalf("got running=%d total=%d, want bounded at %d", running, total, maxSampledTIDs)
	}
}
