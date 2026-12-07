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
	"sync"
	"testing"
	"time"
)

func TestParseCPURoundingAndViewScope(t *testing.T) {
	if got := ParseCPURounding("ceil"); got != CPURoundingCeil {
		t.Fatalf("ParseCPURounding(ceil) = %q", got)
	}
	if got := ParseCPURounding(" ROUND "); got != CPURoundingRound {
		t.Fatalf("ParseCPURounding(ROUND) = %q", got)
	}
	if got := ParseCPURounding("floor"); got != CPURoundingFloor {
		t.Fatalf("ParseCPURounding(floor) = %q", got)
	}
	if got := ParseCPURounding("unknown"); got != CPURoundingCeil {
		t.Fatalf("ParseCPURounding(unknown) = %q", got)
	}

	if got := ParseViewScope("container"); got != ViewScopeContainer {
		t.Fatalf("ParseViewScope(container) = %q", got)
	}
	if got := ParseViewScope(" POD "); got != ViewScopePod {
		t.Fatalf("ParseViewScope(POD) = %q", got)
	}
	if got := ParseViewScope("bad"); got != ViewScopePod {
		t.Fatalf("ParseViewScope(bad) = %q", got)
	}
}

func TestIsValidContainerID(t *testing.T) {
	valid := []string{
		"a",
		"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		"ctr_1.test-name",
		strings.Repeat("x", 128),
	}
	for _, id := range valid {
		if !IsValidContainerID(id) {
			t.Errorf("IsValidContainerID(%q) = false, want true", id)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"foo..bar",
		"a/b",
		"a b",
		strings.Repeat("x", 129),
	}
	for _, id := range invalid {
		if IsValidContainerID(id) {
			t.Errorf("IsValidContainerID(%q) = true, want false", id)
		}
	}
}

func TestExtractContainerIDFromCgroup(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{
			in:   "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-abcdef0123456789.scope",
			want: "abcdef0123456789",
		},
		{
			in:   "/kubepods/burstable/pod12345678-1234-1234-1234-123456789abc/abcdef0123456789",
			want: "abcdef0123456789",
		},
		{
			in:   "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice/crio-abcdef0123456789.scope",
			want: "abcdef0123456789",
		},
		{
			in:   "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice/crio-conmon-abcdef0123456789.scope",
			want: "",
		},
		{
			in:   "/kubepods/pod12345678-1234-1234-1234-123456789abc/crio-abcdef0123456789",
			want: "abcdef0123456789",
		},
		{
			in:   "/kubepods/pod12345678-1234-1234-1234-123456789abc/crio-conmon-abcdef0123456789",
			want: "",
		},
		{
			// Anti-spoofing: nested container inside outer container resolves to outer ID.
			in:   "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-outerctr123.scope/kubepods.slice/kubepods-pod99999999_9999_9999_9999_999999999999.slice/cri-containerd-spoofctr999.scope",
			want: "outerctr123",
		},
		{
			// DinD / systemd child slice inside container still resolves to outer container ID.
			in:   "/kubepods/burstable/pod12345678-1234-1234-1234-123456789abc/outerdind/docker/innerctr",
			want: "outerdind",
		},
		{
			in:   "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice",
			want: "",
		},
		{
			in:   "/system.slice/cri-containerd-abcdef0123456789.scope",
			want: "",
		},
		{
			in:   "/kubepods/pod12345678-1234-1234-1234-123456789abc/bad..id",
			want: "",
		},
	}
	for _, tc := range cases {
		if got := ExtractContainerIDFromCgroup(tc.in); got != tc.want {
			t.Errorf("ExtractContainerIDFromCgroup(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestStateStoreLookupContainerAndCount(t *testing.T) {
	var nilStore *StateStore
	if got := nilStore.Count(); got != 0 {
		t.Fatalf("nil StateStore.Count() = %d, want 0", got)
	}
	if got := NewStateStore(filepath.Join(t.TempDir(), "missing")).Count(); got != 0 {
		t.Fatalf("missing dir Count() = %d, want 0", got)
	}

	dir := t.TempDir()
	// Non-json files and subdirectories must not be counted.
	if err := os.WriteFile(filepath.Join(dir, "ignore.tmp"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir.json"), 0o700); err != nil {
		t.Fatal(err)
	}

	podUID := "12345678-1234-1234-1234-123456789abc"
	devsPod := []BlockDevice{{Name: "vda", Major: 252, Minor: 16}}
	devsCtr := []BlockDevice{{Name: "vda", Major: 252, Minor: 32}}
	st := PodState{
		PodUID:       podUID,
		PodKey:       "p-0123456789abcdef",
		ContainerID:  "legacy-ctr",
		StartTimeNS:  1700000000000000000,
		CPULimit:     4,
		BlockDevices: devsPod,
		Containers: map[string]ContainerState{
			"ctr-app": {
				ContainerID:      "ctr-app",
				ContainerName:    "app",
				ContainerKey:     "c-1111222233334444",
				StartTimeNS:      1700000010000000000,
				CPULimit:         2,
				CPUOverride:      6,
				MemOverrideBytes: 4 << 30,
				CPURounding:      CPURoundingFloor,
				Scope:            ViewScopeContainer,
				BlockDevices:     devsCtr,
			},
		},
	}
	if err := SavePodState(dir, st); err != nil {
		t.Fatalf("SavePodState: %v", err)
	}

	store := NewStateStore(dir)
	if got := store.Count(); got != 1 {
		t.Fatalf("Count() = %d, want 1", got)
	}

	gotApp, ok := store.LookupContainer(podUID, "ctr-app")
	if !ok || gotApp.ContainerName != "app" || gotApp.CPUOverride != 6 || gotApp.Scope != ViewScopeContainer || len(gotApp.BlockDevices) != 1 || gotApp.BlockDevices[0].Minor != 32 {
		t.Fatalf("LookupContainer(ctr-app) = (%+v, %v)", gotApp, ok)
	}

	// Unknown containerID falls back to top-level PodState (DinD sibling / legacy compatibility).
	gotSib, ok := store.LookupContainer(podUID, "dind-sibling")
	if !ok || gotSib.ContainerID != "legacy-ctr" || gotSib.CPULimit != 4 || len(gotSib.BlockDevices) != 1 || gotSib.BlockDevices[0].Minor != 16 {
		t.Fatalf("LookupContainer(dind-sibling) = (%+v, %v)", gotSib, ok)
	}

	if _, ok := store.LookupContainer("00000000-0000-0000-0000-000000000000", "ctr-app"); ok {
		t.Fatalf("expected LookupContainer miss for unknown pod")
	}
}

func TestStateStoreAtomicReplaceSameMtimeAndCloneIsolation(t *testing.T) {
	dir := t.TempDir()
	store := NewStateStore(dir)
	podUID := "abcdef01-2345-6789-abcd-ef0123456789"
	statePath := filepath.Join(dir, podUID+".json")
	fixedTime := time.Unix(1700000123, 0)

	st1 := PodState{
		PodUID:       podUID,
		PodKey:       "p-aaaabbbbccccdddd",
		ContainerID:  "ctr-a",
		StartTimeNS:  1700000000000000000,
		CPULimit:     2,
		BlockDevices: []BlockDevice{{Name: "vda", Major: 252, Minor: 16}},
		Containers: map[string]ContainerState{
			"ctr-a": {
				ContainerID:   "ctr-a",
				ContainerName: "appA",
				ContainerKey:  "c-1111222233334444",
				StartTimeNS:   1700000000000000000,
				CPULimit:      2,
				BlockDevices:  []BlockDevice{{Name: "vda", Major: 252, Minor: 16}},
			},
		},
	}
	if err := SavePodState(dir, st1); err != nil {
		t.Fatalf("SavePodState st1: %v", err)
	}
	if err := os.Chtimes(statePath, fixedTime, fixedTime); err != nil {
		t.Fatalf("Chtimes st1: %v", err)
	}
	fi1, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}

	cs1, ok := store.LookupContainer(podUID, "ctr-a")
	if !ok || cs1.ContainerName != "appA" || cs1.CPULimit != 2 {
		t.Fatalf("initial LookupContainer = (%+v, %v)", cs1, ok)
	}

	// Replace atomically with identical mtime AND identical byte size so only inode differs.
	st2 := PodState{
		PodUID:       podUID,
		PodKey:       "p-aaaabbbbccccdddd",
		ContainerID:  "ctr-a",
		StartTimeNS:  1700000000000000000,
		CPULimit:     4,
		BlockDevices: []BlockDevice{{Name: "vda", Major: 252, Minor: 16}},
		Containers: map[string]ContainerState{
			"ctr-a": {
				ContainerID:   "ctr-a",
				ContainerName: "appB",
				ContainerKey:  "c-1111222233334444",
				StartTimeNS:   1700000000000000000,
				CPULimit:      4,
				BlockDevices:  []BlockDevice{{Name: "vda", Major: 252, Minor: 16}},
			},
		},
	}
	if err := SavePodState(dir, st2); err != nil {
		t.Fatalf("SavePodState st2: %v", err)
	}
	if err := os.Chtimes(statePath, fixedTime, fixedTime); err != nil {
		t.Fatalf("Chtimes st2: %v", err)
	}
	fi2, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if fi1.Size() != fi2.Size() || fi1.ModTime() != fi2.ModTime() {
		t.Fatalf("expected identical size & mtime for jiffy inode test: (%d,%v) vs (%d,%v)",
			fi1.Size(), fi1.ModTime(), fi2.Size(), fi2.ModTime())
	}

	cs2, ok := store.LookupContainer(podUID, "ctr-a")
	if !ok || cs2.ContainerName != "appB" || cs2.CPULimit != 4 {
		t.Fatalf("expected cache invalidation on inode change with same mtime/size, got (%+v, %v)", cs2, ok)
	}

	// Replace again keeping the same mtime while adding a second container (size also changes).
	st3 := st2
	st3.Containers = map[string]ContainerState{
		"ctr-a": st2.Containers["ctr-a"],
		"ctr-b": {
			ContainerID:   "ctr-b",
			ContainerName: "side",
			ContainerKey:  "c-5555666677778888",
			StartTimeNS:   1700000005000000000,
			CPULimit:      6,
		},
	}
	if err := SavePodState(dir, st3); err != nil {
		t.Fatalf("SavePodState st3: %v", err)
	}
	if err := os.Chtimes(statePath, fixedTime, fixedTime); err != nil {
		t.Fatalf("Chtimes st3: %v", err)
	}
	if csB, ok := store.LookupContainer(podUID, "ctr-b"); !ok || csB.ContainerName != "side" || csB.CPULimit != 6 {
		t.Fatalf("expected ctr-b after same-mtime replace, got (%+v, %v)", csB, ok)
	}

	// Mutating returned PodState.Containers and BlockDevices must not mutate cached state.
	got, ok := store.Lookup(podUID)
	if !ok {
		t.Fatal("expected Lookup hit")
	}
	got.Containers["ctr-a"] = ContainerState{ContainerID: "ctr-a", CPULimit: 99}
	delete(got.Containers, "ctr-b")
	got.Containers["injected"] = ContainerState{ContainerID: "injected", CPULimit: 77}
	got.BlockDevices[0].Minor = 999

	got2, ok := store.Lookup(podUID)
	if !ok || len(got2.Containers) != 2 || got2.Containers["ctr-a"].CPULimit != 4 || got2.Containers["ctr-b"].CPULimit != 6 || got2.BlockDevices[0].Minor != 16 {
		t.Fatalf("cached PodState was mutated by caller: %+v ok=%v", got2, ok)
	}
	if _, injected := got2.Containers["injected"]; injected {
		t.Fatalf("injected container leaked into StateStore cache: %+v", got2.Containers)
	}

	// Mutating ContainerState.BlockDevices returned by LookupContainer must not mutate cached state.
	csMut, ok := store.LookupContainer(podUID, "ctr-a")
	if !ok || len(csMut.BlockDevices) != 1 {
		t.Fatalf("LookupContainer(ctr-a) = (%+v, %v)", csMut, ok)
	}
	csMut.BlockDevices[0].Minor = 888
	csCheck, ok := store.LookupContainer(podUID, "ctr-a")
	if !ok || csCheck.BlockDevices[0].Minor != 16 {
		t.Fatalf("cached ContainerState.BlockDevices mutated: %+v ok=%v", csCheck, ok)
	}

	// Concurrent Lookup, LookupContainer, caller mutations, and SavePodState under -race.
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 40 {
				if st, ok := store.Lookup(podUID); ok && st.Containers != nil {
					st.Containers["mut"] = ContainerState{ContainerID: "mut", CPULimit: id*100 + i}
					if len(st.BlockDevices) > 0 {
						st.BlockDevices[0].Minor = uint32(i)
					}
				}
				if cs, ok := store.LookupContainer(podUID, "ctr-a"); ok && len(cs.BlockDevices) > 0 {
					cs.BlockDevices[0].Minor = uint32(id + i)
				}
				if id == 0 && i%10 == 0 {
					upd := st3
					upd.CPULimit = 4 + i
					upd.Containers = map[string]ContainerState{
						"ctr-a": {
							ContainerID:   "ctr-a",
							ContainerName: fmt.Sprintf("app-%d", i),
							CPULimit:      4,
							BlockDevices:  []BlockDevice{{Name: "vda", Major: 252, Minor: 16}},
						},
						"ctr-b": st3.Containers["ctr-b"],
					}
					_ = SavePodState(dir, upd)
				}
			}
		}(g)
	}
	wg.Wait()
}
