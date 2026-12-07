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
	"os"
	"path/filepath"
	"strings"
	"testing"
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
