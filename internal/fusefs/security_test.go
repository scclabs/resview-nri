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
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecurityStateStoreTraversalAndSymlinkBlocked(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(base, "victim.json")
	if err := os.WriteFile(victim, []byte(`{"podUid":"victim"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	traversalUIDs := []string{
		"",
		".",
		"..",
		"../victim",
		"foo/../../victim",
		`..\victim`,
		"abc\x00def",
		"bad uid",
		strings.Repeat("a", 200),
	}
	for _, uid := range traversalUIDs {
		if err := SavePodState(stateDir, PodState{PodUID: uid, CPULimit: 1}); err == nil {
			t.Fatalf("SavePodState unexpectedly accepted unsafe PodUID %q", uid)
		}
		DeletePodState(stateDir, uid)
		if _, err := os.Stat(victim); err != nil {
			t.Fatalf("DeletePodState affected external file for PodUID %q: %v", uid, err)
		}
	}

	store := NewStateStore(stateDir)
	for _, uid := range traversalUIDs {
		if _, ok := store.Lookup(uid); ok {
			t.Fatalf("StateStore.Lookup unexpectedly accepted unsafe PodUID %q", uid)
		}
	}

	// Symlink planted inside stateDir must be rejected via Lstat.
	symlinkUID := "12345678-1234-1234-1234-123456789abc"
	if err := os.Symlink(victim, filepath.Join(stateDir, symlinkUID+".json")); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Lookup(symlinkUID); ok {
		t.Fatalf("StateStore.Lookup followed symlink in stateDir")
	}

	// Mismatched podUid inside JSON must be rejected.
	otherUID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if err := os.WriteFile(filepath.Join(stateDir, otherUID+".json"), []byte(`{"podUid":"12345678-1234-1234-1234-123456789abc"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Lookup(otherUID); ok {
		t.Fatalf("StateStore.Lookup accepted JSON with mismatched podUid")
	}
}

func TestSecurityBoundsAndFailClosedRenders(t *testing.T) {
	// Malformed huge cpuset / quota must be clamped to MaxVirtualCPUs without OOM.
	if got := ParseCPUSetCount([]byte("0-999999999")); got != MaxVirtualCPUs {
		t.Fatalf("ParseCPUSetCount huge range = %d, want %d", got, MaxVirtualCPUs)
	}
	if got := ParseCPUSetCount([]byte("-5-10")); got != 0 {
		t.Fatalf("ParseCPUSetCount negative = %d, want 0", got)
	}
	if got := ParseCPUMax([]byte("9999999999999 100")); got != MaxVirtualCPUs {
		t.Fatalf("ParseCPUMax huge = %d, want %d", got, MaxVirtualCPUs)
	}

	// Fail-closed: zero CPU count or zero MemTotal must not echo host templates.
	hostCPU := []byte("processor\t: 0\nmodel name\t: HostSecretCPU\n\n")
	if got := RenderCPUInfo(hostCPU, 0); got != nil {
		t.Fatalf("RenderCPUInfo(0) leaked host data: %q", string(got))
	}
	if got := RenderMeminfo([]byte("Buffers: 100 kB\n"), 0, 0, nil, 0, 0); got != nil {
		t.Fatalf("RenderMeminfo with MemTotal=0 leaked host data: %q", string(got))
	}

	// Procfs line injection via forged device name must be ignored.
	forged := []BlockDevice{
		{Name: "vda\n259 0 sda 999 0 0 0", Major: 252, Minor: 0},
		{Name: "../../etc/passwd", Major: 252, Minor: 1},
	}
	if out := RenderDiskstats(forged, nil, nil); len(out) != 0 {
		t.Fatalf("RenderDiskstats emitted forged device names: %q", string(out))
	}
}

func TestSecurityCgroupUIDSpoofingBlocked(t *testing.T) {
	// Container creating a nested sub-cgroup named pod<victim> must resolve to outer Pod UID.
	outer := "11111111-1111-1111-1111-111111111111"
	inner := "22222222-2222-2222-2222-222222222222"
	cg := "/kubepods.slice/kubepods-pod11111111_1111_1111_1111_111111111111.slice/cri-containerd-abc.scope/pod" + inner
	if got := ExtractPodUIDFromCgroup(cg); got != outer {
		t.Fatalf("ExtractPodUIDFromCgroup = %q, want outer %q", got, outer)
	}
	// Non-hex forged UID must be rejected.
	if got := ExtractPodUIDFromCgroup("/kubepods/podzzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz/ctr"); got != "" {
		t.Fatalf("ExtractPodUIDFromCgroup accepted non-hex UID: %q", got)
	}
}

func TestRenderDiskstatsDirectMatchesIdleDeviceGating(t *testing.T) {
	devs := []BlockDevice{
		{Name: "vda", MountDest: "/mnt/.devbox-rootdisk", Major: 252, Minor: 96, Sectors: 104857600, HwSectorSize: 512, Exclusive: true},
		{Name: "vdb", MountDest: "/mnt/.devbox-docker", Major: 252, Minor: 112, Sectors: 104857600, HwSectorSize: 512, Exclusive: true},
	}
	ioRaw := []byte("252:96 rbytes=1048576 wbytes=0 rios=12 wios=0 dbytes=0 dios=0\n")
	hostRaw := []byte("252 96 rbd6 12 0 2048 15 0 0 0 0 0 50 57 0 0 0 0 0 0\n252 112 rbd7 99 0 4096 88 77 0 2048 66 3 99 154 0 0 0 0 0 0\n")

	want := RenderDiskstats(devs, ParseIOStat(ioRaw), ParseHostDiskstats(hostRaw))
	got := RenderDiskstatsDirect(devs, ioRaw, hostRaw)
	if !bytes.Equal(got, want) {
		t.Fatalf("RenderDiskstatsDirect mismatch:\ngot:\n%s\nwant:\n%s", string(got), string(want))
	}
	// Idle exclusive vdb (252:112) must remain all-zeros.
	if !strings.Contains(string(got), "252     112 vdb 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n") {
		t.Fatalf("idle exclusive device leaked host timing:\n%s", string(got))
	}
}
