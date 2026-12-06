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
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractPodUIDFromCgroup(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{
			in:   "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-abcd.scope",
			want: "12345678-1234-1234-1234-123456789abc",
		},
		{
			in:   "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-abcd.scope",
			want: "12345678-1234-1234-1234-123456789abc",
		},
		{
			in:   "/kubepods/burstable/pod12345678-1234-1234-1234-123456789abc/abcdef",
			want: "12345678-1234-1234-1234-123456789abc",
		},
		{
			in:   "/system.slice/containerd.service",
			want: "",
		},
	}
	for _, tc := range cases {
		if got := ExtractPodUIDFromCgroup(tc.in); got != tc.want {
			t.Errorf("ExtractPodUIDFromCgroup(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRenderMeminfoWithPageCacheAndShmem(t *testing.T) {
	host := []byte("MemTotal:       1048576000 kB\nMemFree:        800000000 kB\nMemAvailable:   900000000 kB\nBuffers:        10000 kB\nCached:         100000000 kB\nShmem:          200000 kB\nSwapTotal:      8388608 kB\nSwapFree:       8388608 kB\nSReclaimable:   100000 kB\nSUnreclaim:     100000 kB\n")
	gi := int64(1024 * 1024 * 1024)
	cgStat := map[string]int64{
		"anon":               2 * gi,
		"file":               10 * gi, // 8Gi file page cache + 2Gi /dev/shm
		"shmem":              2 * gi,
		"slab_reclaimable":   gi / 2,
		"slab_unreclaimable": gi / 4,
	}
	out := string(RenderMeminfo(host, 16*gi, 12*gi, cgStat, 0, 0))
	if got := parseMeminfoKB([]byte(out), "MemTotal"); got != 16*1024*1024 {
		t.Fatalf("MemTotal = %d, want %d", got, 16*1024*1024)
	}
	if got := parseMeminfoKB([]byte(out), "MemFree"); got != 4*1024*1024 {
		t.Fatalf("MemFree = %d, want %d", got, 4*1024*1024)
	}
	if got := parseMeminfoKB([]byte(out), "Cached"); got != 8*1024*1024 {
		t.Fatalf("Cached = %d, want %d", got, 8*1024*1024)
	}
	if got := parseMeminfoKB([]byte(out), "Shmem"); got != 2*1024*1024 {
		t.Fatalf("Shmem = %d, want %d", got, 2*1024*1024)
	}
	// MemAvailable = 4Gi free + 8Gi reclaimable file cache + 0.5Gi slab_reclaimable = 12.5Gi
	wantAvail := int64(12*1024*1024 + 512*1024)
	if got := parseMeminfoKB([]byte(out), "MemAvailable"); got != wantAvail {
		t.Fatalf("MemAvailable = %d, want %d", got, wantAvail)
	}
	if got := parseMeminfoKB([]byte(out), "SwapTotal"); got != 0 {
		t.Fatalf("SwapTotal = %d, want 0", got)
	}
}

func TestRenderCPUInfoAndStat(t *testing.T) {
	hostCPU := []byte("processor\t: 0\nphysical id\t: 0\nsiblings\t: 64\ncore id\t\t: 0\ncpu cores\t: 32\nmodel name\t: Xeon\n\nprocessor\t: 1\nphysical id\t: 1\nsiblings\t: 64\ncore id\t\t: 0\ncpu cores\t: 32\nmodel name\t: Xeon\n\n")
	out := string(RenderCPUInfo(hostCPU, 4))
	if strings.Count(out, "processor\t:") != 4 {
		t.Fatalf("expected 4 processors, got:\n%s", out)
	}
	if !strings.Contains(out, "processor\t: 3\n") || !strings.Contains(out, "cpu cores\t: 4\n") || !strings.Contains(out, "siblings\t: 4\n") {
		t.Fatalf("unexpected cpuinfo output:\n%s", out)
	}

	stat := string(RenderStat(4, map[string]int64{"user_usec": 250000, "system_usec": 50000}, 10.0, 1700000000))
	if !strings.Contains(stat, "cpu  25 0 5 3970 0 0 0 0 0 0\n") {
		t.Fatalf("unexpected aggregate cpu line:\n%s", stat)
	}
	if !strings.Contains(stat, "cpu3 ") || strings.Contains(stat, "cpu4 ") {
		t.Fatalf("expected cpu0..cpu3 only:\n%s", stat)
	}
}

func TestRenderDiskstatsAndStateStore(t *testing.T) {
	devs := []BlockDevice{
		{Name: "vda", MountDest: "/mnt/.devbox-rootdisk", Major: 252, Minor: 96, Sectors: 104857600, HwSectorSize: 512, Exclusive: true},
		{Name: "vdb", MountDest: "/mnt/.devbox-docker", Major: 252, Minor: 112, Sectors: 104857600, HwSectorSize: 512, Exclusive: true},
	}
	ioStat := ParseIOStat([]byte("252:96 rbytes=1048576 wbytes=2097152 rios=12 wios=34 dbytes=0 dios=0\n259:0 rbytes=9999999 wbytes=9999999 rios=99 wios=99\n"))
	hostDS := ParseHostDiskstats([]byte("252 96 rbd6 12 0 2048 15 34 0 4096 42 0 50 57 0 0 0 0 0 0\n"))
	out := string(RenderDiskstats(devs, ioStat, hostDS))
	if !strings.Contains(out, "252      96 vda 12 0 2048 15 34 0 4096 42 0 50 57 0 0 0 0 0 0\n") {
		t.Fatalf("unexpected vda diskstats:\n%s", out)
	}
	if !strings.Contains(out, "252     112 vdb 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n") {
		t.Fatalf("unexpected vdb diskstats:\n%s", out)
	}
	if strings.Contains(out, "259") {
		t.Fatalf("host disk leaked into diskstats:\n%s", out)
	}

	dir := t.TempDir()
	st := PodState{PodUID: "12345678-1234-1234-1234-123456789abc", PodKey: "test", CPULimit: 4, BlockDevices: devs}
	if err := SavePodState(dir, st); err != nil {
		t.Fatalf("SavePodState: %v", err)
	}
	store := NewStateStore(dir)
	got, ok := store.Lookup(st.PodUID)
	if !ok || len(got.BlockDevices) != 2 || got.CPULimit != 4 {
		t.Fatalf("StateStore.Lookup got (%+v, %v)", got, ok)
	}
	DeletePodState(dir, st.PodUID)
	if _, ok := store.Lookup(st.PodUID); ok {
		t.Fatalf("expected deleted state to disappear")
	}
	_ = filepath.Join(dir, "x")
}

func TestParseCPUMaxAndCPUSet(t *testing.T) {
	if got := ParseCPUMax([]byte("1500000 100000\n")); got != 15 {
		t.Fatalf("ParseCPUMax = %d, want 15", got)
	}
	if got := ParseCPUMax([]byte("250000 100000\n")); got != 3 {
		t.Fatalf("ParseCPUMax ceiling = %d, want 3", got)
	}
	if got := ParseCPUMax([]byte("max 100000\n")); got != 0 {
		t.Fatalf("ParseCPUMax unlimited = %d, want 0", got)
	}
	if got := ParseCPUSetCount([]byte("0-3,8-11\n")); got != 8 {
		t.Fatalf("ParseCPUSetCount = %d, want 8", got)
	}
}
