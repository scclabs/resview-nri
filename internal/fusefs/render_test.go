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
	"slices"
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
	// 8Gi file page cache + 2Gi /dev/shm
	cgStat := ParseMemStatCounters([]byte(fmt.Sprintf("anon %d\nfile %d\nshmem %d\nslab_reclaimable %d\nslab_unreclaimable %d\n",
		2*gi, 10*gi, 2*gi, gi/2, gi/4)))
	out := string(RenderMeminfoFromTemplate(ParseMeminfoTemplate(host), 16*gi, 12*gi, cgStat, 0, 0))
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

	stat := string(RenderStatCountersWithProcs(4, ParseCPUStatCounters([]byte("user_usec 250000\nsystem_usec 50000\n")), 10.0, 1700000000, ProcCounts{}))
	if !strings.Contains(stat, "cpu  25 0 5 3970 0 0 0 0 0 0\n") {
		t.Fatalf("unexpected aggregate cpu line:\n%s", stat)
	}
	if !strings.Contains(stat, "cpu3 ") || strings.Contains(stat, "cpu4 ") {
		t.Fatalf("expected cpu0..cpu3 only:\n%s", stat)
	}
}

func TestRenderDiskstatsDirect(t *testing.T) {
	devs := []BlockDevice{
		{Name: "vda", Major: 252, Minor: 96, Sectors: 104857600, HwSectorSize: 512, Exclusive: true},
		{Name: "vdb", Major: 252, Minor: 112, Sectors: 104857600, HwSectorSize: 512, Exclusive: true},
	}
	ioRaw := []byte("252:96 rbytes=1048576 wbytes=2097152 rios=12 wios=34 dbytes=0 dios=0\n259:0 rbytes=9999999 wbytes=9999999 rios=99 wios=99\n")
	hostDS := []byte("252 96 rbd6 12 0 2048 15 34 0 4096 42 0 50 57 0 0 0 0 0 0\n")
	out := string(RenderDiskstatsDirect(devs, ioRaw, hostDS))
	if !strings.Contains(out, "252      96 vda 12 0 2048 15 34 0 4096 42 0 50 57 0 0 0 0 0 0\n") {
		t.Fatalf("unexpected vda diskstats:\n%s", out)
	}
	if !strings.Contains(out, "252     112 vdb 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n") {
		t.Fatalf("unexpected vdb diskstats:\n%s", out)
	}
	if strings.Contains(out, "259") {
		t.Fatalf("host disk leaked into diskstats:\n%s", out)
	}
	line := string(RenderBlockStatLineDirect(devs[0], ioRaw, hostDS))
	if line != "12 0 2048 15 34 0 4096 42 0 50 57 0 0 0 0 0 0\n" {
		t.Fatalf("unexpected block stat line %q", line)
	}
}

func TestParseCPUMaxAndCPUSet(t *testing.T) {
	if got := ParseCPUMaxWithRounding([]byte("1500000 100000\n"), CPURoundingCeil); got != 15 {
		t.Fatalf("ParseCPUMax = %d, want 15", got)
	}
	if got := ParseCPUMaxWithRounding([]byte("250000 100000\n"), CPURoundingCeil); got != 3 {
		t.Fatalf("ParseCPUMax ceiling = %d, want 3", got)
	}
	if got := ParseCPUMaxWithRounding([]byte("max 100000\n"), CPURoundingCeil); got != 0 {
		t.Fatalf("ParseCPUMax unlimited = %d, want 0", got)
	}
	if got := ParseCPUSetCount([]byte("0-3,8-11\n")); got != 8 {
		t.Fatalf("ParseCPUSetCount = %d, want 8", got)
	}
}

func TestParseCPUMaxWithRoundingAndCPUSetList(t *testing.T) {
	cases := []struct {
		raw      string
		rounding CPURounding
		want     int
	}{
		{"250000 100000\n", CPURoundingCeil, 3},
		{"250000 100000\n", CPURoundingRound, 3},
		{"250000 100000\n", CPURoundingFloor, 2},
		{"240000 100000\n", CPURoundingRound, 2},
		{"260000 100000\n", CPURoundingRound, 3},
		{"50000 100000\n", CPURoundingFloor, 1},
		{"10000 100000\n", CPURoundingRound, 1},
		{"max 100000\n", CPURoundingFloor, 0},
		{"99999999900000 100000\n", CPURoundingFloor, MaxVirtualCPUs},
	}
	for _, tc := range cases {
		if got := ParseCPUMaxWithRounding([]byte(tc.raw), tc.rounding); got != tc.want {
			t.Fatalf("ParseCPUMaxWithRounding(%q, %q) = %d, want %d", tc.raw, tc.rounding, got, tc.want)
		}
	}

	gotList := ParseCPUSetList([]byte("8-10, 2, 0-3, 2, 9\n"))
	wantList := []int{0, 1, 2, 3, 8, 9, 10}
	if !slices.Equal(gotList, wantList) {
		t.Fatalf("ParseCPUSetList = %v, want %v", gotList, wantList)
	}
	if got := ParseCPUSetList([]byte("  \n")); len(got) != 0 {
		t.Fatalf("ParseCPUSetList empty = %v, want empty", got)
	}
	if got := ParseCPUSetList([]byte("0-20000\n")); len(got) != MaxVirtualCPUs {
		t.Fatalf("ParseCPUSetList cap len = %d, want %d", len(got), MaxVirtualCPUs)
	}
}

func TestRenderMeminfoNoHostLeaks(t *testing.T) {
	host := []byte(`MemTotal:       1056692016 kB
MemFree:        812345600 kB
MemAvailable:   923456780 kB
Buffers:          204800 kB
Cached:         104857600 kB
SwapCached:        12345 kB
SwapTotal:        8388608 kB
SwapFree:         4194304 kB
NFS_Unstable:         999 kB
Bounce:               888 kB
WritebackTmp:         777 kB
CommitLimit:    536734616 kB
Committed_AS:    80000000 kB
VmallocTotal:   34359738367 kB
VmallocUsed:       500000 kB
VmallocChunk:       12345 kB
Percpu:            999999 kB
HardwareCorrupted:   4096 kB
AnonHugePages:    2048000 kB
ShmemHugePages:    512000 kB
ShmemPmdMapped:    256000 kB
FileHugePages:     128000 kB
FilePmdMapped:      64000 kB
HugePages_Total:       64
HugePages_Free:        32
HugePages_Rsvd:         4
HugePages_Surp:         2
Hugepagesize:        2048 kB
Hugetlb:           131072 kB
DirectMap4k:       500000 kB
DirectMap2M:     20000000 kB
DirectMap1G:    1048576000 kB
`)
	gi := int64(1024 * 1024 * 1024)
	mi := int64(1024 * 1024)
	statRaw := []byte("anon 2147483648\nfile 4294967296\nshmem 1073741824\npercpu 8388608\nanon_thp 16777216\nshmem_thp 4194304\nfile_thp 2097152\n")
	counters := ParseMemStatCounters(statRaw)
	if counters.Percpu != 8*mi || counters.AnonTHP != 16*mi || counters.ShmemTHP != 4*mi || counters.FileTHP != 2*mi {
		t.Fatalf("ParseMemStatCounters THP/Percpu mismatch: %+v", counters)
	}
	tmpl := ParseMeminfoTemplate(host)
	outTmpl := string(RenderMeminfoFromTemplate(tmpl, 8*gi, 3*gi, counters, 2*gi, gi/2))

	checks := map[string]int64{
		"MemTotal":          8 * 1024 * 1024,
		"SwapTotal":         2 * 1024 * 1024,
		"CommitLimit":       10 * 1024 * 1024,
		"Committed_AS":      3 * 1024 * 1024,
		"VmallocUsed":       0,
		"VmallocChunk":      0,
		"NFS_Unstable":      0,
		"Bounce":            0,
		"WritebackTmp":      0,
		"Percpu":            8 * 1024,
		"HardwareCorrupted": 0,
		"AnonHugePages":     16 * 1024,
		"ShmemHugePages":    4 * 1024,
		"ShmemPmdMapped":    0,
		"FileHugePages":     2 * 1024,
		"FilePmdMapped":     0,
		"HugePages_Total":   0,
		"HugePages_Free":    0,
		"HugePages_Rsvd":    0,
		"HugePages_Surp":    0,
		"Hugetlb":           0,
		"DirectMap4k":       8 * 1024 * 1024,
		"DirectMap2M":       0,
		"DirectMap1G":       0,
	}
	for k, want := range checks {
		if got := parseMeminfoKB([]byte(outTmpl), k); got != want {
			t.Fatalf("%s = %d, want %d\nfull:\n%s", k, got, want, outTmpl)
		}
	}

	// Verify unitless HugePages_* lines do NOT carry a " kB" suffix.
	for _, line := range strings.Split(outTmpl, "\n") {
		if strings.HasPrefix(line, "HugePages_") && strings.Contains(line, "kB") {
			t.Fatalf("unitless field unexpectedly has kB suffix: %q", line)
		}
	}
}

func TestRenderCPUInfoARM64(t *testing.T) {
	arm64CPU := []byte(`processor	: 0
BogoMIPS	: 100.00
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x0
CPU part	: 0xd40
CPU revision	: 1

processor	: 1
BogoMIPS	: 100.00
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics
CPU implementer	: 0x41
CPU architecture: 8
CPU variant	: 0x0
CPU part	: 0xd40
CPU revision	: 1

Hardware	: Generic ARM64
Revision	: 0000
`)
	// Scale up from 2 host stanzas to 4 virtual CPUs and ensure trailing Hardware footer is ignored.
	out4 := string(RenderCPUInfo(arm64CPU, 4))
	if strings.Count(out4, "processor\t:") != 4 {
		t.Fatalf("expected 4 ARM64 processors, got:\n%s", out4)
	}
	if !strings.Contains(out4, "processor\t: 3\n") || !strings.Contains(out4, "CPU architecture: 8\n") || !strings.Contains(out4, "CPU part\t: 0xd40\n") {
		t.Fatalf("unexpected ARM64 cpuinfo:\n%s", out4)
	}
	if strings.Contains(out4, "Hardware") {
		t.Fatalf("non-processor trailer stanza leaked into cpuinfo:\n%s", out4)
	}

	// Scale down to 1 CPU.
	out1 := string(RenderCPUInfo(arm64CPU, 1))
	if strings.Count(out1, "processor\t:") != 1 || strings.Contains(out1, "processor\t: 1") {
		t.Fatalf("expected 1 ARM64 processor, got:\n%s", out1)
	}
}

func TestRenderStatProcsSwapsLoadAvgPressure(t *testing.T) {
	stat := string(RenderStatCountersWithProcs(2, CPUStatCounters{UserUsec: 100000, SystemUsec: 50000}, 10.0, 1700000000, ProcCounts{
		Processes:    42,
		ProcsRunning: 3,
		ProcsBlocked: 1,
	}))
	if !strings.Contains(stat, "\nprocesses 42\nprocs_running 3\nprocs_blocked 1\n") {
		t.Fatalf("unexpected ProcCounts in stat:\n%s", stat)
	}

	if got := string(RenderSwaps(0, 0)); got != "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n" {
		t.Fatalf("RenderSwaps(0,0) = %q", got)
	}
	gotSwap := string(RenderSwaps(1024*1024*1024, 256*1024*1024))
	wantSwap := "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/swap\t\t\t\tpartition\t1048576\t\t262144\t\t-2\n"
	if gotSwap != wantSwap {
		t.Fatalf("RenderSwaps = %q, want %q", gotSwap, wantSwap)
	}

	gotLA := string(RenderLoadAvg(1.256, 0.5, 0.123, 2, 18, 4321))
	if gotLA != "1.26 0.50 0.12 2/18 4321\n" {
		t.Fatalf("RenderLoadAvg = %q", gotLA)
	}

	if got := string(RenderPressure(nil, true)); got != "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n" {
		t.Fatalf("RenderPressure empty cpu = %q", got)
	}
	if got := string(RenderPressure([]byte("garbage"), false)); got != "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n" {
		t.Fatalf("RenderPressure invalid mem = %q", got)
	}
	rawPSI := []byte("  some avg10=1.20 avg60=0.50 avg300=0.10 total=999\nfull avg10=0.10 avg60=0.05 avg300=0.01 total=10  \n")
	wantPSI := "some avg10=1.20 avg60=0.50 avg300=0.10 total=999\nfull avg10=0.10 avg60=0.05 avg300=0.01 total=10\n"
	if got := string(RenderPressure(rawPSI, false)); got != wantPSI {
		t.Fatalf("RenderPressure valid = %q, want %q", got, wantPSI)
	}
}

func TestParseIOStatForDevicesMultiPrefixLine(t *testing.T) {
	raw := []byte(
		"252:80 252:0 252:16 252:64 rbytes=0 wbytes=8388608 rios=0 wios=8 dbytes=0 dios=0\n" +
			"252:48 rbytes=8192 wbytes=16777216 rios=2 wios=16 dbytes=0 dios=0\n" +
			"8:0 rbytes=356352 wbytes=0 rios=13 wios=0 dbytes=0 dios=0\n",
	)
	devs := []BlockDevice{
		{Name: "vda", Major: 252, Minor: 48},
		{Name: "vdb", Major: 252, Minor: 64},
	}
	out := make([]IOStatEntry, len(devs))
	ParseIOStatForDevices(raw, devs, out)

	if out[0].RBytes != 8192 || out[0].WBytes != 16777216 || out[0].RIos != 2 || out[0].WIos != 16 {
		t.Fatalf("vda io.stat mismatch: %+v", out[0])
	}
	if out[1].WBytes != 8388608 || out[1].WIos != 8 {
		t.Fatalf("vdb io.stat mismatch (multi-prefix line): %+v", out[1])
	}
}

func TestRenderCPUInfoHostOfflineCoreIDLookup(t *testing.T) {
	// Simulate host /proc/cpuinfo where cores 1, 3, 5, 7 are offline so stanza
	// slice indices (0..3) do NOT match processor IDs (0, 2, 4, 8).
	hostCPU := []byte(
		"processor\t: 0\nmodel name\t: Core-0\napicid\t\t: 0\nphysical id\t: 0\nsiblings\t: 4\ncore id\t\t: 0\ncpu cores\t: 4\n\n" +
			"processor\t: 2\nmodel name\t: Core-2\napicid\t\t: 4\nphysical id\t: 0\nsiblings\t: 4\ncore id\t\t: 2\ncpu cores\t: 4\n\n" +
			"processor\t: 4\nmodel name\t: Core-4\napicid\t\t: 8\nphysical id\t: 1\nsiblings\t: 4\ncore id\t\t: 0\ncpu cores\t: 4\n\n" +
			"processor\t: 8\nmodel name\t: Core-8\napicid\t\t: 16\nphysical id\t: 1\nsiblings\t: 4\ncore id\t\t: 4\ncpu cores\t: 4\n\n",
	)
	layout := &CPUInfoLayout{
		HostIDs:  []int{2, 8, 99}, // 99 is absent -> falls back to first stanza (Core-0)
		PhysID:   []string{"0", "1", "0"},
		CoreID:   []string{"0", "0", "1"},
		Siblings: []int{1, 1, 1},
		Cores:    []int{1, 1, 1},
	}
	out := string(RenderCPUInfoHost(hostCPU, layout))
	if !strings.Contains(out, "processor\t: 0\nmodel name\t: Core-2\napicid\t\t: 4\n") {
		t.Fatalf("virtual CPU 0 should map to host processor 2 (Core-2, apicid 4), got:\n%s", out)
	}
	if !strings.Contains(out, "processor\t: 1\nmodel name\t: Core-8\napicid\t\t: 16\n") {
		t.Fatalf("virtual CPU 1 should map to host processor 8 (Core-8, apicid 16), got:\n%s", out)
	}
	if !strings.Contains(out, "processor\t: 2\nmodel name\t: Core-0\napicid\t\t: 0\n") {
		t.Fatalf("absent processor ID 99 should fall back to first stanza (Core-0), got:\n%s", out)
	}
}
