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

// writeFakeSysfs builds a host with 8 CPUs: 2 sockets (= 2 NUMA nodes) x 2
// cores x 2 SMT threads. Host CPU h lives on socket h/4, core (h/2)%2.
func writeFakeSysfs(t testing.TB) string {
	t.Helper()
	root := t.TempDir()
	w := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("devices/system/cpu/online", "0-7\n")
	for h := range 8 {
		pkg, core := h/4, (h/2)%2
		base := fmt.Sprintf("devices/system/cpu/cpu%d/", h)
		sib := fmt.Sprintf("%d-%d", h&^1, h|1)
		pkgList := fmt.Sprintf("%d-%d", pkg*4, pkg*4+3)
		w(base+"topology/physical_package_id", fmt.Sprintf("%d\n", pkg))
		w(base+"topology/die_id", "0\n")
		w(base+"topology/core_id", fmt.Sprintf("%d\n", core))
		w(base+"topology/thread_siblings_list", sib+"\n")
		w(base+"topology/core_cpus_list", sib+"\n")
		w(base+"topology/core_siblings_list", pkgList+"\n")
		w(base+"topology/package_cpus_list", pkgList+"\n")
		w(base+"topology/die_cpus_list", pkgList+"\n")
		w(base+"cache/index0/level", "1\n")
		w(base+"cache/index0/type", "Data\n")
		w(base+"cache/index0/size", "48K\n")
		w(base+"cache/index0/id", fmt.Sprintf("%d\n", h/2))
		w(base+"cache/index0/shared_cpu_list", sib+"\n")
		w(base+"cache/index3/level", "3\n")
		w(base+"cache/index3/type", "Unified\n")
		w(base+"cache/index3/size", "32768K\n")
		w(base+"cache/index3/id", fmt.Sprintf("%d\n", pkg))
		w(base+"cache/index3/shared_cpu_list", pkgList+"\n")
		w(base+"cpufreq/cpuinfo_max_freq", "3000000\n")
	}
	w("devices/system/cpu/vulnerabilities/meltdown", "Not affected\n")
	w("devices/system/cpu/vulnerabilities/spectre_v2", "Mitigation: Retpolines\n")
	w("devices/system/node/node0/cpulist", "0-3\n")
	w("devices/system/node/node0/distance", "10 21\n")
	w("devices/system/node/node1/cpulist", "4-7\n")
	w("devices/system/node/node1/distance", "21 10\n")
	return root
}

func testView(t testing.TB, sysRoot string, rec ContainerRecord) *slotView {
	t.Helper()
	h := NewHostSysfs(sysRoot)
	sr := &SlotRecord{Slot: 7, Gen: 3, Seq: 2, Rec: rec}
	return &slotView{sr: sr, cpu: buildCPUView(h, &sr.Rec, 8)}
}

func rootDyn(v *slotView) dynNode {
	d, _ := decodeDyn(encodeDyn(v.sr.Slot, v.sr.Gen, 0, tCtrDir, 0))
	return d
}

// walk resolves a slash-separated path below the container directory.
func walk(t testing.TB, v *slotView, path string) (dynNode, vfsEntry) {
	t.Helper()
	d := rootDyn(v)
	var e vfsEntry
	for _, part := range strings.Split(path, "/") {
		var ok bool
		e, ok = v.lookup(d, part)
		if !ok {
			t.Fatalf("lookup %q (in %q) failed", part, path)
		}
		d, _ = decodeDyn(e.id)
		if !v.validNode(d) {
			t.Fatalf("node for %q not valid", path)
		}
	}
	return d, e
}

func readPath(t testing.TB, v *slotView, path string) string {
	t.Helper()
	d, e := walk(t, v, path)
	if e.dir {
		t.Fatalf("%s is a directory", path)
	}
	return string(v.render(d))
}

func listNames(v *slotView, d dynNode) []string {
	var out []string
	for _, e := range v.list(d) {
		out = append(out, e.name)
	}
	return out
}

func TestDynNodeEncoding(t *testing.T) {
	id := encodeDyn(0x7fffff, 0x1ff, 0xffff, tBlkPhySec, 63)
	d, ok := decodeDyn(id)
	if !ok || d.slot != 0x7fffff || d.gen8 != 0xff || d.item != 0xffff || d.tmpl != tBlkPhySec || d.sub != 63 {
		t.Fatalf("decode = %+v ok=%v", d, ok)
	}
	if _, ok := decodeDyn(nodeMeminfo); ok {
		t.Fatal("fixed node decoded as dynamic")
	}
	for id := nodeRoot; id <= nodeLastFixed; id++ {
		if id&dynFlag != 0 {
			t.Fatal("fixed IDs must not set the dynamic flag")
		}
	}
}

func TestVirtualTopologyView(t *testing.T) {
	v := testView(t, writeFakeSysfs(t), ContainerRecord{ContainerID: "c", PodUID: testPodUID, CPULimit: 3})
	if got := readPath(t, v, "sys-cpu/online"); got != "0-2\n" {
		t.Fatalf("online = %q", got)
	}
	if got := readPath(t, v, "sys-cpu/offline"); got != "\n" {
		t.Fatalf("offline = %q", got)
	}
	names := listNames(v, func() dynNode { d, _ := walk(t, v, "sys-cpu"); return d }())
	if !strings.Contains(strings.Join(names, ","), "cpu0,cpu1,cpu2") || strings.Contains(strings.Join(names, ","), "cpu3") {
		t.Fatalf("sys-cpu entries = %v", names)
	}
	if got := readPath(t, v, "sys-cpu/cpu2/topology/core_id"); got != "2\n" {
		t.Fatalf("core_id = %q", got)
	}
	if got := readPath(t, v, "sys-cpu/cpu1/topology/thread_siblings_list"); got != "1\n" {
		t.Fatalf("thread_siblings_list = %q", got)
	}
	if got := readPath(t, v, "sys-cpu/cpu1/topology/core_siblings"); got != "00000007\n" {
		t.Fatalf("core_siblings = %q", got)
	}
	if got := readPath(t, v, "sys-cpu/cpu1/cache/index3/shared_cpu_list"); got != "0-2\n" {
		t.Fatalf("L3 shared = %q", got)
	}
	if got := readPath(t, v, "sys-cpu/cpu1/cache/index0/shared_cpu_list"); got != "1\n" {
		t.Fatalf("L1 shared = %q", got)
	}
	if got := readPath(t, v, "sys-cpu/cpu1/cache/index0/size"); got != "48K\n" {
		t.Fatalf("L1 size = %q", got)
	}
	if got := readPath(t, v, "sys-cpu/cpu0/cpufreq/cpuinfo_max_freq"); got != "3000000\n" {
		t.Fatalf("freq = %q", got)
	}
	if got := readPath(t, v, "sys-cpu/vulnerabilities/meltdown"); got != "Not affected\n" {
		t.Fatalf("vuln meltdown = %q", got)
	}
	// In virtual topology mode, host vulnerability mitigations must be sanitized.
	if got := readPath(t, v, "sys-cpu/vulnerabilities/spectre_v2"); got != "Not affected\n" {
		t.Fatalf("virtual vuln spectre_v2 leaked host details: %q", got)
	}
	if got := readPath(t, v, "sys-node/online"); got != "0\n" {
		t.Fatalf("node online = %q", got)
	}
	if got := readPath(t, v, "sys-node/node0/cpulist"); got != "0-2\n" {
		t.Fatalf("node0 cpulist = %q", got)
	}
	if got := readPath(t, v, "sys-node/node0/distance"); got != "10\n" {
		t.Fatalf("node0 distance = %q", got)
	}
	// cpu0 has no "online" file (like the kernel); cpu3 does not exist.
	d, _ := walk(t, v, "sys-cpu/cpu0")
	if _, ok := v.lookup(d, "online"); ok {
		t.Fatal("cpu0/online must not exist")
	}
	sc, _ := walk(t, v, "sys-cpu")
	for _, bad := range []string{"cpu3", "cpu01", "cpu-1", "cpu", "cpu1/../cpu0"} {
		if _, ok := v.lookup(sc, bad); ok {
			t.Fatalf("lookup %q succeeded", bad)
		}
	}
}

func TestHostTopologyView(t *testing.T) {
	// Pinned to host CPUs 2,3 (socket 0 core 1) and 4 (socket 1 core 0).
	v := testView(t, writeFakeSysfs(t), ContainerRecord{
		ContainerID: "c", PodUID: testPodUID, CPULimit: 3,
		TopologyMode: TopologyHost, CPUSet: []int{2, 3, 4},
	})
	if !v.cpu.host || v.cpu.n != 3 {
		t.Fatalf("host=%v n=%d", v.cpu.host, v.cpu.n)
	}
	if got := readPath(t, v, "sys-cpu/cpu0/topology/thread_siblings_list"); got != "0-1\n" {
		t.Fatalf("cpu0 siblings = %q", got)
	}
	// In host topology mode, real vulnerability details are preserved.
	if got := readPath(t, v, "sys-cpu/vulnerabilities/spectre_v2"); got != "Mitigation: Retpolines\n" {
		t.Fatalf("host vuln spectre_v2 = %q, want Mitigation: Retpolines\\n", got)
	}
	if got := readPath(t, v, "sys-cpu/cpu2/topology/thread_siblings_list"); got != "2\n" {
		t.Fatalf("cpu2 siblings = %q", got)
	}
	if got := readPath(t, v, "sys-cpu/cpu2/topology/physical_package_id"); got != "1\n" {
		t.Fatalf("cpu2 package = %q", got)
	}
	if got := readPath(t, v, "sys-cpu/cpu0/cache/index3/shared_cpu_list"); got != "0-1\n" {
		t.Fatalf("cpu0 L3 = %q", got)
	}
	if got := readPath(t, v, "sys-node/online"); got != "0-1\n" {
		t.Fatalf("node online = %q", got)
	}
	if got := readPath(t, v, "sys-node/node1/cpulist"); got != "2\n" {
		t.Fatalf("node1 cpulist = %q", got)
	}
	if got := readPath(t, v, "sys-node/node0/distance"); got != "10 21\n" {
		t.Fatalf("node0 distance = %q", got)
	}
	if got := readPath(t, v, "sys-node/node1/cpumap"); got != "00000004\n" {
		t.Fatalf("node1 cpumap = %q", got)
	}
	// Per-node meminfo exists for every virtual node and is caller-dependent.
	for _, n := range []string{"node0", "node1"} {
		d, e := walk(t, v, "sys-node/"+n+"/meminfo")
		if e.dir || !isDynamicTemplate(d.tmpl) || !v.validNode(d) {
			t.Fatalf("%s/meminfo must be a valid caller-dependent file", n)
		}
	}
	if s0, tot := v.nodeShare(0); s0 != 2 || tot != 3 {
		t.Fatalf("node0 share = %d/%d, want 2/3", s0, tot)
	}
	if s1, _ := v.nodeShare(1); s1 != 1 {
		t.Fatalf("node1 share = %d, want 1", s1)
	}
	if s, tot := v.nodeShare(2); s != 0 || tot != 0 {
		t.Fatal("out-of-range node share must be 0")
	}
}

func TestRenderNodeMeminfo(t *testing.T) {
	in := MemInputs{MemMax: 3 << 30, MemCurrent: 1 << 30, Stat: MemStatCounters{Anon: 600 << 20, File: 300 << 20, Shmem: 100 << 20}}
	full := string(RenderNodeMeminfo(0, 64<<20, in, 3, 3))
	for _, want := range []string{
		"Node 0 MemTotal:        3145728 kB\n",
		"Node 0 MemFree:         2097152 kB\n",
		"Node 0 MemUsed:         1048576 kB\n",
		"Node 0 AnonPages:        614400 kB\n",
		"Node 0 FilePages:        307200 kB\n",
	} {
		if !strings.Contains(full, want) {
			t.Fatalf("missing %q in:\n%s", want, full)
		}
	}
	// Two of three CPUs on node 1: two thirds of the memory.
	if part := string(RenderNodeMeminfo(1, 64<<20, in, 2, 3)); !strings.Contains(part, "Node 1 MemTotal:        2097152 kB\n") {
		t.Fatalf("split node meminfo:\n%s", part)
	}
	if RenderNodeMeminfo(0, 64<<20, in, 0, 3) != nil || RenderNodeMeminfo(0, 64<<20, in, 4, 3) != nil {
		t.Fatal("invalid share must render nothing")
	}

	// Non-divisible 1/3 split: MemFree + MemUsed must still equal MemTotal.
	oddIn := MemInputs{MemMax: 100 << 10, MemCurrent: 65 << 10}
	odd := string(RenderNodeMeminfo(0, 64<<20, oddIn, 1, 3))
	for _, want := range []string{
		"Node 0 MemTotal:             33 kB\n",
		"Node 0 MemFree:              11 kB\n",
		"Node 0 MemUsed:              22 kB\n",
	} {
		if !strings.Contains(odd, want) {
			t.Fatalf("missing %q in non-divisible split:\n%s", want, odd)
		}
	}

	allocs := testing.AllocsPerRun(50, func() {
		_ = RenderNodeMeminfo(0, 64<<20, in, 1, 3)
	})
	if allocs > 1 {
		t.Fatalf("RenderNodeMeminfo allocs = %.0f, want <= 1", allocs)
	}
}

func TestHostTopologyFallsBackWithoutSysfs(t *testing.T) {
	v := testView(t, t.TempDir(), ContainerRecord{
		ContainerID: "c", PodUID: testPodUID, CPULimit: 2,
		TopologyMode: TopologyHost, CPUSet: []int{5, 6},
	})
	if v.cpu.host || v.cpu.n != 2 {
		t.Fatalf("expected virtual fallback, host=%v n=%d", v.cpu.host, v.cpu.n)
	}
	if got := readPath(t, v, "sys-cpu/online"); got != "0-1\n" {
		t.Fatalf("online = %q", got)
	}
}

func TestBlockAndPartitionsView(t *testing.T) {
	v := testView(t, t.TempDir(), ContainerRecord{
		ContainerID: "c", PodUID: testPodUID, CPULimit: 1, DiskPrefix: "vd",
		BlockDevices: []BlockDevice{
			{Name: "vda", Major: 252, Minor: 0, Sectors: 2048, HwSectorSize: 4096},
			{Name: "vdb", Major: 8, Minor: 16, Sectors: 4096},
		},
	})
	if got := readPath(t, v, "sys-block/vda/dev"); got != "252:0\n" {
		t.Fatalf("dev = %q", got)
	}
	if got := readPath(t, v, "sys-block/vdb/size"); got != "4096\n" {
		t.Fatalf("size = %q", got)
	}
	if got := readPath(t, v, "sys-block/vda/queue/logical_block_size"); got != "4096\n" {
		t.Fatalf("lbs = %q", got)
	}
	if got := readPath(t, v, "sys-block/vdb/queue/hw_sector_size"); got != "512\n" {
		t.Fatalf("hw = %q", got)
	}
	d, e := walk(t, v, "sys-block/vda/stat")
	if e.dir || !isDynamicTemplate(d.tmpl) {
		t.Fatal("stat must be a caller-dependent file")
	}
	sb, _ := walk(t, v, "sys-block")
	for _, bad := range []string{"vdc", "sda", "vd", "../vda", "vdaa"} {
		if _, ok := v.lookup(sb, bad); ok {
			t.Fatalf("lookup %q succeeded", bad)
		}
	}
	parts := readPath(t, v, "partitions")
	if !strings.Contains(parts, " 252        0       1024 vda\n") || !strings.Contains(parts, "   8       16       2048 vdb\n") {
		t.Fatalf("partitions:\n%s", parts)
	}
}

func TestValidNodeRejectsOutOfRange(t *testing.T) {
	v := testView(t, t.TempDir(), ContainerRecord{ContainerID: "c", PodUID: testPodUID, CPULimit: 2})
	bad := []dynNode{
		{tmpl: tCPUDir, item: 2},
		{tmpl: tCPUOnlineN, item: 0},
		{tmpl: tNodeDir, item: 1},
		{tmpl: tBlkDir, item: 0},
		{tmpl: tVulnFile, sub: 0},
		{tmpl: tCtrDir, item: 1},
		{tmpl: 999},
	}
	for _, d := range bad {
		if v.validNode(d) {
			t.Fatalf("validNode(%+v) = true", d)
		}
	}
}

func TestAppendCPUListAndMask(t *testing.T) {
	if got := string(AppendCPUList(nil, []int{0, 1, 2, 4, 6, 7})); got != "0-2,4,6-7" {
		t.Fatalf("list = %q", got)
	}
	if got := string(AppendCPUMask(nil, []int{0, 33}, 40)); got != "00000002,00000001" {
		t.Fatalf("mask = %q", got)
	}
	if got := string(AppendCPUMask(nil, []int{0, 300}, 2)); got != "00000001" {
		t.Fatalf("out-of-range mask = %q", got)
	}
}

func FuzzDecodeDyn(f *testing.F) {
	f.Add(uint64(0))
	f.Add(encodeDyn(1, 1, 0, tCPUDir, 0))
	f.Add(^uint64(0))
	v := testView(f, writeFakeSysfs(f), ContainerRecord{
		ContainerID: "c", PodUID: testPodUID, CPULimit: 3, DiskPrefix: "vd",
		BlockDevices: []BlockDevice{{Name: "vda", Major: 252}},
	})
	f.Fuzz(func(t *testing.T, id uint64) {
		d, ok := decodeDyn(id)
		if !ok {
			return
		}
		if encodeDyn(d.slot, uint32(d.gen8), d.item, d.tmpl, d.sub) != id {
			t.Fatalf("encode(decode(%#x)) mismatch", id)
		}
		// Any valid node must be listable/renderable without panicking.
		if v.validNode(d) {
			if isDirTemplate(d.tmpl) {
				_ = v.list(d)
			} else {
				_ = v.render(d)
			}
		}
	})
}

func FuzzSysCPULookup(f *testing.F) {
	for _, s := range []string{"cpu0", "cpu2", "cpu3", "online", "cpu00", "vulnerabilities", ""} {
		f.Add(s)
	}
	v := testView(f, writeFakeSysfs(f), ContainerRecord{ContainerID: "c", PodUID: testPodUID, CPULimit: 3})
	sc, _ := decodeDyn(encodeDyn(v.sr.Slot, v.sr.Gen, 0, tSysCPU, 0))
	f.Fuzz(func(t *testing.T, name string) {
		e, ok := v.lookup(sc, name)
		if !ok {
			return
		}
		d, _ := decodeDyn(e.id)
		if !v.validNode(d) || e.name != name {
			t.Fatalf("lookup %q returned invalid node %+v", name, d)
		}
	})
}
