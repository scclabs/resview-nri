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
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func benchHostMeminfo() []byte {
	return []byte(`MemTotal:       1056692016 kB
MemFree:        812345600 kB
MemAvailable:   923456780 kB
Buffers:          204800 kB
Cached:         104857600 kB
SwapCached:            0 kB
Active:         120000000 kB
Inactive:        40000000 kB
Active(anon):    20000000 kB
Inactive(anon):   1000000 kB
Active(file):   100000000 kB
Inactive(file):  39000000 kB
Unevictable:           0 kB
Mlocked:               0 kB
SwapTotal:        8388608 kB
SwapFree:         8388608 kB
Dirty:               128 kB
Writeback:             0 kB
AnonPages:       21000000 kB
Mapped:           4000000 kB
Shmem:             200000 kB
KReclaimable:     2000000 kB
Slab:             4000000 kB
SReclaimable:     2000000 kB
SUnreclaim:       2000000 kB
KernelStack:       100000 kB
PageTables:        200000 kB
NFS_Unstable:           0 kB
Bounce:                 0 kB
WritebackTmp:           0 kB
CommitLimit:    536734616 kB
Committed_AS:    80000000 kB
VmallocTotal:   34359738367 kB
VmallocUsed:       500000 kB
VmallocChunk:           0 kB
Percpu:            100000 kB
HardwareCorrupted:      0 kB
AnonHugePages:          0 kB
ShmemHugePages:         0 kB
ShmemPmdMapped:         0 kB
FileHugePages:          0 kB
FilePmdMapped:          0 kB
HugePages_Total:        0
HugePages_Free:         0
HugePages_Rsvd:         0
HugePages_Surp:         0
Hugepagesize:        2048 kB
Hugetlb:                0 kB
DirectMap4k:       500000 kB
DirectMap2M:     20000000 kB
DirectMap1G:    1048576000 kB
`)
}

func benchMemoryStatRaw() []byte {
	return []byte(`anon 2147483648
file 10737418240
kernel 1073741824
kernel_stack 16777216
pagetables 33554432
sec_pagetables 0
percpu 8388608
sock 4194304
vmalloc 0
shmem 2147483648
zswap 0
zswapped 0
file_mapped 536870912
file_dirty 131072
file_writeback 0
swapcached 0
anon_thp 0
file_thp 0
shmem_thp 0
inactive_anon 104857600
active_anon 2042626048
inactive_file 4294967296
active_file 6442450944
unevictable 0
slab_reclaimable 536870912
slab_unreclaimable 268435456
slab 805306368
workingset_refault_anon 0
workingset_refault_file 0
workingset_activate_anon 0
workingset_activate_file 0
workingset_restore_anon 0
workingset_restore_file 0
workingset_nodereclaim 0
pgscan 0
pgsteal 0
pgscan_kswapd 0
pgscan_direct 0
pgsteal_kswapd 0
pgsteal_direct 0
pgfault 123456
pgmajfault 12
`)
}

func benchCPUStatRaw() []byte {
	return []byte(`usage_usec 1234567890
user_usec 1000000000
system_usec 234567890
core_sched.force_idle_usec 0
nr_periods 5000
nr_throttled 12
throttled_usec 45000
nr_bursts 0
burst_usec 0
`)
}

func benchHostCPUInfo(n int) []byte {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `processor	: %d
vendor_id	: GenuineIntel
cpu family	: 6
model		: 143
model name	: Intel(R) Xeon(R) Platinum 8480+
stepping	: 8
microcode	: 0x2b0004b1
cpu MHz		: 2000.000
cache size	: 107520 KB
physical id	: %d
siblings	: %d
core id		: %d
cpu cores	: %d
apicid		: %d
initial apicid	: %d
fpu		: yes
fpu_exception	: yes
cpuid level	: 32
wp		: yes
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp lm constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc cpuid aperfmperf
bogomips	: 4000.00
clflush size	: 64
cache_alignment	: 64
address sizes	: 46 bits physical, 48 bits virtual
power management:

`, i, i/32, n, i%32, n/2, i, i)
	}
	return []byte(b.String())
}

func benchIOStatRaw() []byte {
	var b strings.Builder
	b.WriteString("252:96 rbytes=10485760 wbytes=20971520 rios=120 wios=340 dbytes=0 dios=0\n")
	b.WriteString("252:112 rbytes=5242880 wbytes=1048576 rios=60 wios=15 dbytes=0 dios=0\n")
	for i := 0; i < 16; i++ {
		fmt.Fprintf(&b, "259:%d rbytes=1024 wbytes=2048 rios=1 wios=2 dbytes=0 dios=0\n", i)
	}
	return []byte(b.String())
}

func benchHostDiskstatsRaw() []byte {
	var b strings.Builder
	b.WriteString(" 252      96 rbd6 120 0 20480 150 340 0 40960 420 0 500 570 0 0 0 0 0 0\n")
	b.WriteString(" 252     112 rbd7 60 0 10240 45 15 0 2048 12 0 40 57 0 0 0 0 0 0\n")
	for i := 0; i < 38; i++ {
		fmt.Fprintf(&b, " 259 %7d nvme0n1p%d 1000 0 20000 100 2000 0 40000 200 0 150 300 0 0 0 0 0 0\n", i, i+1)
	}
	return []byte(b.String())
}

var benchDevs = []BlockDevice{
	{Name: "vda", Major: 252, Minor: 96, Sectors: 104857600, HwSectorSize: 512, Exclusive: true},
	{Name: "vdb", Major: 252, Minor: 112, Sectors: 104857600, HwSectorSize: 512, Exclusive: true},
}

func BenchmarkRenderCPUInfo64To4(b *testing.B) {
	host := benchHostCPUInfo(64)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RenderCPUInfo(host, 4)
	}
}

func BenchmarkRenderUptime(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = RenderUptime(3600.5, 8, 1234567890)
	}
}

func BenchmarkExtractPodUIDFromCgroup(b *testing.B) {
	cg := "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-abcdef0123456789abcdef0123456789.scope"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = ExtractPodUIDFromCgroup(cg)
	}
}

func BenchmarkServerHotPathMeminfo(b *testing.B) {
	tmpl := ParseMeminfoTemplate(benchHostMeminfo())
	statRaw := benchMemoryStatRaw()
	gi := int64(1024 * 1024 * 1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := ParseMemStatCounters(statRaw)
		_ = RenderMeminfoFromTemplate(tmpl, 16*gi, 12*gi, c, 0, 0)
	}
}

func BenchmarkServerHotPathStat8(b *testing.B) {
	cpuRaw := benchCPUStatRaw()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := ParseCPUStatCounters(cpuRaw)
		_ = RenderStatCountersWithProcs(8, c, 3600.5, 1700000000, ProcCounts{})
	}
}

func BenchmarkServerHotPathDiskstats(b *testing.B) {
	ioRaw := benchIOStatRaw()
	dsRaw := benchHostDiskstatsRaw()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RenderDiskstatsDirect(benchDevs, ioRaw, dsRaw)
	}
}

// benchmarkServerHotPathScale measures the full per-read hot path (slab
// lookup + render) with numCtrs registered containers.
func benchmarkServerHotPathScale(b *testing.B, numCtrs int) {
	path := filepath.Join(b.TempDir(), SlabFileName)
	w, err := OpenSlabWriter(path, time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ids := make([]string, numCtrs)
	for i := range numCtrs {
		ids[i] = fmt.Sprintf("ctr-%d", i)
		if _, err := w.Upsert(&ContainerRecord{
			ContainerID:  ids[i],
			PodUID:       fmt.Sprintf("12345678-1234-1234-1234-%012x", i),
			StartTimeNS:  1700000000000000000,
			CPULimit:     4,
			BlockDevices: benchDevs,
		}); err != nil {
			b.Fatal(err)
		}
	}
	r := NewSlabReader(path)
	defer r.Close()
	for _, id := range ids {
		r.LookupContainer(id)
	}

	tmpl := ParseMeminfoTemplate(benchHostMeminfo())
	memRaw := benchMemoryStatRaw()
	cpuRaw := benchCPUStatRaw()
	ioRaw := benchIOStatRaw()
	dsRaw := benchHostDiskstatsRaw()
	gi := int64(1024 * 1024 * 1024)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sr, ok := r.LookupContainer(ids[i%numCtrs])
		if !ok {
			b.Fatal("lookup miss")
		}
		_ = RenderMeminfoFromTemplate(tmpl, 16*gi, 12*gi, ParseMemStatCounters(memRaw), 0, 0)
		cpuStat := ParseCPUStatCounters(cpuRaw)
		_ = RenderStatCountersWithProcs(sr.Rec.CPULimit, cpuStat, 3600.5, sr.Rec.StartTimeNS/1e9, ProcCounts{})
		_ = RenderUptime(3600.5, sr.Rec.CPULimit, cpuStat.UsageUsec)
		_ = RenderDiskstatsDirect(sr.Rec.BlockDevices, ioRaw, dsRaw)
	}
}

func BenchmarkServerHotPathScale_100(b *testing.B) {
	benchmarkServerHotPathScale(b, 100)
}

func BenchmarkServerHotPathScale_10000(b *testing.B) {
	benchmarkServerHotPathScale(b, 10000)
}

func BenchmarkSlabLookupContainer(b *testing.B) {
	path := filepath.Join(b.TempDir(), SlabFileName)
	w, err := OpenSlabWriter(path, time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	for i := range 5000 {
		_, _ = w.Upsert(&ContainerRecord{ContainerID: fmt.Sprintf("ctr-%d", i), PodUID: "p", CPULimit: 2})
	}
	r := NewSlabReader(path)
	defer r.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := r.LookupContainer("ctr-4242"); !ok {
			b.Fatal("miss")
		}
	}
}

func BenchmarkAppendCPUMask256(b *testing.B) {
	ids := seqInts(256)
	buf := make([]byte, 0, 512)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		buf = AppendCPUMask(buf[:0], ids, 256)
	}
}
