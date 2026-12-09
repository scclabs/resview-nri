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
	"strconv"
	"strings"
)

// The FUSE tree has a fixed root (node IDs 1..12 plus hidden legacy
// blockstat-* IDs 100..125) and a fully dynamic per-container subtree under
// c/<container-key>/ whose node IDs are computed, never allocated:
//
//	bit 63      1 (dynamic)
//	bits 62..40 slab slot (23 bits)
//	bits 39..32 slot generation (low 8 bits) -> stale IDs fail with ENOENT
//	bits 31..16 item (CPU index, NUMA node, or disk index)
//	bits 15..0  leaf = template<<6 | sub
//
// Template numbers are part of the takeover ABI (the kernel caches node IDs
// across a live fd handoff) and must only ever be appended.
const (
	nodeRoot           uint64 = 1
	nodeMeminfo        uint64 = 2
	nodeCPUInfo        uint64 = 3
	nodeStat           uint64 = 4
	nodeUptime         uint64 = 5
	nodeDiskstats      uint64 = 6
	nodeLoadavg        uint64 = 7
	nodePressureCPU    uint64 = 8
	nodePressureMemory uint64 = 9
	nodePressureIO     uint64 = 10
	nodeSwaps          uint64 = 11
	nodeCtrRoot        uint64 = 12
	nodeLastFixed             = nodeCtrRoot

	// Hidden legacy per-disk nodes kept for containers started by v0.2
	// (their OCI hook bind-mounted fuse/blockstat-vdX over /sys/block/vdX/stat).
	nodeBlockStatBase uint64 = 100
	legacyBlockStats         = 26

	dynFlag = uint64(1) << 63
)

const (
	tCtrDir     = 0
	tSysCPU     = 1
	tSysNode    = 2
	tSysBlock   = 3
	tPartitions = 4

	tCPUOnline   = 10 // online, present, possible, offline, isolated, kernel_max = 10..15
	tCPUTopLast  = 15
	tVulnDir     = 16
	tVulnFile    = 17
	tCPUDir      = 20
	tCPUOnlineN  = 21
	tTopoDir     = 22
	tTopoFile0   = 23 // 13 topology files = 23..35
	tTopoFileEnd = 35
	tCacheDir    = 36
	tCacheIdx    = 37
	tCacheFile0  = 38 // 10 cache files = 38..47
	tCacheEnd    = 47
	tFreqDir     = 48
	tFreqFile0   = 49 // 49..51
	tFreqEnd     = 51
	tRegsDir     = 52
	tRegsIDDir   = 53
	tRegsFile0   = 54 // 54..55
	tRegsEnd     = 55
	tNodeTop0    = 60 // online, possible, has_cpu, has_memory, has_normal_memory = 60..64
	tNodeTopEnd  = 64
	tNodeDir     = 65
	tNodeCPUList = 66
	tNodeCPUMap  = 67
	tNodeDist    = 68
	tNodeMeminfo = 69
	tBlkDir      = 80
	tBlkDev      = 81
	tBlkSize     = 82
	tBlkStat     = 83
	tBlkRemov    = 84
	tBlkRO       = 85
	tBlkQueue    = 86
	tBlkHWSec    = 87
	tBlkLogSec   = 88
	tBlkPhySec   = 89
)

var rootFiles = [...]struct {
	id   uint64
	name string
}{
	{nodeMeminfo, "meminfo"},
	{nodeCPUInfo, "cpuinfo"},
	{nodeStat, "stat"},
	{nodeUptime, "uptime"},
	{nodeDiskstats, "diskstats"},
	{nodeLoadavg, "loadavg"},
	{nodePressureCPU, "pressure-cpu"},
	{nodePressureMemory, "pressure-memory"},
	{nodePressureIO, "pressure-io"},
	{nodeSwaps, "swaps"},
}

var rootNodeNames = func() map[uint64]string {
	m := make(map[uint64]string, len(rootFiles))
	for _, f := range rootFiles {
		m[f.id] = f.name
	}
	return m
}()

var cpuTopNames = [...]string{"online", "present", "possible", "offline", "isolated", "kernel_max"}

var topoFileNames = [13]string{
	"physical_package_id", "die_id", "core_id",
	"thread_siblings_list", "thread_siblings",
	"core_cpus_list", "core_cpus",
	"core_siblings_list", "core_siblings",
	"package_cpus_list", "package_cpus",
	"die_cpus_list", "die_cpus",
}

var nodeTopNames = [...]string{"online", "possible", "has_cpu", "has_memory", "has_normal_memory"}

// RootFileName returns the root virtual file name for a fixed node ID.
func RootFileName(id uint64) (string, bool) {
	n, ok := rootNodeNames[id]
	return n, ok
}

func lookupRootName(name string) (uint64, bool) {
	for _, f := range rootFiles {
		if f.name == name {
			return f.id, true
		}
	}
	if name == "c" {
		return nodeCtrRoot, true
	}
	if rest, ok := strings.CutPrefix(name, "blockstat-vd"); ok && len(rest) == 1 && rest[0] >= 'a' && rest[0] <= 'z' {
		return nodeBlockStatBase + uint64(rest[0]-'a'), true
	}
	return 0, false
}

func isRootFile(id uint64) bool {
	return (id >= nodeMeminfo && id <= nodeSwaps) || (id >= nodeBlockStatBase && id < nodeBlockStatBase+legacyBlockStats)
}

// dynNode is a decoded dynamic node ID.
type dynNode struct {
	slot uint32
	gen8 uint8
	item int
	tmpl int
	sub  int
}

func encodeDyn(slot uint32, gen uint32, item, tmpl, sub int) uint64 {
	return dynFlag | uint64(slot&0x7fffff)<<40 | uint64(gen&0xff)<<32 |
		uint64(item&0xffff)<<16 | uint64(tmpl&0x3ff)<<6 | uint64(sub&0x3f)
}

func decodeDyn(id uint64) (dynNode, bool) {
	if id&dynFlag == 0 {
		return dynNode{}, false
	}
	return dynNode{
		slot: uint32(id>>40) & 0x7fffff,
		gen8: uint8(id >> 32),
		item: int(uint16(id >> 16)),
		tmpl: int(id>>6) & 0x3ff,
		sub:  int(id & 0x3f),
	}, true
}

func (d dynNode) child(gen uint32, item, tmpl, sub int) uint64 {
	return encodeDyn(d.slot, gen, item, tmpl, sub)
}

func isDirTemplate(t int) bool {
	switch t {
	case tCtrDir, tSysCPU, tSysNode, tSysBlock, tVulnDir, tCPUDir, tTopoDir, tCacheDir,
		tCacheIdx, tFreqDir, tRegsDir, tRegsIDDir, tNodeDir, tBlkDir, tBlkQueue:
		return true
	}
	return false
}

// isProcTemplate reports files mounted under /proc (stat size 0 like procfs).
func isProcTemplate(t int) bool { return t == tPartitions }

// isDynamicTemplate reports files whose content depends on the caller cgroup.
func isDynamicTemplate(t int) bool {
	return t == tBlkStat || t == tNodeMeminfo || t == tCPUOnline || t == tCPUOnline+3 || t == tCPUOnlineN
}

// nodeShare returns the CPU count of virtual NUMA node i and the total.
func (v *slotView) nodeShare(i int) (cpus, total int) {
	if i < 0 || i >= len(v.cpu.nodes) {
		return 0, 0
	}
	return len(v.cpu.nodes[i].cpus), v.cpu.n
}

// vfsEntry is one directory entry.
type vfsEntry struct {
	name string
	id   uint64
	dir  bool
}

// slotView couples a slab record with its (lazily built) CPU topology view.
type slotView struct {
	sr  *SlotRecord
	cpu *cpuView
}

func (v *slotView) disk(i int) (BlockDevice, bool) {
	if i < 0 || i >= len(v.sr.Rec.BlockDevices) {
		return BlockDevice{}, false
	}
	return v.sr.Rec.BlockDevices[i], true
}

func (v *slotView) cpuCache(cpu, index int) (*vCache, bool) {
	if cpu < 0 || cpu >= len(v.cpu.cpus) {
		return nil, false
	}
	for i := range v.cpu.cpus[cpu].caches {
		if c := &v.cpu.cpus[cpu].caches[i]; c.index == index {
			return c, true
		}
	}
	return nil, false
}

// validNode reports whether d (already slot/gen validated) names an existing node.
func (v *slotView) validNode(d dynNode) bool {
	cv := v.cpu
	cpuOK := d.item < cv.n
	switch {
	case d.tmpl == tCtrDir || d.tmpl == tSysCPU || d.tmpl == tSysNode || d.tmpl == tSysBlock || d.tmpl == tPartitions:
		return d.item == 0 && d.sub == 0
	case d.tmpl >= tCPUOnline && d.tmpl <= tCPUTopLast:
		return d.item == 0
	case d.tmpl == tVulnDir:
		return len(cv.vulnNames) > 0
	case d.tmpl == tVulnFile:
		return d.sub < len(cv.vulnNames)
	case d.tmpl == tCPUDir || d.tmpl == tTopoDir || (d.tmpl >= tTopoFile0 && d.tmpl <= tTopoFileEnd):
		return cpuOK
	case d.tmpl == tCPUOnlineN:
		return cpuOK && d.item > 0
	case d.tmpl == tCacheDir:
		return cpuOK && len(cv.cpus[d.item].caches) > 0
	case d.tmpl == tCacheIdx:
		_, ok := v.cpuCache(d.item, d.sub)
		return cpuOK && ok
	case d.tmpl >= tCacheFile0 && d.tmpl <= tCacheEnd:
		c, ok := v.cpuCache(d.item, d.sub)
		return cpuOK && ok && c.files[d.tmpl-tCacheFile0] != ""
	case d.tmpl == tFreqDir:
		return cpuOK && cv.cpus[d.item].freq != [3]string{}
	case d.tmpl >= tFreqFile0 && d.tmpl <= tFreqEnd:
		return cpuOK && cv.cpus[d.item].freq[d.tmpl-tFreqFile0] != ""
	case d.tmpl == tRegsDir || d.tmpl == tRegsIDDir:
		return cpuOK && cv.cpus[d.item].regs != [2]string{}
	case d.tmpl >= tRegsFile0 && d.tmpl <= tRegsEnd:
		return cpuOK && cv.cpus[d.item].regs[d.tmpl-tRegsFile0] != ""
	case d.tmpl >= tNodeTop0 && d.tmpl <= tNodeTopEnd:
		return d.item == 0
	case d.tmpl == tNodeDir || d.tmpl == tNodeCPUList || d.tmpl == tNodeCPUMap || d.tmpl == tNodeDist || d.tmpl == tNodeMeminfo:
		return d.item < len(cv.nodes)
	case d.tmpl >= tBlkDir && d.tmpl <= tBlkPhySec:
		_, ok := v.disk(d.item)
		return ok
	}
	return false
}

// list returns the children of directory node d.
func (v *slotView) list(d dynNode) []vfsEntry {
	gen := v.sr.Gen
	cv := v.cpu
	var out []vfsEntry
	file := func(name string, item, tmpl, sub int) {
		out = append(out, vfsEntry{name: name, id: d.child(gen, item, tmpl, sub)})
	}
	dir := func(name string, item, tmpl, sub int) {
		out = append(out, vfsEntry{name: name, id: d.child(gen, item, tmpl, sub), dir: true})
	}
	switch d.tmpl {
	case tCtrDir:
		file("partitions", 0, tPartitions, 0)
		dir("sys-cpu", 0, tSysCPU, 0)
		dir("sys-node", 0, tSysNode, 0)
		dir("sys-block", 0, tSysBlock, 0)
	case tSysCPU:
		for i, n := range cpuTopNames {
			file(n, 0, tCPUOnline+i, 0)
		}
		if len(cv.vulnNames) > 0 {
			dir("vulnerabilities", 0, tVulnDir, 0)
		}
		for i := range cv.n {
			dir("cpu"+strconv.Itoa(i), i, tCPUDir, 0)
		}
	case tVulnDir:
		for i, n := range cv.vulnNames {
			file(n, 0, tVulnFile, i)
		}
	case tCPUDir:
		c := &cv.cpus[d.item]
		if d.item > 0 {
			file("online", d.item, tCPUOnlineN, 0)
		}
		dir("topology", d.item, tTopoDir, 0)
		if len(c.caches) > 0 {
			dir("cache", d.item, tCacheDir, 0)
		}
		if c.freq != [3]string{} {
			dir("cpufreq", d.item, tFreqDir, 0)
		}
		if c.regs != [2]string{} {
			dir("regs", d.item, tRegsDir, 0)
		}
	case tTopoDir:
		for i, n := range topoFileNames {
			file(n, d.item, tTopoFile0+i, 0)
		}
	case tCacheDir:
		for _, c := range cv.cpus[d.item].caches {
			dir("index"+strconv.Itoa(c.index), d.item, tCacheIdx, c.index)
		}
	case tCacheIdx:
		if c, ok := v.cpuCache(d.item, d.sub); ok {
			for i, n := range cacheFileNames {
				if c.files[i] != "" {
					file(n, d.item, tCacheFile0+i, d.sub)
				}
			}
		}
	case tFreqDir:
		for i, n := range freqFileNames {
			if cv.cpus[d.item].freq[i] != "" {
				file(n, d.item, tFreqFile0+i, 0)
			}
		}
	case tRegsDir:
		dir("identification", d.item, tRegsIDDir, 0)
	case tRegsIDDir:
		for i, n := range regsFileNames {
			if cv.cpus[d.item].regs[i] != "" {
				file(n, d.item, tRegsFile0+i, 0)
			}
		}
	case tSysNode:
		for i, n := range nodeTopNames {
			file(n, 0, tNodeTop0+i, 0)
		}
		for i := range cv.nodes {
			dir("node"+strconv.Itoa(i), i, tNodeDir, 0)
		}
	case tNodeDir:
		file("cpulist", d.item, tNodeCPUList, 0)
		file("cpumap", d.item, tNodeCPUMap, 0)
		file("distance", d.item, tNodeDist, 0)
		file("meminfo", d.item, tNodeMeminfo, 0)
	case tSysBlock:
		for i, dev := range v.sr.Rec.BlockDevices {
			dir(dev.Name, i, tBlkDir, 0)
		}
	case tBlkDir:
		file("dev", d.item, tBlkDev, 0)
		file("size", d.item, tBlkSize, 0)
		file("stat", d.item, tBlkStat, 0)
		file("removable", d.item, tBlkRemov, 0)
		file("ro", d.item, tBlkRO, 0)
		dir("queue", d.item, tBlkQueue, 0)
	case tBlkQueue:
		file("hw_sector_size", d.item, tBlkHWSec, 0)
		file("logical_block_size", d.item, tBlkLogSec, 0)
		file("physical_block_size", d.item, tBlkPhySec, 0)
	}
	return out
}

// lookup resolves name inside directory node d.
func (v *slotView) lookup(d dynNode, name string) (vfsEntry, bool) {
	gen := v.sr.Gen
	switch d.tmpl {
	case tSysCPU:
		if rest, ok := strings.CutPrefix(name, "cpu"); ok && rest != "" && rest[0] >= '0' && rest[0] <= '9' {
			i, err := strconv.Atoi(rest)
			if err != nil || i < 0 || i >= v.cpu.n || strconv.Itoa(i) != rest {
				return vfsEntry{}, false
			}
			return vfsEntry{name: name, id: d.child(gen, i, tCPUDir, 0), dir: true}, true
		}
	case tSysBlock:
		if i, ok := ParseVirtualDiskName(v.sr.Rec.DiskPrefix, name); ok {
			if dev, ok := v.disk(i); ok && dev.Name == name {
				return vfsEntry{name: name, id: d.child(gen, i, tBlkDir, 0), dir: true}, true
			}
		}
		return vfsEntry{}, false
	}
	for _, e := range v.list(d) {
		if e.name == name {
			return e, true
		}
	}
	return vfsEntry{}, false
}

func appendIntNL(dst []byte, v int) []byte {
	return append(strconv.AppendInt(dst, int64(v), 10), '\n')
}

// render returns the content of static file node d (everything except
// caller-dependent block stat files).
func (v *slotView) render(d dynNode) []byte {
	cv := v.cpu
	out := make([]byte, 0, 64)
	switch {
	case d.tmpl == tPartitions:
		return renderPartitions(v.sr.Rec.BlockDevices)
	case d.tmpl >= tCPUOnline && d.tmpl <= tCPUTopLast:
		switch d.tmpl - tCPUOnline {
		case 0, 1, 2:
			out = AppendCPUList(out, cv.all)
		case 5:
			out = strconv.AppendInt(out, int64(cv.n-1), 10)
		}
		return append(out, '\n')
	case d.tmpl == tVulnFile:
		return []byte(cv.vulnVals[d.sub])
	case d.tmpl == tCPUOnlineN:
		return []byte("1\n")
	case d.tmpl >= tTopoFile0 && d.tmpl <= tTopoFileEnd:
		c := &cv.cpus[d.item]
		var ids []int
		switch d.tmpl - tTopoFile0 {
		case 0:
			return append(append(out, c.pkg...), '\n')
		case 1:
			return append(append(out, c.die...), '\n')
		case 2:
			return append(append(out, c.core...), '\n')
		case 3, 4:
			ids = c.threadSibs
		case 5, 6:
			ids = c.coreCPUs
		case 7, 8:
			ids = c.coreSibs
		case 9, 10:
			ids = c.pkgCPUs
		default:
			ids = c.dieCPUs
		}
		if (d.tmpl-tTopoFile0)%2 == 1 {
			out = AppendCPUList(out, ids)
		} else {
			out = AppendCPUMask(out, ids, cv.n)
		}
		return append(out, '\n')
	case d.tmpl >= tCacheFile0 && d.tmpl <= tCacheEnd:
		c, _ := v.cpuCache(d.item, d.sub)
		switch idx := d.tmpl - tCacheFile0; idx {
		case 8:
			return append(AppendCPUList(out, c.shared), '\n')
		case 9:
			return append(AppendCPUMask(out, c.shared, cv.n), '\n')
		default:
			return []byte(c.files[idx])
		}
	case d.tmpl >= tFreqFile0 && d.tmpl <= tFreqEnd:
		return []byte(cv.cpus[d.item].freq[d.tmpl-tFreqFile0])
	case d.tmpl >= tRegsFile0 && d.tmpl <= tRegsEnd:
		return []byte(cv.cpus[d.item].regs[d.tmpl-tRegsFile0])
	case d.tmpl >= tNodeTop0 && d.tmpl <= tNodeTopEnd:
		return append(AppendCPUList(out, seqInts(len(cv.nodes))), '\n')
	case d.tmpl == tNodeCPUList:
		return append(AppendCPUList(out, cv.nodes[d.item].cpus), '\n')
	case d.tmpl == tNodeCPUMap:
		return append(AppendCPUMask(out, cv.nodes[d.item].cpus, cv.n), '\n')
	case d.tmpl == tNodeDist:
		return []byte(cv.nodes[d.item].dist)
	case d.tmpl >= tBlkDir && d.tmpl <= tBlkPhySec:
		dev, _ := v.disk(d.item)
		switch d.tmpl {
		case tBlkDev:
			out = strconv.AppendUint(out, uint64(dev.Major), 10)
			out = append(out, ':')
			out = strconv.AppendUint(out, uint64(dev.Minor), 10)
			return append(out, '\n')
		case tBlkSize:
			return append(strconv.AppendUint(out, dev.Sectors, 10), '\n')
		case tBlkRemov, tBlkRO:
			return append(out, "0\n"...)
		case tBlkHWSec, tBlkLogSec, tBlkPhySec:
			hw := dev.HwSectorSize
			if hw == 0 {
				hw = 512
			}
			return appendIntNL(out, int(hw))
		}
	}
	return nil
}

// renderPartitions renders /proc/partitions for the container's disks only.
func renderPartitions(devs []BlockDevice) []byte {
	out := make([]byte, 0, 32+len(devs)*40)
	out = append(out, "major minor  #blocks  name\n\n"...)
	for _, dev := range devs {
		if !IsSafeDevName(dev.Name) {
			continue
		}
		out = appendUintRight(out, uint64(dev.Major), 4)
		out = append(out, ' ')
		out = appendUintRight(out, uint64(dev.Minor), 8)
		out = append(out, ' ')
		out = appendUintRight(out, dev.Sectors/2, 10)
		out = append(out, ' ')
		out = append(out, dev.Name...)
		out = append(out, '\n')
	}
	return out
}
