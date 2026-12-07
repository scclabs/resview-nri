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
	"math"
	"slices"
	"strconv"
)

// MaxVirtualCPUs bounds synthesized CPU counts (matching Linux NR_CPUS ceiling)
// to prevent memory/inode DoS from malformed quotas or cpuset strings.
const MaxVirtualCPUs = 8192

// IOStatEntry holds one major:minor line parsed from cgroup v2 io.stat.
type IOStatEntry struct {
	RBytes uint64
	WBytes uint64
	RIos   uint64
	WIos   uint64
	DBytes uint64
	DIos   uint64
}

// HostDiskstat holds timing/in-flight columns parsed from host /proc/diskstats.
type HostDiskstat struct {
	RdTicks       uint64
	WrTicks       uint64
	IOsInProgress uint64
	TotTicks      uint64
	RqTicks       uint64
}

// MemStatCounters holds the cgroup v2 memory.stat fields needed by RenderMeminfo.
type MemStatCounters struct {
	Anon              int64
	File              int64
	Shmem             int64
	SlabReclaimable   int64
	SlabUnreclaimable int64
	ActiveAnon        int64
	InactiveAnon      int64
	ActiveFile        int64
	InactiveFile      int64
	Unevictable       int64
	FileDirty         int64
	FileWriteback     int64
	FileMapped        int64
	KernelStack       int64
	PageTables        int64
	Percpu            int64
	AnonTHP           int64
	ShmemTHP          int64
	FileTHP           int64
}

// CPUStatCounters holds the cgroup v2 cpu.stat fields needed by stat/uptime.
type CPUStatCounters struct {
	UsageUsec  int64
	UserUsec   int64
	SystemUsec int64
}

func trimSpaceBytes(b []byte) []byte {
	start := 0
	for start < len(b) && isSpaceByte(b[start]) {
		start++
	}
	end := len(b)
	for end > start && isSpaceByte(b[end-1]) {
		end--
	}
	return b[start:end]
}

func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

func nextTokenBytes(b []byte) (tok, rest []byte) {
	i := 0
	for i < len(b) && isSpaceByte(b[i]) {
		i++
	}
	if i >= len(b) {
		return nil, nil
	}
	j := i
	for j < len(b) && !isSpaceByte(b[j]) {
		j++
	}
	return b[i:j], b[j:]
}

func parseInt64Bytes(b []byte) (int64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	neg := false
	i := 0
	switch b[0] {
	case '-':
		neg = true
		i = 1
	case '+':
		i = 1
	}
	if i >= len(b) {
		return 0, false
	}
	var v uint64
	for ; i < len(b); i++ {
		c := b[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		d := uint64(c - '0')
		if v > (math.MaxInt64-d)/10 {
			if neg && v == 922337203685477580 && d == 8 && i == len(b)-1 {
				return math.MinInt64, true
			}
			return 0, false
		}
		v = v*10 + d
	}
	if neg {
		return -int64(v), true
	}
	return int64(v), true
}

func parseUint64Bytes(b []byte) (uint64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var v uint64
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		d := uint64(c - '0')
		if v > (math.MaxUint64-d)/10 {
			return 0, false
		}
		v = v*10 + d
	}
	return v, true
}

func parseMajorMinorBytes(b []byte) (maj, min uint32, ok bool) {
	colon := bytes.IndexByte(b, ':')
	if colon <= 0 || colon >= len(b)-1 {
		return 0, 0, false
	}
	m1, ok1 := parseUint64Bytes(b[:colon])
	m2, ok2 := parseUint64Bytes(b[colon+1:])
	if !ok1 || !ok2 || m1 > math.MaxUint32 || m2 > math.MaxUint32 {
		return 0, 0, false
	}
	return uint32(m1), uint32(m2), true
}

// ParseMemStatCounters parses cgroup v2 memory.stat without heap allocations.
func ParseMemStatCounters(raw []byte) MemStatCounters {
	var c MemStatCounters
	for len(raw) > 0 {
		var line []byte
		if nl := bytes.IndexByte(raw, '\n'); nl >= 0 {
			line = raw[:nl]
			raw = raw[nl+1:]
		} else {
			line = raw
			raw = nil
		}
		k, rest := nextTokenBytes(line)
		if len(k) == 0 {
			continue
		}
		vTok, _ := nextTokenBytes(rest)
		v, ok := parseInt64Bytes(vTok)
		if !ok {
			continue
		}
		switch string(k) {
		case "anon":
			c.Anon = v
		case "file":
			c.File = v
		case "shmem":
			c.Shmem = v
		case "slab_reclaimable":
			c.SlabReclaimable = v
		case "slab_unreclaimable":
			c.SlabUnreclaimable = v
		case "active_anon":
			c.ActiveAnon = v
		case "inactive_anon":
			c.InactiveAnon = v
		case "active_file":
			c.ActiveFile = v
		case "inactive_file":
			c.InactiveFile = v
		case "unevictable":
			c.Unevictable = v
		case "file_dirty":
			c.FileDirty = v
		case "file_writeback":
			c.FileWriteback = v
		case "file_mapped":
			c.FileMapped = v
		case "kernel_stack":
			c.KernelStack = v
		case "pagetables":
			c.PageTables = v
		case "percpu":
			c.Percpu = v
		case "anon_thp":
			c.AnonTHP = v
		case "shmem_thp":
			c.ShmemTHP = v
		case "file_thp":
			c.FileTHP = v
		}
	}
	return c
}

// ParseCPUStatCounters parses cgroup v2 cpu.stat without heap allocations.
func ParseCPUStatCounters(raw []byte) CPUStatCounters {
	var c CPUStatCounters
	for len(raw) > 0 {
		var line []byte
		if nl := bytes.IndexByte(raw, '\n'); nl >= 0 {
			line = raw[:nl]
			raw = raw[nl+1:]
		} else {
			line = raw
			raw = nil
		}
		k, rest := nextTokenBytes(line)
		if len(k) == 0 {
			continue
		}
		vTok, _ := nextTokenBytes(rest)
		v, ok := parseInt64Bytes(vTok)
		if !ok {
			continue
		}
		switch string(k) {
		case "usage_usec":
			c.UsageUsec = v
		case "user_usec":
			c.UserUsec = v
		case "system_usec":
			c.SystemUsec = v
		}
	}
	return c
}

// ParseKeyValueInt64 parses whitespace-separated "key value" lines (cgroup v2
// memory.stat / cpu.stat).
func ParseKeyValueInt64(raw []byte) map[string]int64 {
	out := make(map[string]int64, 32)
	for len(raw) > 0 {
		var line []byte
		if nl := bytes.IndexByte(raw, '\n'); nl >= 0 {
			line = raw[:nl]
			raw = raw[nl+1:]
		} else {
			line = raw
			raw = nil
		}
		k, rest := nextTokenBytes(line)
		if len(k) == 0 {
			continue
		}
		vTok, _ := nextTokenBytes(rest)
		if v, ok := parseInt64Bytes(vTok); ok {
			out[string(k)] = v
		}
	}
	return out
}

// ParseLimitInt64 parses a single integer or "max" (returning 0 for unlimited).
func ParseLimitInt64(raw []byte) int64 {
	s := trimSpaceBytes(raw)
	if len(s) == 0 || (len(s) == 3 && s[0] == 'm' && s[1] == 'a' && s[2] == 'x') {
		return 0
	}
	v, ok := parseInt64Bytes(s)
	if !ok || v <= 0 {
		return 0
	}
	return v
}

// ParseCPUMax parses cgroup v2 cpu.max ("<quota> <period>") and returns the
// rounded-up logical CPU count (capped at MaxVirtualCPUs), or 0 when unlimited ("max").
func ParseCPUMax(raw []byte) int {
	return ParseCPUMaxWithRounding(raw, CPURoundingCeil)
}

// ParseCPUMaxWithRounding parses cgroup v2 cpu.max ("<quota> <period>") using the
// specified rounding mode (minimum 1 when quota > 0, capped at MaxVirtualCPUs),
// or returns 0 when unlimited ("max").
func ParseCPUMaxWithRounding(raw []byte, rounding CPURounding) int {
	f0, rest := nextTokenBytes(raw)
	if len(f0) == 0 || (len(f0) == 3 && f0[0] == 'm' && f0[1] == 'a' && f0[2] == 'x') {
		return 0
	}
	f1, _ := nextTokenBytes(rest)
	quota, ok1 := parseInt64Bytes(f0)
	period, ok2 := parseInt64Bytes(f1)
	if !ok1 || !ok2 || quota <= 0 || period <= 0 {
		return 0
	}
	q := uint64(quota)
	p := uint64(period)
	var n uint64
	switch rounding {
	case CPURoundingFloor:
		n = q / p
	case CPURoundingRound:
		n = (q + p/2) / p
	default:
		// Avoid signed overflow on (quota + period - 1).
		n = (q-1)/p + 1
	}
	if n < 1 {
		n = 1
	}
	if n > MaxVirtualCPUs {
		return MaxVirtualCPUs
	}
	return int(n)
}

// ParseCPUSetList parses a Linux cpulist string (e.g. "0-3,8-11") into sorted
// unique CPU IDs, bounded by MaxVirtualCPUs.
func ParseCPUSetList(raw []byte) []int {
	s := trimSpaceBytes(raw)
	if len(s) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, 16)
	for len(s) > 0 && len(seen) < MaxVirtualCPUs {
		var part []byte
		if comma := bytes.IndexByte(s, ','); comma >= 0 {
			part = s[:comma]
			s = s[comma+1:]
		} else {
			part = s
			s = nil
		}
		part = trimSpaceBytes(part)
		if len(part) == 0 {
			continue
		}
		if dash := bytes.IndexByte(part, '-'); dash >= 0 {
			lo, ok1 := parseInt64Bytes(part[:dash])
			hi, ok2 := parseInt64Bytes(part[dash+1:])
			if ok1 && ok2 && lo >= 0 && hi >= lo && lo <= math.MaxInt {
				for cpu := lo; cpu <= hi && cpu <= math.MaxInt; cpu++ {
					seen[int(cpu)] = struct{}{}
					if len(seen) >= MaxVirtualCPUs {
						break
					}
				}
			}
		} else if idx, ok := parseInt64Bytes(part); ok && idx >= 0 && idx <= math.MaxInt {
			seen[int(idx)] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]int, 0, len(seen))
	for cpu := range seen {
		out = append(out, cpu)
	}
	slices.Sort(out)
	return out
}

// ParseCPUSetCount counts CPUs listed in a Linux cpulist string (e.g. "0-3,8-11"),
// bounded by MaxVirtualCPUs.
func ParseCPUSetCount(raw []byte) int {
	s := trimSpaceBytes(raw)
	if len(s) == 0 {
		return 0
	}
	total := 0
	for len(s) > 0 {
		var part []byte
		if comma := bytes.IndexByte(s, ','); comma >= 0 {
			part = s[:comma]
			s = s[comma+1:]
		} else {
			part = s
			s = nil
		}
		part = trimSpaceBytes(part)
		if len(part) == 0 {
			continue
		}
		if dash := bytes.IndexByte(part, '-'); dash >= 0 {
			lo, ok1 := parseInt64Bytes(part[:dash])
			hi, ok2 := parseInt64Bytes(part[dash+1:])
			if ok1 && ok2 && lo >= 0 && hi >= lo {
				span := hi - lo + 1
				if span > MaxVirtualCPUs-int64(total) {
					return MaxVirtualCPUs
				}
				total += int(span)
			}
		} else if idx, ok := parseInt64Bytes(part); ok && idx >= 0 {
			total++
			if total >= MaxVirtualCPUs {
				return MaxVirtualCPUs
			}
		}
	}
	return total
}

// ParseIOStat parses cgroup v2 io.stat into a map keyed by "major:minor".
func ParseIOStat(raw []byte) map[string]IOStatEntry {
	out := make(map[string]IOStatEntry, 8)
	for len(raw) > 0 {
		var line []byte
		if nl := bytes.IndexByte(raw, '\n'); nl >= 0 {
			line = raw[:nl]
			raw = raw[nl+1:]
		} else {
			line = raw
			raw = nil
		}
		devTok, rest := nextTokenBytes(line)
		if len(devTok) == 0 || len(trimSpaceBytes(rest)) == 0 {
			continue
		}
		out[string(devTok)] = parseIOStatFields(rest)
	}
	return out
}

func parseIOStatFields(rest []byte) IOStatEntry {
	var e IOStatEntry
	for len(rest) > 0 {
		var tok []byte
		tok, rest = nextTokenBytes(rest)
		if len(tok) == 0 {
			break
		}
		eq := bytes.IndexByte(tok, '=')
		if eq <= 0 {
			continue
		}
		k := tok[:eq]
		v, ok := parseUint64Bytes(tok[eq+1:])
		if !ok {
			continue
		}
		switch string(k) {
		case "rbytes":
			e.RBytes = v
		case "wbytes":
			e.WBytes = v
		case "rios":
			e.RIos = v
		case "wios":
			e.WIos = v
		case "dbytes":
			e.DBytes = v
		case "dios":
			e.DIos = v
		}
	}
	return e
}

// ParseIOStatForDevices extracts io.stat entries strictly for devs without map allocations.
func ParseIOStatForDevices(raw []byte, devs []BlockDevice, out []IOStatEntry) {
	for len(raw) > 0 {
		var line []byte
		if nl := bytes.IndexByte(raw, '\n'); nl >= 0 {
			line = raw[:nl]
			raw = raw[nl+1:]
		} else {
			line = raw
			raw = nil
		}
		devTok, rest := nextTokenBytes(line)
		if len(devTok) == 0 {
			continue
		}
		maj, min, ok := parseMajorMinorBytes(devTok)
		if !ok {
			continue
		}
		for i := range devs {
			if devs[i].Major == maj && devs[i].Minor == min {
				out[i] = parseIOStatFields(rest)
				break
			}
		}
	}
}

// ParseHostDiskstats parses host /proc/diskstats timing fields keyed by "major:minor".
func ParseHostDiskstats(raw []byte) map[string]HostDiskstat {
	out := make(map[string]HostDiskstat, 16)
	for len(raw) > 0 {
		var line []byte
		if nl := bytes.IndexByte(raw, '\n'); nl >= 0 {
			line = raw[:nl]
			raw = raw[nl+1:]
		} else {
			line = raw
			raw = nil
		}
		maj, min, hs, ok := parseHostDiskstatLine(line)
		if !ok {
			continue
		}
		var keyBuf [24]byte
		kb := strconv.AppendUint(keyBuf[:0], uint64(maj), 10)
		kb = append(kb, ':')
		kb = strconv.AppendUint(kb, uint64(min), 10)
		out[string(kb)] = hs
	}
	return out
}

func parseHostDiskstatLine(line []byte) (maj, min uint32, hs HostDiskstat, ok bool) {
	var f [14][]byte
	rest := line
	for idx := range 14 {
		f[idx], rest = nextTokenBytes(rest)
		if len(f[idx]) == 0 {
			return 0, 0, HostDiskstat{}, false
		}
	}
	m1, ok1 := parseUint64Bytes(f[0])
	m2, ok2 := parseUint64Bytes(f[1])
	if !ok1 || !ok2 || m1 > math.MaxUint32 || m2 > math.MaxUint32 {
		return 0, 0, HostDiskstat{}, false
	}
	hs.RdTicks, _ = parseUint64Bytes(f[6])
	hs.WrTicks, _ = parseUint64Bytes(f[10])
	hs.IOsInProgress, _ = parseUint64Bytes(f[11])
	hs.TotTicks, _ = parseUint64Bytes(f[12])
	hs.RqTicks, _ = parseUint64Bytes(f[13])
	return uint32(m1), uint32(m2), hs, true
}

// ParseHostDiskstatsForDevices extracts host diskstats strictly for matching
// exclusive devices without map allocations.
func ParseHostDiskstatsForDevices(raw []byte, devs []BlockDevice, out []HostDiskstat) {
	for len(raw) > 0 {
		var line []byte
		if nl := bytes.IndexByte(raw, '\n'); nl >= 0 {
			line = raw[:nl]
			raw = raw[nl+1:]
		} else {
			line = raw
			raw = nil
		}
		maj, min, hs, ok := parseHostDiskstatLine(line)
		if !ok {
			continue
		}
		for i := range devs {
			if devs[i].Exclusive && devs[i].Major == maj && devs[i].Minor == min {
				out[i] = hs
				break
			}
		}
	}
}

const (
	ovMemTotal = iota
	ovMemFree
	ovMemAvailable
	ovBuffers
	ovCached
	ovSwapCached
	ovActive
	ovInactive
	ovActiveAnon
	ovInactiveAnon
	ovActiveFile
	ovInactiveFile
	ovUnevictable
	ovMlocked
	ovSwapTotal
	ovSwapFree
	ovDirty
	ovWriteback
	ovAnonPages
	ovMapped
	ovShmem
	ovKReclaimable
	ovSlab
	ovSReclaimable
	ovSUnreclaim
	ovKernelStack
	ovPageTables
	ovNFSUnstable
	ovBounce
	ovWritebackTmp
	ovCommitLimit
	ovCommittedAS
	ovVmallocUsed
	ovVmallocChunk
	ovPercpu
	ovHardwareCorrupted
	ovAnonHugePages
	ovShmemHugePages
	ovShmemPmdMapped
	ovFileHugePages
	ovFilePmdMapped
	ovHugePagesTotal
	ovHugePagesFree
	ovHugePagesRsvd
	ovHugePagesSurp
	ovHugetlb
	ovDirectMap4k
	ovDirectMap2M
	ovDirectMap1G
	numMemOverrides
)

var memOverrideNames = [numMemOverrides]string{
	ovMemTotal:          "MemTotal",
	ovMemFree:           "MemFree",
	ovMemAvailable:      "MemAvailable",
	ovBuffers:           "Buffers",
	ovCached:            "Cached",
	ovSwapCached:        "SwapCached",
	ovActive:            "Active",
	ovInactive:          "Inactive",
	ovActiveAnon:        "Active(anon)",
	ovInactiveAnon:      "Inactive(anon)",
	ovActiveFile:        "Active(file)",
	ovInactiveFile:      "Inactive(file)",
	ovUnevictable:       "Unevictable",
	ovMlocked:           "Mlocked",
	ovSwapTotal:         "SwapTotal",
	ovSwapFree:          "SwapFree",
	ovDirty:             "Dirty",
	ovWriteback:         "Writeback",
	ovAnonPages:         "AnonPages",
	ovMapped:            "Mapped",
	ovShmem:             "Shmem",
	ovKReclaimable:      "KReclaimable",
	ovSlab:              "Slab",
	ovSReclaimable:      "SReclaimable",
	ovSUnreclaim:        "SUnreclaim",
	ovKernelStack:       "KernelStack",
	ovPageTables:        "PageTables",
	ovNFSUnstable:       "NFS_Unstable",
	ovBounce:            "Bounce",
	ovWritebackTmp:      "WritebackTmp",
	ovCommitLimit:       "CommitLimit",
	ovCommittedAS:       "Committed_AS",
	ovVmallocUsed:       "VmallocUsed",
	ovVmallocChunk:      "VmallocChunk",
	ovPercpu:            "Percpu",
	ovHardwareCorrupted: "HardwareCorrupted",
	ovAnonHugePages:     "AnonHugePages",
	ovShmemHugePages:    "ShmemHugePages",
	ovShmemPmdMapped:    "ShmemPmdMapped",
	ovFileHugePages:     "FileHugePages",
	ovFilePmdMapped:     "FilePmdMapped",
	ovHugePagesTotal:    "HugePages_Total",
	ovHugePagesFree:     "HugePages_Free",
	ovHugePagesRsvd:     "HugePages_Rsvd",
	ovHugePagesSurp:     "HugePages_Surp",
	ovHugetlb:           "Hugetlb",
	ovDirectMap4k:       "DirectMap4k",
	ovDirectMap2M:       "DirectMap2M",
	ovDirectMap1G:       "DirectMap1G",
}

var essentialMemOverrides = [8]int{
	ovMemTotal, ovMemFree, ovMemAvailable, ovBuffers,
	ovCached, ovShmem, ovSwapTotal, ovSwapFree,
}

func isUnitlessMemOverride(idx int) bool {
	return idx >= ovHugePagesTotal && idx <= ovHugePagesSurp
}

func matchMeminfoKey(key []byte) int {
	switch string(key) {
	case "MemTotal":
		return ovMemTotal
	case "MemFree":
		return ovMemFree
	case "MemAvailable":
		return ovMemAvailable
	case "Buffers":
		return ovBuffers
	case "Cached":
		return ovCached
	case "SwapCached":
		return ovSwapCached
	case "Active":
		return ovActive
	case "Inactive":
		return ovInactive
	case "Active(anon)":
		return ovActiveAnon
	case "Inactive(anon)":
		return ovInactiveAnon
	case "Active(file)":
		return ovActiveFile
	case "Inactive(file)":
		return ovInactiveFile
	case "Unevictable":
		return ovUnevictable
	case "Mlocked":
		return ovMlocked
	case "SwapTotal":
		return ovSwapTotal
	case "SwapFree":
		return ovSwapFree
	case "Dirty":
		return ovDirty
	case "Writeback":
		return ovWriteback
	case "AnonPages":
		return ovAnonPages
	case "Mapped":
		return ovMapped
	case "Shmem":
		return ovShmem
	case "KReclaimable":
		return ovKReclaimable
	case "Slab":
		return ovSlab
	case "SReclaimable":
		return ovSReclaimable
	case "SUnreclaim":
		return ovSUnreclaim
	case "KernelStack":
		return ovKernelStack
	case "PageTables":
		return ovPageTables
	case "NFS_Unstable":
		return ovNFSUnstable
	case "Bounce":
		return ovBounce
	case "WritebackTmp":
		return ovWritebackTmp
	case "CommitLimit":
		return ovCommitLimit
	case "Committed_AS":
		return ovCommittedAS
	case "VmallocUsed":
		return ovVmallocUsed
	case "VmallocChunk":
		return ovVmallocChunk
	case "Percpu":
		return ovPercpu
	case "HardwareCorrupted":
		return ovHardwareCorrupted
	case "AnonHugePages":
		return ovAnonHugePages
	case "ShmemHugePages":
		return ovShmemHugePages
	case "ShmemPmdMapped":
		return ovShmemPmdMapped
	case "FileHugePages":
		return ovFileHugePages
	case "FilePmdMapped":
		return ovFilePmdMapped
	case "HugePages_Total":
		return ovHugePagesTotal
	case "HugePages_Free":
		return ovHugePagesFree
	case "HugePages_Rsvd":
		return ovHugePagesRsvd
	case "HugePages_Surp":
		return ovHugePagesSurp
	case "Hugetlb":
		return ovHugetlb
	case "DirectMap4k":
		return ovDirectMap4k
	case "DirectMap2M":
		return ovDirectMap2M
	case "DirectMap1G":
		return ovDirectMap1G
	default:
		return -1
	}
}

// MeminfoTemplate is a pre-parsed host /proc/meminfo layout so hot-path
// rendering can skip scanning host lines.
type MeminfoTemplate struct {
	HostMemTotalKB int64
	RawSize        int
	Lines          []meminfoLine
	MissingEss     []int
}

type meminfoLine struct {
	OverrideIdx int // -1 for passthrough static line
	StaticLine  []byte
}

// ParseMeminfoTemplate pre-parses host /proc/meminfo for repeated fast rendering.
func ParseMeminfoTemplate(hostMeminfo []byte) *MeminfoTemplate {
	t := &MeminfoTemplate{
		HostMemTotalKB: parseMeminfoKB(hostMeminfo, "MemTotal"),
		RawSize:        len(hostMeminfo),
		Lines:          make([]meminfoLine, 0, 56),
	}
	var seen [numMemOverrides]bool
	rem := hostMeminfo
	for len(rem) > 0 {
		var line []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
			rem = nil
		}
		if len(line) == 0 {
			continue
		}
		if colon := bytes.IndexByte(line, ':'); colon > 0 {
			if idx := matchMeminfoKey(line[:colon]); idx >= 0 {
				seen[idx] = true
				t.Lines = append(t.Lines, meminfoLine{OverrideIdx: idx})
				continue
			}
		}
		cp := make([]byte, len(line))
		copy(cp, line)
		t.Lines = append(t.Lines, meminfoLine{OverrideIdx: -1, StaticLine: cp})
	}
	for _, idx := range essentialMemOverrides {
		if !seen[idx] {
			t.MissingEss = append(t.MissingEss, idx)
		}
	}
	return t
}

func computeMemOverrides(hostMemTotalKB, cgMemMax, cgMemCurrent int64, c MemStatCounters, cgSwapMax, cgSwapCurrent int64) (ov [numMemOverrides]int64, ok bool) {
	memTotalKB := hostMemTotalKB
	if cgMemMax > 0 {
		limitKB := cgMemMax / 1024
		if memTotalKB == 0 || limitKB < memTotalKB {
			memTotalKB = limitKB
		}
	}
	if memTotalKB <= 0 {
		return ov, false
	}

	currentKB := clampRange(cgMemCurrent/1024, 0, memTotalKB)
	memFreeKB := clampRange(memTotalKB-currentKB, 0, memTotalKB)

	anonKB := c.Anon / 1024
	fileKB := c.File / 1024
	shmemKB := c.Shmem / 1024
	// cgroup v2 `file` includes `shmem` (tmpfs /dev/shm). Separating reclaimable
	// file page cache from non-reclaimable shmem ensures `free` reports
	// buff/cache = reclaimable cache and available accurately reflects headroom.
	cachedKB := max(fileKB-shmemKB, 0)
	sReclaimableKB := c.SlabReclaimable / 1024
	sUnreclaimKB := c.SlabUnreclaimable / 1024
	slabKB := sReclaimableKB + sUnreclaimKB
	activeAnonKB := c.ActiveAnon / 1024
	inactiveAnonKB := c.InactiveAnon / 1024
	activeFileKB := c.ActiveFile / 1024
	inactiveFileKB := c.InactiveFile / 1024

	memAvailKB := clampRange(memFreeKB+cachedKB+sReclaimableKB, memFreeKB, memTotalKB)

	var swapTotalKB, swapFreeKB int64
	if cgSwapMax > 0 {
		swapTotalKB = cgSwapMax / 1024
		swapUsedKB := clampRange(cgSwapCurrent/1024, 0, swapTotalKB)
		swapFreeKB = swapTotalKB - swapUsedKB
	}

	ov = [numMemOverrides]int64{
		ovMemTotal:          memTotalKB,
		ovMemFree:           memFreeKB,
		ovMemAvailable:      memAvailKB,
		ovBuffers:           0,
		ovCached:            cachedKB,
		ovSwapCached:        0,
		ovActive:            activeAnonKB + activeFileKB,
		ovInactive:          inactiveAnonKB + inactiveFileKB,
		ovActiveAnon:        activeAnonKB,
		ovInactiveAnon:      inactiveAnonKB,
		ovActiveFile:        activeFileKB,
		ovInactiveFile:      inactiveFileKB,
		ovUnevictable:       c.Unevictable / 1024,
		ovMlocked:           0,
		ovSwapTotal:         swapTotalKB,
		ovSwapFree:          swapFreeKB,
		ovDirty:             c.FileDirty / 1024,
		ovWriteback:         c.FileWriteback / 1024,
		ovAnonPages:         anonKB,
		ovMapped:            c.FileMapped / 1024,
		ovShmem:             shmemKB,
		ovKReclaimable:      sReclaimableKB,
		ovSlab:              slabKB,
		ovSReclaimable:      sReclaimableKB,
		ovSUnreclaim:        sUnreclaimKB,
		ovKernelStack:       c.KernelStack / 1024,
		ovPageTables:        c.PageTables / 1024,
		ovNFSUnstable:       0,
		ovBounce:            0,
		ovWritebackTmp:      0,
		ovCommitLimit:       memTotalKB + swapTotalKB,
		ovCommittedAS:       currentKB,
		ovVmallocUsed:       0,
		ovVmallocChunk:      0,
		ovPercpu:            c.Percpu / 1024,
		ovHardwareCorrupted: 0,
		ovAnonHugePages:     c.AnonTHP / 1024,
		ovShmemHugePages:    c.ShmemTHP / 1024,
		ovShmemPmdMapped:    0,
		ovFileHugePages:     c.FileTHP / 1024,
		ovFilePmdMapped:     0,
		ovHugePagesTotal:    0,
		ovHugePagesFree:     0,
		ovHugePagesRsvd:     0,
		ovHugePagesSurp:     0,
		ovHugetlb:           0,
		ovDirectMap4k:       memTotalKB,
		ovDirectMap2M:       0,
		ovDirectMap1G:       0,
	}
	return ov, true
}

func appendMeminfoPrefix(dst []byte, name string, val int64) []byte {
	dst = append(dst, name...)
	dst = append(dst, ':')
	for pad := 16 - (len(name) + 1); pad > 0; pad-- {
		dst = append(dst, ' ')
	}
	dst = append(dst, ' ')
	var numBuf [24]byte
	num := strconv.AppendInt(numBuf[:0], val, 10)
	for pad := 7 - len(num); pad > 0; pad-- {
		dst = append(dst, ' ')
	}
	return append(dst, num...)
}

func appendMeminfoLine(dst []byte, name string, val int64) []byte {
	dst = appendMeminfoPrefix(dst, name, val)
	return append(dst, " kB\n"...)
}

func appendMeminfoCountLine(dst []byte, name string, val int64) []byte {
	dst = appendMeminfoPrefix(dst, name, val)
	return append(dst, '\n')
}

func appendMeminfoOverride(dst []byte, idx int, val int64) []byte {
	if isUnitlessMemOverride(idx) {
		return appendMeminfoCountLine(dst, memOverrideNames[idx], val)
	}
	return appendMeminfoLine(dst, memOverrideNames[idx], val)
}

// RenderMeminfoFromTemplate renders /proc/meminfo using a pre-parsed template
// and zero-alloc MemStatCounters.
func RenderMeminfoFromTemplate(tmpl *MeminfoTemplate, cgMemMax, cgMemCurrent int64, c MemStatCounters, cgSwapMax, cgSwapCurrent int64) []byte {
	if tmpl == nil {
		return nil
	}
	ov, ok := computeMemOverrides(tmpl.HostMemTotalKB, cgMemMax, cgMemCurrent, c, cgSwapMax, cgSwapCurrent)
	if !ok {
		return nil
	}
	out := make([]byte, 0, tmpl.RawSize+64)
	for i := range tmpl.Lines {
		ln := &tmpl.Lines[i]
		if ln.OverrideIdx >= 0 {
			out = appendMeminfoOverride(out, ln.OverrideIdx, ov[ln.OverrideIdx])
		} else {
			out = append(out, ln.StaticLine...)
			out = append(out, '\n')
		}
	}
	for _, idx := range tmpl.MissingEss {
		out = appendMeminfoOverride(out, idx, ov[idx])
	}
	return out
}

// RenderMeminfo synthesizes a container-scoped /proc/meminfo matching procps
// `free`, `top`, `vmstat`, and psutil expectations using cgroup v2 counters.
func RenderMeminfo(hostMeminfo []byte, cgMemMax, cgMemCurrent int64, cgStat map[string]int64, cgSwapMax, cgSwapCurrent int64) []byte {
	c := MemStatCounters{
		Anon:              cgStat["anon"],
		File:              cgStat["file"],
		Shmem:             cgStat["shmem"],
		SlabReclaimable:   cgStat["slab_reclaimable"],
		SlabUnreclaimable: cgStat["slab_unreclaimable"],
		ActiveAnon:        cgStat["active_anon"],
		InactiveAnon:      cgStat["inactive_anon"],
		ActiveFile:        cgStat["active_file"],
		InactiveFile:      cgStat["inactive_file"],
		Unevictable:       cgStat["unevictable"],
		FileDirty:         cgStat["file_dirty"],
		FileWriteback:     cgStat["file_writeback"],
		FileMapped:        cgStat["file_mapped"],
		KernelStack:       cgStat["kernel_stack"],
		PageTables:        cgStat["pagetables"],
		Percpu:            cgStat["percpu"],
		AnonTHP:           cgStat["anon_thp"],
		ShmemTHP:          cgStat["shmem_thp"],
		FileTHP:           cgStat["file_thp"],
	}
	hostMemTotalKB := parseMeminfoKB(hostMeminfo, "MemTotal")
	ov, ok := computeMemOverrides(hostMemTotalKB, cgMemMax, cgMemCurrent, c, cgSwapMax, cgSwapCurrent)
	if !ok {
		return nil
	}

	out := make([]byte, 0, len(hostMeminfo)+128)
	var seen [numMemOverrides]bool
	rem := hostMeminfo
	for len(rem) > 0 {
		var line []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
			rem = nil
		}
		if len(line) == 0 {
			continue
		}
		if colon := bytes.IndexByte(line, ':'); colon > 0 {
			if idx := matchMeminfoKey(line[:colon]); idx >= 0 {
				seen[idx] = true
				out = appendMeminfoOverride(out, idx, ov[idx])
				continue
			}
		}
		out = append(out, line...)
		out = append(out, '\n')
	}
	for _, idx := range essentialMemOverrides {
		if !seen[idx] {
			out = appendMeminfoOverride(out, idx, ov[idx])
		}
	}
	return out
}

func parseMeminfoKB(raw []byte, target string) int64 {
	for len(raw) > 0 {
		var line []byte
		if nl := bytes.IndexByte(raw, '\n'); nl >= 0 {
			line = raw[:nl]
			raw = raw[nl+1:]
		} else {
			line = raw
			raw = nil
		}
		if len(line) <= len(target) || line[len(target)] != ':' {
			continue
		}
		if string(line[:len(target)]) != target {
			continue
		}
		tok, _ := nextTokenBytes(line[len(target)+1:])
		v, ok := parseInt64Bytes(tok)
		if !ok {
			return 0
		}
		return v
	}
	return 0
}

func clampRange(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// RenderCPUInfo truncates host /proc/cpuinfo to numCPUs logical processors
// numbered 0..(numCPUs-1) with coherent single-socket topology fields.
func RenderCPUInfo(hostCPUInfo []byte, numCPUs int) []byte {
	if numCPUs < 1 {
		return nil
	}
	if numCPUs > MaxVirtualCPUs {
		numCPUs = MaxVirtualCPUs
	}

	// Scan only up to numCPUs stanzas to avoid parsing 64-256 stanzas when
	// a container only has a handful of CPUs.
	var stanzas [][2]int
	if numCPUs <= 16 {
		stanzas = make([][2]int, 0, numCPUs)
	} else {
		stanzas = make([][2]int, 0, 16)
	}
	stanzaStart := -1
	hasProc := false
	pos := 0
	for pos < len(hostCPUInfo) {
		nl := bytes.IndexByte(hostCPUInfo[pos:], '\n')
		lineStart := pos
		var lineEnd int
		if nl >= 0 {
			lineEnd = pos + nl
			pos = lineEnd + 1
		} else {
			lineEnd = len(hostCPUInfo)
			pos = lineEnd
		}
		line := hostCPUInfo[lineStart:lineEnd]
		if len(trimSpaceBytes(line)) == 0 {
			if stanzaStart >= 0 {
				if hasProc {
					stanzas = append(stanzas, [2]int{stanzaStart, lineStart})
					if len(stanzas) >= numCPUs {
						break
					}
				}
				stanzaStart = -1
				hasProc = false
			}
			continue
		}
		if stanzaStart < 0 {
			stanzaStart = lineStart
		}
		if !hasProc {
			if colon := bytes.IndexByte(line, ':'); colon > 0 && bytes.Equal(trimSpaceBytes(line[:colon]), []byte("processor")) {
				hasProc = true
			}
		}
	}
	if stanzaStart >= 0 && hasProc && len(stanzas) < numCPUs {
		stanzas = append(stanzas, [2]int{stanzaStart, len(hostCPUInfo)})
	}
	if len(stanzas) == 0 {
		return nil
	}

	tmpl := hostCPUInfo[stanzas[0][0]:stanzas[0][1]]
	out := make([]byte, 0, numCPUs*(len(tmpl)+16))
	for i := 0; i < numCPUs; i++ {
		st := tmpl
		if i < len(stanzas) {
			st = hostCPUInfo[stanzas[i][0]:stanzas[i][1]]
		}
		rem := st
		for len(rem) > 0 {
			var line []byte
			if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
				line = rem[:nl]
				rem = rem[nl+1:]
			} else {
				line = rem
				rem = nil
			}
			if len(line) == 0 {
				continue
			}
			colon := bytes.IndexByte(line, ':')
			if colon < 0 {
				out = append(out, line...)
				out = append(out, '\n')
				continue
			}
			keyPart := line[:colon]
			keyTrim := trimSpaceBytes(keyPart)
			switch string(keyTrim) {
			case "processor", "core id", "apicid", "initial apicid":
				out = append(out, keyPart...)
				out = append(out, ':', ' ')
				out = strconv.AppendInt(out, int64(i), 10)
				out = append(out, '\n')
			case "physical id":
				out = append(out, keyPart...)
				out = append(out, ": 0\n"...)
			case "siblings", "cpu cores":
				out = append(out, keyPart...)
				out = append(out, ':', ' ')
				out = strconv.AppendInt(out, int64(numCPUs), 10)
				out = append(out, '\n')
			default:
				out = append(out, line...)
				out = append(out, '\n')
			}
		}
		out = append(out, '\n')
	}
	return out
}

// ProcCounts holds process/thread summary counters for /proc/stat.
type ProcCounts struct {
	Processes    uint64
	ProcsRunning uint64
	ProcsBlocked uint64
}

// RenderStat synthesizes container-scoped /proc/stat with numCPUs rows whose
// sum matches the aggregate `cpu` row, using cgroup v2 cpu.stat ticks (100Hz).
func RenderStat(numCPUs int, cpuStat map[string]int64, uptimeSec float64, startUnix int64) []byte {
	return RenderStatCounters(numCPUs, CPUStatCounters{
		UserUsec:   cpuStat["user_usec"],
		SystemUsec: cpuStat["system_usec"],
	}, uptimeSec, startUnix)
}

// RenderStatCounters synthesizes container-scoped /proc/stat from CPUStatCounters.
func RenderStatCounters(numCPUs int, c CPUStatCounters, uptimeSec float64, startUnix int64) []byte {
	return RenderStatCountersWithProcs(numCPUs, c, uptimeSec, startUnix, ProcCounts{
		Processes:    1,
		ProcsRunning: 1,
		ProcsBlocked: 0,
	})
}

// RenderStatCountersWithProcs synthesizes container-scoped /proc/stat from
// CPUStatCounters and live process counts.
func RenderStatCountersWithProcs(numCPUs int, c CPUStatCounters, uptimeSec float64, startUnix int64, procs ProcCounts) []byte {
	if numCPUs < 1 {
		numCPUs = 1
	} else if numCPUs > MaxVirtualCPUs {
		numCPUs = MaxVirtualCPUs
	}
	if uptimeSec < 0 {
		uptimeSec = 0
	}
	userTicks := uint64(max(c.UserUsec, 0)) / 10000
	sysTicks := uint64(max(c.SystemUsec, 0)) / 10000
	capTicks := uint64(math.Round(uptimeSec*100.0)) * uint64(numCPUs)
	usedTicks := userTicks + sysTicks
	var idleTicks uint64
	if capTicks > usedTicks {
		idleTicks = capTicks - usedTicks
	}

	out := make([]byte, 0, 140+numCPUs*48)
	out = append(out, "cpu  "...)
	out = appendStatTicks(out, userTicks, sysTicks, idleTicks)

	n := uint64(numCPUs)
	uBase, uRem := userTicks/n, userTicks%n
	sBase, sRem := sysTicks/n, sysTicks%n
	iBase, iRem := idleTicks/n, idleTicks%n
	for i := 0; i < numCPUs; i++ {
		u, s, id := uBase, sBase, iBase
		if uint64(i) < uRem {
			u++
		}
		if uint64(i) < sRem {
			s++
		}
		if uint64(i) < iRem {
			id++
		}
		out = append(out, "cpu"...)
		out = strconv.AppendInt(out, int64(i), 10)
		out = append(out, ' ')
		out = appendStatTicks(out, u, s, id)
	}
	out = append(out, "intr 0\nctxt 0\nbtime "...)
	out = strconv.AppendInt(out, startUnix, 10)
	out = append(out, "\nprocesses "...)
	out = strconv.AppendUint(out, procs.Processes, 10)
	out = append(out, "\nprocs_running "...)
	out = strconv.AppendUint(out, procs.ProcsRunning, 10)
	out = append(out, "\nprocs_blocked "...)
	out = strconv.AppendUint(out, procs.ProcsBlocked, 10)
	out = append(out, "\nsoftirq 0 0 0 0 0 0 0 0 0 0 0\n"...)
	return out
}

func appendStatTicks(dst []byte, u, s, id uint64) []byte {
	dst = strconv.AppendUint(dst, u, 10)
	dst = append(dst, " 0 "...)
	dst = strconv.AppendUint(dst, s, 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, id, 10)
	dst = append(dst, " 0 0 0 0 0 0\n"...)
	return dst
}

// RenderUptime formats container /proc/uptime.
func RenderUptime(uptimeSec float64, numCPUs int, usageUsec int64) []byte {
	if uptimeSec < 0 {
		uptimeSec = 0
	}
	if numCPUs < 1 {
		numCPUs = 1
	} else if numCPUs > MaxVirtualCPUs {
		numCPUs = MaxVirtualCPUs
	}
	usedSec := float64(max(usageUsec, 0)) / 1e6
	idleSec := uptimeSec*float64(numCPUs) - usedSec
	if idleSec < 0 {
		idleSec = 0
	}
	out := make([]byte, 0, 32)
	out = strconv.AppendFloat(out, uptimeSec, 'f', 2, 64)
	out = append(out, ' ')
	out = strconv.AppendFloat(out, idleSec, 'f', 2, 64)
	out = append(out, '\n')
	return out
}

// RenderSwaps renders container-scoped /proc/swaps from cgroup v2 memory.swap.{max,current}.
func RenderSwaps(swapMax, swapCurrent int64) []byte {
	const header = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
	if swapMax <= 0 {
		return []byte(header)
	}
	sizeKB := swapMax / 1024
	usedKB := clampRange(swapCurrent/1024, 0, sizeKB)
	out := make([]byte, 0, len(header)+64)
	out = append(out, header...)
	out = append(out, "/dev/swap\t\t\t\tpartition\t"...)
	out = strconv.AppendInt(out, sizeKB, 10)
	out = append(out, "\t\t"...)
	out = strconv.AppendInt(out, usedKB, 10)
	out = append(out, "\t\t-2\n"...)
	return out
}

// RenderLoadAvg formats container-scoped /proc/loadavg.
func RenderLoadAvg(load1, load5, load15 float64, running, total uint64, lastPID uint32) []byte {
	if load1 < 0 || math.IsNaN(load1) || math.IsInf(load1, 0) {
		load1 = 0
	}
	if load5 < 0 || math.IsNaN(load5) || math.IsInf(load5, 0) {
		load5 = 0
	}
	if load15 < 0 || math.IsNaN(load15) || math.IsInf(load15, 0) {
		load15 = 0
	}
	out := make([]byte, 0, 48)
	out = strconv.AppendFloat(out, load1, 'f', 2, 64)
	out = append(out, ' ')
	out = strconv.AppendFloat(out, load5, 'f', 2, 64)
	out = append(out, ' ')
	out = strconv.AppendFloat(out, load15, 'f', 2, 64)
	out = append(out, ' ')
	out = strconv.AppendUint(out, running, 10)
	out = append(out, '/')
	out = strconv.AppendUint(out, total, 10)
	out = append(out, ' ')
	out = strconv.AppendUint(out, uint64(lastPID), 10)
	out = append(out, '\n')
	return out
}

// RenderPressure renders container-scoped /proc/pressure/{cpu,memory,io} from
// cgroup v2 PSI bytes, returning safe zero PSI lines if empty or invalid.
func RenderPressure(cgPressureRaw []byte, isCPU bool) []byte {
	trimmed := trimSpaceBytes(cgPressureRaw)
	if len(trimmed) > 0 && bytes.HasPrefix(trimmed, []byte("some ")) {
		out := make([]byte, len(trimmed)+1)
		copy(out, trimmed)
		out[len(trimmed)] = '\n'
		return out
	}
	if isCPU {
		return []byte("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	}
	return []byte("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
}

// RenderDiskstats synthesizes a container-scoped /proc/diskstats listing only
// the block devices owned by the Pod, combining cgroup v2 io.stat counters
// with optional exclusive-device timing metrics.
func RenderDiskstats(devices []BlockDevice, ioStat map[string]IOStatEntry, hostDiskstats map[string]HostDiskstat) []byte {
	out := make([]byte, 0, len(devices)*96)
	for _, dev := range devices {
		if !IsSafeDevName(dev.Name) {
			continue
		}
		var keyBuf [24]byte
		kb := strconv.AppendUint(keyBuf[:0], uint64(dev.Major), 10)
		kb = append(kb, ':')
		kb = strconv.AppendUint(kb, uint64(dev.Minor), 10)
		st := ioStat[string(kb)]
		var timing HostDiskstat
		if dev.Exclusive && (st.RIos > 0 || st.WIos > 0) {
			timing = hostDiskstats[string(kb)]
		}
		out = appendDiskstatsHeader(out, dev.Major, dev.Minor, dev.Name)
		out = appendBlockStatValues(out, st, timing)
	}
	return out
}

// RenderDiskstatsDirect renders /proc/diskstats without intermediate map allocations.
func RenderDiskstatsDirect(devices []BlockDevice, ioRaw, hostDiskstatsRaw []byte) []byte {
	if len(devices) == 0 {
		return nil
	}
	var stackIO [8]IOStatEntry
	var stackHS [8]HostDiskstat
	var ioEntries []IOStatEntry
	var hsEntries []HostDiskstat
	if len(devices) <= len(stackIO) {
		ioEntries = stackIO[:len(devices)]
		hsEntries = stackHS[:len(devices)]
	} else {
		ioEntries = make([]IOStatEntry, len(devices))
		hsEntries = make([]HostDiskstat, len(devices))
	}
	ParseIOStatForDevices(ioRaw, devices, ioEntries)

	needHost := false
	for i := range devices {
		if devices[i].Exclusive && (ioEntries[i].RIos > 0 || ioEntries[i].WIos > 0) {
			needHost = true
			break
		}
	}
	if needHost && len(hostDiskstatsRaw) > 0 {
		ParseHostDiskstatsForDevices(hostDiskstatsRaw, devices, hsEntries)
	}

	out := make([]byte, 0, len(devices)*96)
	for i, dev := range devices {
		if !IsSafeDevName(dev.Name) {
			continue
		}
		var timing HostDiskstat
		if dev.Exclusive && (ioEntries[i].RIos > 0 || ioEntries[i].WIos > 0) {
			timing = hsEntries[i]
		}
		out = appendDiskstatsHeader(out, dev.Major, dev.Minor, dev.Name)
		out = appendBlockStatValues(out, ioEntries[i], timing)
	}
	return out
}

// RenderBlockStatLine formats the 17-field /sys/block/<dev>/stat line read by
// modern sysstat `iostat` (>= 12.x) for a single Pod-owned block device.
func RenderBlockStatLine(dev BlockDevice, ioStat map[string]IOStatEntry, hostDiskstats map[string]HostDiskstat) []byte {
	var keyBuf [24]byte
	kb := strconv.AppendUint(keyBuf[:0], uint64(dev.Major), 10)
	kb = append(kb, ':')
	kb = strconv.AppendUint(kb, uint64(dev.Minor), 10)
	st := ioStat[string(kb)]
	var timing HostDiskstat
	if dev.Exclusive && (st.RIos > 0 || st.WIos > 0) {
		timing = hostDiskstats[string(kb)]
	}
	return appendBlockStatValues(make([]byte, 0, 64), st, timing)
}

// RenderBlockStatLineDirect formats /sys/block/<dev>/stat without intermediate maps.
func RenderBlockStatLineDirect(dev BlockDevice, ioRaw []byte, hostDiskstatsRaw []byte) []byte {
	var devs [1]BlockDevice
	var ioEntries [1]IOStatEntry
	var hsEntries [1]HostDiskstat
	devs[0] = dev
	ParseIOStatForDevices(ioRaw, devs[:], ioEntries[:])
	if dev.Exclusive && (ioEntries[0].RIos > 0 || ioEntries[0].WIos > 0) && len(hostDiskstatsRaw) > 0 {
		ParseHostDiskstatsForDevices(hostDiskstatsRaw, devs[:], hsEntries[:])
	}
	return appendBlockStatValues(make([]byte, 0, 64), ioEntries[0], hsEntries[0])
}

func appendUintRight(dst []byte, v uint64, width int) []byte {
	var numBuf [24]byte
	num := strconv.AppendUint(numBuf[:0], v, 10)
	for pad := width - len(num); pad > 0; pad-- {
		dst = append(dst, ' ')
	}
	return append(dst, num...)
}

func appendDiskstatsHeader(dst []byte, maj, min uint32, name string) []byte {
	dst = appendUintRight(dst, uint64(maj), 4)
	dst = append(dst, ' ')
	dst = appendUintRight(dst, uint64(min), 7)
	dst = append(dst, ' ')
	dst = append(dst, name...)
	dst = append(dst, ' ')
	return dst
}

func appendBlockStatValues(dst []byte, st IOStatEntry, timing HostDiskstat) []byte {
	rdSectors := st.RBytes / 512
	wrSectors := st.WBytes / 512
	dcSectors := st.DBytes / 512

	dst = strconv.AppendUint(dst, st.RIos, 10)
	dst = append(dst, " 0 "...)
	dst = strconv.AppendUint(dst, rdSectors, 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, timing.RdTicks, 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, st.WIos, 10)
	dst = append(dst, " 0 "...)
	dst = strconv.AppendUint(dst, wrSectors, 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, timing.WrTicks, 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, timing.IOsInProgress, 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, timing.TotTicks, 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, timing.RqTicks, 10)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, st.DIos, 10)
	dst = append(dst, " 0 "...)
	dst = strconv.AppendUint(dst, dcSectors, 10)
	dst = append(dst, " 0 0 0\n"...)
	return dst
}
