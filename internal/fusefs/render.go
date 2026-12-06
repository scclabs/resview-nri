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
	"fmt"
	"math"
	"strconv"
	"strings"
)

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

// ParseKeyValueInt64 parses whitespace-separated "key value" lines (cgroup v2
// memory.stat / cpu.stat).
func ParseKeyValueInt64(raw []byte) map[string]int64 {
	out := make(map[string]int64, 32)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
			out[fields[0]] = v
		}
	}
	return out
}

// ParseLimitInt64 parses a single integer or "max" (returning 0 for unlimited).
func ParseLimitInt64(raw []byte) int64 {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

// ParseCPUMax parses cgroup v2 cpu.max ("<quota> <period>") and returns the
// rounded-up logical CPU count, or 0 when unlimited ("max").
func ParseCPUMax(raw []byte) int {
	fields := strings.Fields(string(raw))
	if len(fields) < 2 || fields[0] == "max" {
		return 0
	}
	quota, err1 := strconv.ParseInt(fields[0], 10, 64)
	period, err2 := strconv.ParseInt(fields[1], 10, 64)
	if err1 != nil || err2 != nil || quota <= 0 || period <= 0 {
		return 0
	}
	n := int((quota + period - 1) / period)
	if n < 1 {
		n = 1
	}
	return n
}

// ParseCPUSetCount counts CPUs listed in a Linux cpulist string (e.g. "0-3,8-11").
func ParseCPUSetCount(raw []byte) int {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0
	}
	total := 0
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if loStr, hiStr, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(loStr)
			hi, err2 := strconv.Atoi(hiStr)
			if err1 == nil && err2 == nil && hi >= lo {
				total += hi - lo + 1
			}
		} else if _, err := strconv.Atoi(part); err == nil {
			total++
		}
	}
	return total
}

// ParseIOStat parses cgroup v2 io.stat into a map keyed by "major:minor".
func ParseIOStat(raw []byte) map[string]IOStatEntry {
	out := make(map[string]IOStatEntry)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		var e IOStatEntry
		for _, tok := range fields[1:] {
			k, vStr, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			v, err := strconv.ParseUint(vStr, 10, 64)
			if err != nil {
				continue
			}
			switch k {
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
		out[fields[0]] = e
	}
	return out
}

// ParseHostDiskstats parses host /proc/diskstats timing fields keyed by "major:minor".
func ParseHostDiskstats(raw []byte) map[string]HostDiskstat {
	out := make(map[string]HostDiskstat)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 14 {
			continue
		}
		key := fields[0] + ":" + fields[1]
		rdTicks, _ := strconv.ParseUint(fields[6], 10, 64)
		wrTicks, _ := strconv.ParseUint(fields[10], 10, 64)
		iosPgr, _ := strconv.ParseUint(fields[11], 10, 64)
		totTicks, _ := strconv.ParseUint(fields[12], 10, 64)
		rqTicks, _ := strconv.ParseUint(fields[13], 10, 64)
		out[key] = HostDiskstat{
			RdTicks:       rdTicks,
			WrTicks:       wrTicks,
			IOsInProgress: iosPgr,
			TotTicks:      totTicks,
			RqTicks:       rqTicks,
		}
	}
	return out
}

// RenderMeminfo synthesizes a container-scoped /proc/meminfo matching procps
// `free`, `top`, `vmstat`, and psutil expectations using cgroup v2 counters.
func RenderMeminfo(hostMeminfo []byte, cgMemMax, cgMemCurrent int64, cgStat map[string]int64, cgSwapMax, cgSwapCurrent int64) []byte {
	hostMemTotalKB := parseMeminfoKB(hostMeminfo, "MemTotal")
	memTotalKB := hostMemTotalKB
	if cgMemMax > 0 {
		limitKB := cgMemMax / 1024
		if memTotalKB == 0 || limitKB < memTotalKB {
			memTotalKB = limitKB
		}
	}
	if memTotalKB <= 0 {
		return hostMeminfo
	}

	currentKB := clampRange(cgMemCurrent/1024, 0, memTotalKB)
	memFreeKB := clampRange(memTotalKB-currentKB, 0, memTotalKB)

	anonKB := cgStat["anon"] / 1024
	fileKB := cgStat["file"] / 1024
	shmemKB := cgStat["shmem"] / 1024
	// cgroup v2 `file` includes `shmem` (tmpfs /dev/shm). Separating reclaimable
	// file page cache from non-reclaimable shmem ensures `free` reports
	// buff/cache = reclaimable cache and available accurately reflects headroom.
	cachedKB := max(fileKB-shmemKB, 0)
	sReclaimableKB := cgStat["slab_reclaimable"] / 1024
	sUnreclaimKB := cgStat["slab_unreclaimable"] / 1024
	slabKB := sReclaimableKB + sUnreclaimKB
	activeAnonKB := cgStat["active_anon"] / 1024
	inactiveAnonKB := cgStat["inactive_anon"] / 1024
	activeFileKB := cgStat["active_file"] / 1024
	inactiveFileKB := cgStat["inactive_file"] / 1024
	unevictableKB := cgStat["unevictable"] / 1024
	dirtyKB := cgStat["file_dirty"] / 1024
	writebackKB := cgStat["file_writeback"] / 1024
	mappedKB := cgStat["file_mapped"] / 1024
	kernelStackKB := cgStat["kernel_stack"] / 1024
	pageTablesKB := cgStat["pagetables"] / 1024

	memAvailKB := clampRange(memFreeKB+cachedKB+sReclaimableKB, memFreeKB, memTotalKB)

	swapTotalKB := int64(0)
	swapFreeKB := int64(0)
	if cgSwapMax > 0 {
		swapTotalKB = cgSwapMax / 1024
		swapUsedKB := clampRange(cgSwapCurrent/1024, 0, swapTotalKB)
		swapFreeKB = swapTotalKB - swapUsedKB
	}

	overrides := map[string]int64{
		"MemTotal":       memTotalKB,
		"MemFree":        memFreeKB,
		"MemAvailable":   memAvailKB,
		"Buffers":        0,
		"Cached":         cachedKB,
		"SwapCached":     0,
		"Active":         activeAnonKB + activeFileKB,
		"Inactive":       inactiveAnonKB + inactiveFileKB,
		"Active(anon)":   activeAnonKB,
		"Inactive(anon)": inactiveAnonKB,
		"Active(file)":   activeFileKB,
		"Inactive(file)": inactiveFileKB,
		"Unevictable":    unevictableKB,
		"Mlocked":        0,
		"SwapTotal":      swapTotalKB,
		"SwapFree":       swapFreeKB,
		"Dirty":          dirtyKB,
		"Writeback":      writebackKB,
		"AnonPages":      anonKB,
		"Mapped":         mappedKB,
		"Shmem":          shmemKB,
		"KReclaimable":   sReclaimableKB,
		"Slab":           slabKB,
		"SReclaimable":   sReclaimableKB,
		"SUnreclaim":     sUnreclaimKB,
		"KernelStack":    kernelStackKB,
		"PageTables":     pageTablesKB,
	}

	var buf bytes.Buffer
	buf.Grow(len(hostMeminfo))
	seen := make(map[string]bool, len(overrides))
	for line := range strings.SplitSeq(string(hostMeminfo), "\n") {
		if line == "" {
			continue
		}
		key, _, hasColon := strings.Cut(line, ":")
		if hasColon {
			if val, ok := overrides[key]; ok {
				seen[key] = true
				fmt.Fprintf(&buf, "%-16s %7d kB\n", key+":", val)
				continue
			}
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	// Guarantee essential fields exist even if a minimal template omitted them.
	for _, key := range []string{"MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached", "Shmem", "SwapTotal", "SwapFree"} {
		if !seen[key] {
			fmt.Fprintf(&buf, "%-16s %7d kB\n", key+":", overrides[key])
		}
	}
	return buf.Bytes()
}

func parseMeminfoKB(raw []byte, target string) int64 {
	prefix := target + ":"
	for line := range strings.SplitSeq(string(raw), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(line[len(prefix):])
		if len(fields) == 0 {
			return 0
		}
		v, _ := strconv.ParseInt(fields[0], 10, 64)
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
		return hostCPUInfo
	}
	stanzas := splitCPUInfoStanzas(string(hostCPUInfo))
	if len(stanzas) == 0 {
		return hostCPUInfo
	}
	template := stanzas[0]

	var buf bytes.Buffer
	for i := 0; i < numCPUs; i++ {
		stanza := template
		if i < len(stanzas) {
			stanza = stanzas[i]
		}
		for line := range strings.SplitSeq(stanza, "\n") {
			if line == "" {
				continue
			}
			keyPart, _, ok := strings.Cut(line, ":")
			if !ok {
				buf.WriteString(line)
				buf.WriteByte('\n')
				continue
			}
			keyTrim := strings.TrimSpace(keyPart)
			switch keyTrim {
			case "processor":
				fmt.Fprintf(&buf, "%s: %d\n", keyPart, i)
			case "physical id":
				fmt.Fprintf(&buf, "%s: 0\n", keyPart)
			case "siblings", "cpu cores":
				fmt.Fprintf(&buf, "%s: %d\n", keyPart, numCPUs)
			case "core id", "apicid", "initial apicid":
				fmt.Fprintf(&buf, "%s: %d\n", keyPart, i)
			default:
				buf.WriteString(line)
				buf.WriteByte('\n')
			}
		}
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func splitCPUInfoStanzas(raw string) []string {
	var stanzas []string
	var cur strings.Builder
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			if cur.Len() > 0 {
				if strings.Contains(cur.String(), "processor") {
					stanzas = append(stanzas, cur.String())
				}
				cur.Reset()
			}
			continue
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
	}
	if cur.Len() > 0 && strings.Contains(cur.String(), "processor") {
		stanzas = append(stanzas, cur.String())
	}
	return stanzas
}

// RenderStat synthesizes container-scoped /proc/stat with numCPUs rows whose
// sum matches the aggregate `cpu` row, using cgroup v2 cpu.stat ticks (100Hz).
func RenderStat(numCPUs int, cpuStat map[string]int64, uptimeSec float64, startUnix int64) []byte {
	if numCPUs < 1 {
		numCPUs = 1
	}
	if uptimeSec < 0 {
		uptimeSec = 0
	}
	userTicks := uint64(max(cpuStat["user_usec"], 0)) / 10000
	sysTicks := uint64(max(cpuStat["system_usec"], 0)) / 10000
	capTicks := uint64(math.Round(uptimeSec*100.0)) * uint64(numCPUs)
	usedTicks := userTicks + sysTicks
	var idleTicks uint64
	if capTicks > usedTicks {
		idleTicks = capTicks - usedTicks
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "cpu  %d 0 %d %d 0 0 0 0 0 0\n", userTicks, sysTicks, idleTicks)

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
		fmt.Fprintf(&buf, "cpu%d %d 0 %d %d 0 0 0 0 0 0\n", i, u, s, id)
	}
	fmt.Fprintf(&buf, "intr 0\nctxt 0\nbtime %d\nprocesses 1\nprocs_running 1\nprocs_blocked 0\nsoftirq 0 0 0 0 0 0 0 0 0 0 0\n", startUnix)
	return buf.Bytes()
}

// RenderUptime formats container /proc/uptime.
func RenderUptime(uptimeSec float64, numCPUs int, usageUsec int64) []byte {
	if uptimeSec < 0 {
		uptimeSec = 0
	}
	if numCPUs < 1 {
		numCPUs = 1
	}
	usedSec := float64(max(usageUsec, 0)) / 1e6
	idleSec := uptimeSec*float64(numCPUs) - usedSec
	if idleSec < 0 {
		idleSec = 0
	}
	return fmt.Appendf(nil, "%.2f %.2f\n", uptimeSec, idleSec)
}

// RenderDiskstats synthesizes a container-scoped /proc/diskstats listing only
// the block devices owned by the Pod, combining cgroup v2 io.stat counters
// with optional exclusive-device timing metrics.
func RenderDiskstats(devices []BlockDevice, ioStat map[string]IOStatEntry, hostDiskstats map[string]HostDiskstat) []byte {
	var buf bytes.Buffer
	for _, dev := range devices {
		fmt.Fprintf(&buf, "%4d %7d %s %s",
			dev.Major, dev.Minor, dev.Name,
			RenderBlockStatLine(dev, ioStat, hostDiskstats),
		)
	}
	return buf.Bytes()
}

// RenderBlockStatLine formats the 17-field /sys/block/<dev>/stat line read by
// modern sysstat `iostat` (>= 12.x) for a single Pod-owned block device.
func RenderBlockStatLine(dev BlockDevice, ioStat map[string]IOStatEntry, hostDiskstats map[string]HostDiskstat) []byte {
	key := fmt.Sprintf("%d:%d", dev.Major, dev.Minor)
	st := ioStat[key]
	rdSectors := st.RBytes / 512
	wrSectors := st.WBytes / 512
	dcSectors := st.DBytes / 512

	var timing HostDiskstat
	if dev.Exclusive && (st.RIos > 0 || st.WIos > 0) {
		timing = hostDiskstats[key]
	}
	return fmt.Appendf(nil, "%d 0 %d %d %d 0 %d %d %d %d %d %d 0 %d 0 0 0\n",
		st.RIos, rdSectors, timing.RdTicks,
		st.WIos, wrSectors, timing.WrTicks,
		timing.IOsInProgress, timing.TotTicks, timing.RqTicks,
		st.DIos, dcSectors,
	)
}
