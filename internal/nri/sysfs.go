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

package nri

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

const hexDigits = "0123456789abcdef"

type hostCPUTemplate struct {
	vulnerabilities map[string]string
	cacheEntries    []cacheTemplate
	freqFiles       map[string]string
	regsIDFiles     map[string]string
}

var (
	hostCPUCacheMu sync.RWMutex
	hostCPUCache   = make(map[string]*hostCPUTemplate)
)

func getHostCPUTemplate(hostSysCPU string) *hostCPUTemplate {
	hostCPUCacheMu.RLock()
	if tmpl, ok := hostCPUCache[hostSysCPU]; ok {
		hostCPUCacheMu.RUnlock()
		return tmpl
	}
	hostCPUCacheMu.RUnlock()

	tmpl := &hostCPUTemplate{
		vulnerabilities: readAllSmallFiles(filepath.Join(hostSysCPU, "vulnerabilities")),
		cacheEntries:    readHostCacheTemplates(filepath.Join(hostSysCPU, "cpu0", "cache")),
		freqFiles: readHostSimpleFiles(filepath.Join(hostSysCPU, "cpu0", "cpufreq"), []string{
			"cpuinfo_max_freq", "cpuinfo_min_freq", "scaling_cur_freq",
		}),
		regsIDFiles: readHostSimpleFiles(filepath.Join(hostSysCPU, "cpu0", "regs", "identification"), []string{
			"midr_el1", "revidr_el1",
		}),
	}
	hostCPUCacheMu.Lock()
	hostCPUCache[hostSysCPU] = tmpl
	hostCPUCacheMu.Unlock()
	return tmpl
}

// FormatCPURange formats 0..(n-1) as a Linux cpulist string ("0" or "0-7").
func FormatCPURange(n int) string {
	if n <= 1 {
		return "0"
	}
	return "0-" + strconv.Itoa(n-1)
}

func appendHexUint32(dst []byte, v uint32) []byte {
	for shift := 28; shift >= 0; shift -= 4 {
		dst = append(dst, hexDigits[(v>>shift)&0xf])
	}
	return dst
}

// FormatCPUMask formats a bitmask for all CPUs 0..(n-1) as comma-separated
// 32-bit hex groups (Linux sysfs cpumap format, MSB group first).
func FormatCPUMask(n int) string {
	if n < 1 {
		n = 1
	} else if n > fusefs.MaxVirtualCPUs {
		n = fusefs.MaxVirtualCPUs
	}
	words := (n + 31) / 32
	buf := make([]byte, 0, words*9)
	for w := words - 1; w >= 0; w-- {
		if len(buf) > 0 {
			buf = append(buf, ',')
		}
		var mask uint32
		rem := n - w*32
		if rem >= 32 {
			mask = 0xffffffff
		} else if rem > 0 {
			mask = (uint32(1) << uint(rem)) - 1
		}
		buf = appendHexUint32(buf, mask)
	}
	return string(buf)
}

// FormatSingleCPUMask formats a bitmask with only cpuIndex set, padded to the
// same 32-bit word width as totalCPUs.
func FormatSingleCPUMask(cpuIndex, totalCPUs int) string {
	if totalCPUs < 1 {
		totalCPUs = 1
	} else if totalCPUs > fusefs.MaxVirtualCPUs {
		totalCPUs = fusefs.MaxVirtualCPUs
	}
	words := (totalCPUs + 31) / 32
	buf := make([]byte, 0, words*9)
	for w := words - 1; w >= 0; w-- {
		if len(buf) > 0 {
			buf = append(buf, ',')
		}
		var mask uint32
		if cpuIndex >= w*32 && cpuIndex < (w+1)*32 {
			mask = 1 << uint(cpuIndex-w*32)
		}
		buf = appendHexUint32(buf, mask)
	}
	return string(buf)
}

func formatCPUList(ids []int) string {
	if len(ids) == 0 {
		return ""
	}
	var b strings.Builder
	start := ids[0]
	prev := ids[0]
	flushRange := func(lo, hi int) {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(lo))
		if hi > lo {
			b.WriteByte('-')
			b.WriteString(strconv.Itoa(hi))
		}
	}
	for _, id := range ids[1:] {
		if id == prev+1 {
			prev = id
			continue
		}
		flushRange(start, prev)
		start = id
		prev = id
	}
	flushRange(start, prev)
	return b.String()
}

func formatCPUMaskForIDs(ids []int, totalCPUs int) string {
	if totalCPUs < 1 {
		totalCPUs = 1
	} else if totalCPUs > fusefs.MaxVirtualCPUs {
		totalCPUs = fusefs.MaxVirtualCPUs
	}
	words := (totalCPUs + 31) / 32
	masks := make([]uint32, words)
	for _, id := range ids {
		if id >= 0 && id < totalCPUs {
			masks[id/32] |= 1 << uint(id%32)
		}
	}
	buf := make([]byte, 0, words*9)
	for w := words - 1; w >= 0; w-- {
		if len(buf) > 0 {
			buf = append(buf, ',')
		}
		buf = appendHexUint32(buf, masks[w])
	}
	return string(buf)
}

// WriteSysCPU creates or updates a clean synthetic /sys/devices/system/cpu
// directory for numCPUs logical processors so `lscpu`, glibc, and Python see
// a coherent single-socket CPU topology without nested host sysfs mounts.
func WriteSysCPU(dir, hostSysCPU string, numCPUs int) error {
	if numCPUs < 1 {
		numCPUs = 1
	} else if numCPUs > fusefs.MaxVirtualCPUs {
		numCPUs = fusefs.MaxVirtualCPUs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir sys-cpu %s: %w", dir, err)
	}

	cpuRange := FormatCPURange(numCPUs)
	cpuRangeNL := cpuRange + "\n"
	allMaskNL := FormatCPUMask(numCPUs) + "\n"

	topFiles := [6][2]string{
		{"online", cpuRangeNL},
		{"present", cpuRangeNL},
		{"possible", cpuRangeNL},
		{"offline", "\n"},
		{"isolated", "\n"},
		{"kernel_max", strconv.Itoa(numCPUs-1) + "\n"},
	}
	for _, kv := range topFiles {
		if err := writeTextFile(filepath.Join(dir, kv[0]), kv[1]); err != nil {
			return err
		}
	}

	tmpl := getHostCPUTemplate(hostSysCPU)
	if len(tmpl.vulnerabilities) > 0 {
		vulnDir := filepath.Join(dir, "vulnerabilities")
		if _, err := os.Stat(vulnDir); os.IsNotExist(err) {
			if os.MkdirAll(vulnDir, 0o755) == nil {
				for k, v := range tmpl.vulnerabilities {
					_ = writeNewTextFile(filepath.Join(vulnDir, k), v)
				}
			}
		}
	}

	for i := 0; i < numCPUs; i++ {
		cpuDir := filepath.Join(dir, "cpu"+strconv.Itoa(i))
		topoDir := filepath.Join(cpuDir, "topology")
		_, cpuExistedErr := os.Stat(topoDir)
		isNewCPU := os.IsNotExist(cpuExistedErr)
		if isNewCPU {
			if err := os.MkdirAll(topoDir, 0o755); err != nil {
				return err
			}
		}
		if i > 0 && isNewCPU {
			if err := writeNewTextFile(filepath.Join(cpuDir, "online"), "1\n"); err != nil {
				return err
			}
		}

		idxStr := strconv.Itoa(i)
		idxNL := idxStr + "\n"
		singleMaskNL := FormatSingleCPUMask(i, numCPUs) + "\n"
		if !isNewCPU {
			// If previously written in host topology mode, reset all virtual topology files.
			for _, expect := range [5][2]string{
				{"physical_package_id", "0\n"},
				{"die_id", "0\n"},
				{"core_id", idxNL},
				{"thread_siblings_list", idxNL},
				{"core_cpus_list", idxNL},
			} {
				if raw, err := os.ReadFile(filepath.Join(topoDir, expect[0])); err != nil || string(raw) != expect[1] {
					isNewCPU = true
					break
				}
			}
		}
		if isNewCPU {
			topo := [13][2]string{
				{"physical_package_id", "0\n"},
				{"die_id", "0\n"},
				{"core_id", idxNL},
				{"thread_siblings_list", idxNL},
				{"thread_siblings", singleMaskNL},
				{"core_cpus_list", idxNL},
				{"core_cpus", singleMaskNL},
				{"core_siblings_list", cpuRangeNL},
				{"core_siblings", allMaskNL},
				{"package_cpus_list", cpuRangeNL},
				{"package_cpus", allMaskNL},
				{"die_cpus_list", cpuRangeNL},
				{"die_cpus", allMaskNL},
			}
			for _, kv := range topo {
				if err := writeNewTextFile(filepath.Join(topoDir, kv[0]), kv[1]); err != nil {
					return err
				}
			}
		} else {
			// On resize, only mask/sibling files whose values depend on numCPUs need atomic update.
			topoResize := [8][2]string{
				{"thread_siblings", singleMaskNL},
				{"core_cpus", singleMaskNL},
				{"core_siblings_list", cpuRangeNL},
				{"core_siblings", allMaskNL},
				{"package_cpus_list", cpuRangeNL},
				{"package_cpus", allMaskNL},
				{"die_cpus_list", cpuRangeNL},
				{"die_cpus", allMaskNL},
			}
			for _, kv := range topoResize {
				if err := writeTextFile(filepath.Join(topoDir, kv[0]), kv[1]); err != nil {
					return err
				}
			}
		}

		if isNewCPU && len(tmpl.freqFiles) > 0 {
			freqDir := filepath.Join(cpuDir, "cpufreq")
			if os.MkdirAll(freqDir, 0o755) == nil {
				for k, v := range tmpl.freqFiles {
					_ = writeNewTextFile(filepath.Join(freqDir, k), v)
				}
			}
		}

		if isNewCPU && len(tmpl.regsIDFiles) > 0 {
			regsDir := filepath.Join(cpuDir, "regs", "identification")
			if os.MkdirAll(regsDir, 0o755) == nil {
				for k, v := range tmpl.regsIDFiles {
					_ = writeNewTextFile(filepath.Join(regsDir, k), v)
				}
			}
		}

		for _, ce := range tmpl.cacheEntries {
			cDir := filepath.Join(cpuDir, "cache", ce.name)
			if isNewCPU {
				if err := os.MkdirAll(cDir, 0o755); err != nil {
					continue
				}
			}
			sharedList := idxStr
			sharedMap := singleMaskNL
			cacheID := idxStr
			if ce.level >= 3 {
				sharedList = cpuRange
				sharedMap = allMaskNL
				cacheID = "0"
			}
			for k, v := range ce.files {
				if !isNewCPU && k != "shared_cpu_map" && (ce.level < 3 || k != "shared_cpu_list") {
					continue
				}
				switch k {
				case "shared_cpu_list":
					v = sharedList + "\n"
				case "shared_cpu_map":
					v = sharedMap
				case "id":
					v = cacheID + "\n"
				}
				if isNewCPU {
					_ = writeNewTextFile(filepath.Join(cDir, k), v)
				} else {
					_ = writeTextFile(filepath.Join(cDir, k), v)
				}
			}
		}
	}

	pruneNumberedSubdirs(dir, "cpu", numCPUs)
	return nil
}

// WriteSysNode writes a clean single-NUMA-node /sys/devices/system/node view.
func WriteSysNode(dir string, numCPUs int) error {
	if numCPUs < 1 {
		numCPUs = 1
	} else if numCPUs > fusefs.MaxVirtualCPUs {
		numCPUs = fusefs.MaxVirtualCPUs
	}
	node0 := filepath.Join(dir, "node0")
	_, err := os.Stat(node0)
	isNew := os.IsNotExist(err)
	_, hasNode1Err := os.Stat(filepath.Join(dir, "node1"))
	hadMultiNode := hasNode1Err == nil

	if isNew {
		if err := os.MkdirAll(node0, 0o755); err != nil {
			return fmt.Errorf("mkdir sys-node %s: %w", node0, err)
		}
	}
	if isNew || hadMultiNode {
		staticFiles := [6][2]string{
			{filepath.Join(dir, "online"), "0\n"},
			{filepath.Join(dir, "possible"), "0\n"},
			{filepath.Join(dir, "has_cpu"), "0\n"},
			{filepath.Join(dir, "has_memory"), "0\n"},
			{filepath.Join(dir, "has_normal_memory"), "0\n"},
			{filepath.Join(node0, "distance"), "10\n"},
		}
		for _, kv := range staticFiles {
			if err := writeTextFile(kv[0], kv[1]); err != nil {
				return err
			}
		}
	}
	if err := writeTextFile(filepath.Join(node0, "cpulist"), FormatCPURange(numCPUs)+"\n"); err != nil {
		return err
	}
	if err := writeTextFile(filepath.Join(node0, "cpumap"), FormatCPUMask(numCPUs)+"\n"); err != nil {
		return err
	}
	if hadMultiNode {
		pruneNumberedSubdirs(dir, "node", 1)
	}
	return nil
}

type hostCPUTopoInfo struct {
	pkgID           string
	dieID           string
	coreID          string
	threadSibsRaw   []byte
	coreCPUsRaw     []byte
	coreSibsRaw     []byte
	packageCPUsRaw  []byte
	dieCPUsRaw      []byte
	cacheEntries    []cacheTemplate
	freqFiles       map[string]string
	regsIDFiles     map[string]string
}

// WriteSysTopologyHost synthesizes /sys/devices/system/cpu and /sys/devices/system/node
// reflecting the real host SMT/socket/NUMA topology for the container's pinned host cpuIDs,
// remapping host CPU IDs consistently to virtual indices 0..(N-1) so sysfs matches /proc/cpuinfo.
// If len(cpuIDs) == 0 or host topology files are unavailable, it falls back to WriteSysCPU and WriteSysNode.
func WriteSysTopologyHost(sysCPUDir, sysNodeDir, hostSysCPU, hostSysNode string, cpuIDs []int) error {
	normalized := normalizeCPUIDs(cpuIDs)
	if len(normalized) == 0 || hostSysCPU == "" {
		if err := WriteSysCPU(sysCPUDir, hostSysCPU, max(len(normalized), 1)); err != nil {
			return err
		}
		return WriteSysNode(sysNodeDir, max(len(normalized), 1))
	}

	numCPUs := len(normalized)
	hostToVirt := make(map[int]int, numCPUs)
	for virtIdx, hostID := range normalized {
		hostToVirt[hostID] = virtIdx
	}

	infos := make([]hostCPUTopoInfo, numCPUs)
	samePkg := make(map[string][]int)
	sameDie := make(map[string][]int)
	sameCore := make(map[string][]int)

	for virtIdx, hostID := range normalized {
		hostCPUDir := filepath.Join(hostSysCPU, "cpu"+strconv.Itoa(hostID))
		topoSrc := filepath.Join(hostCPUDir, "topology")
		pkgRaw, okPkg := readTrimmedFile(filepath.Join(topoSrc, "physical_package_id"))
		coreRaw, okCore := readTrimmedFile(filepath.Join(topoSrc, "core_id"))
		if !okPkg || !okCore {
			if err := WriteSysCPU(sysCPUDir, hostSysCPU, numCPUs); err != nil {
				return err
			}
			return WriteSysNode(sysNodeDir, numCPUs)
		}
		dieRaw, okDie := readTrimmedFile(filepath.Join(topoSrc, "die_id"))
		if !okDie {
			dieRaw = "0"
		}

		info := hostCPUTopoInfo{
			pkgID:          pkgRaw,
			dieID:          dieRaw,
			coreID:         coreRaw,
			threadSibsRaw:  readOptionalBytes(filepath.Join(topoSrc, "thread_siblings_list")),
			coreCPUsRaw:    readOptionalBytes(filepath.Join(topoSrc, "core_cpus_list")),
			coreSibsRaw:    readOptionalBytes(filepath.Join(topoSrc, "core_siblings_list")),
			packageCPUsRaw: readOptionalBytes(filepath.Join(topoSrc, "package_cpus_list")),
			dieCPUsRaw:     readOptionalBytes(filepath.Join(topoSrc, "die_cpus_list")),
			cacheEntries:   readHostCacheTemplates(filepath.Join(hostCPUDir, "cache")),
			freqFiles: readHostSimpleFiles(filepath.Join(hostCPUDir, "cpufreq"), []string{
				"cpuinfo_max_freq", "cpuinfo_min_freq", "scaling_cur_freq",
			}),
			regsIDFiles: readHostSimpleFiles(filepath.Join(hostCPUDir, "regs", "identification"), []string{
				"midr_el1", "revidr_el1",
			}),
		}
		infos[virtIdx] = info

		dieKey := pkgRaw + ":" + dieRaw
		coreKey := dieKey + ":" + coreRaw
		samePkg[pkgRaw] = append(samePkg[pkgRaw], virtIdx)
		sameDie[dieKey] = append(sameDie[dieKey], virtIdx)
		sameCore[coreKey] = append(sameCore[coreKey], virtIdx)
	}

	if err := os.MkdirAll(sysCPUDir, 0o755); err != nil {
		return fmt.Errorf("mkdir sys-cpu %s: %w", sysCPUDir, err)
	}
	cpuRangeNL := FormatCPURange(numCPUs) + "\n"
	topFiles := [6][2]string{
		{"online", cpuRangeNL},
		{"present", cpuRangeNL},
		{"possible", cpuRangeNL},
		{"offline", "\n"},
		{"isolated", "\n"},
		{"kernel_max", strconv.Itoa(numCPUs-1) + "\n"},
	}
	for _, kv := range topFiles {
		if err := writeTextFile(filepath.Join(sysCPUDir, kv[0]), kv[1]); err != nil {
			return err
		}
	}

	tmpl := getHostCPUTemplate(hostSysCPU)
	if len(tmpl.vulnerabilities) > 0 {
		vulnDir := filepath.Join(sysCPUDir, "vulnerabilities")
		if os.MkdirAll(vulnDir, 0o755) == nil {
			for k, v := range tmpl.vulnerabilities {
				_ = writeTextFile(filepath.Join(vulnDir, k), v)
			}
		}
	}

	for virtIdx, info := range infos {
		cpuDir := filepath.Join(sysCPUDir, "cpu"+strconv.Itoa(virtIdx))
		topoDir := filepath.Join(cpuDir, "topology")
		if err := os.MkdirAll(topoDir, 0o755); err != nil {
			return err
		}
		if virtIdx > 0 {
			if err := writeTextFile(filepath.Join(cpuDir, "online"), "1\n"); err != nil {
				return err
			}
		}

		dieKey := info.pkgID + ":" + info.dieID
		coreKey := dieKey + ":" + info.coreID

		threadVirt := remapCPUList(info.threadSibsRaw, info.coreCPUsRaw, sameCore[coreKey], hostToVirt, virtIdx)
		coreCPUsVirt := remapCPUList(info.coreCPUsRaw, info.threadSibsRaw, sameCore[coreKey], hostToVirt, virtIdx)
		coreSibsVirt := remapCPUList(info.coreSibsRaw, info.packageCPUsRaw, samePkg[info.pkgID], hostToVirt, virtIdx)
		pkgCPUsVirt := remapCPUList(info.packageCPUsRaw, info.coreSibsRaw, samePkg[info.pkgID], hostToVirt, virtIdx)
		dieCPUsVirt := remapCPUList(info.dieCPUsRaw, info.coreSibsRaw, sameDie[dieKey], hostToVirt, virtIdx)

		topo := [13][2]string{
			{"physical_package_id", info.pkgID + "\n"},
			{"die_id", info.dieID + "\n"},
			{"core_id", info.coreID + "\n"},
			{"thread_siblings_list", formatCPUList(threadVirt) + "\n"},
			{"thread_siblings", formatCPUMaskForIDs(threadVirt, numCPUs) + "\n"},
			{"core_cpus_list", formatCPUList(coreCPUsVirt) + "\n"},
			{"core_cpus", formatCPUMaskForIDs(coreCPUsVirt, numCPUs) + "\n"},
			{"core_siblings_list", formatCPUList(coreSibsVirt) + "\n"},
			{"core_siblings", formatCPUMaskForIDs(coreSibsVirt, numCPUs) + "\n"},
			{"package_cpus_list", formatCPUList(pkgCPUsVirt) + "\n"},
			{"package_cpus", formatCPUMaskForIDs(pkgCPUsVirt, numCPUs) + "\n"},
			{"die_cpus_list", formatCPUList(dieCPUsVirt) + "\n"},
			{"die_cpus", formatCPUMaskForIDs(dieCPUsVirt, numCPUs) + "\n"},
		}
		for _, kv := range topo {
			if err := writeTextFile(filepath.Join(topoDir, kv[0]), kv[1]); err != nil {
				return err
			}
		}

		freqFiles := info.freqFiles
		if len(freqFiles) == 0 {
			freqFiles = tmpl.freqFiles
		}
		if len(freqFiles) > 0 {
			freqDir := filepath.Join(cpuDir, "cpufreq")
			if os.MkdirAll(freqDir, 0o755) == nil {
				for k, v := range freqFiles {
					_ = writeTextFile(filepath.Join(freqDir, k), v)
				}
			}
		}

		regsFiles := info.regsIDFiles
		if len(regsFiles) == 0 {
			regsFiles = tmpl.regsIDFiles
		}
		if len(regsFiles) > 0 {
			regsDir := filepath.Join(cpuDir, "regs", "identification")
			if os.MkdirAll(regsDir, 0o755) == nil {
				for k, v := range regsFiles {
					_ = writeTextFile(filepath.Join(regsDir, k), v)
				}
			}
		}

		caches := info.cacheEntries
		if len(caches) == 0 {
			caches = tmpl.cacheEntries
		}
		for _, ce := range caches {
			cDir := filepath.Join(cpuDir, "cache", ce.name)
			if err := os.MkdirAll(cDir, 0o755); err != nil {
				continue
			}
			sharedVirt := []int{virtIdx}
			if rawShared := ce.files["shared_cpu_list"]; rawShared != "" {
				sharedVirt = remapCPUList([]byte(rawShared), nil, nil, hostToVirt, virtIdx)
			}
			for k, v := range ce.files {
				switch k {
				case "shared_cpu_list":
					v = formatCPUList(sharedVirt) + "\n"
				case "shared_cpu_map":
					v = formatCPUMaskForIDs(sharedVirt, numCPUs) + "\n"
				}
				_ = writeTextFile(filepath.Join(cDir, k), v)
			}
		}
	}
	pruneNumberedSubdirs(sysCPUDir, "cpu", numCPUs)

	return writeSysNodeHost(sysNodeDir, hostSysNode, hostToVirt, numCPUs)
}

type activeHostNode struct {
	hostNodeID int
	virtCPUs   []int
	distRaw    string
}

func writeSysNodeHost(sysNodeDir, hostSysNode string, hostToVirt map[int]int, numCPUs int) error {
	if hostSysNode == "" {
		return WriteSysNode(sysNodeDir, numCPUs)
	}
	entries, err := os.ReadDir(hostSysNode)
	if err != nil {
		return WriteSysNode(sysNodeDir, numCPUs)
	}

	var allHostNodes []int
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "node") {
			continue
		}
		idx, convErr := strconv.Atoi(strings.TrimPrefix(e.Name(), "node"))
		if convErr == nil && idx >= 0 {
			allHostNodes = append(allHostNodes, idx)
		}
	}
	if len(allHostNodes) == 0 {
		return WriteSysNode(sysNodeDir, numCPUs)
	}
	slices.Sort(allHostNodes)

	hostNodePos := make(map[int]int, len(allHostNodes))
	for pos, id := range allHostNodes {
		hostNodePos[id] = pos
	}

	var active []activeHostNode
	for _, hostNodeID := range allHostNodes {
		nodeSrc := filepath.Join(hostSysNode, "node"+strconv.Itoa(hostNodeID))
		rawList := readOptionalBytes(filepath.Join(nodeSrc, "cpulist"))
		if len(rawList) == 0 {
			continue
		}
		hostCPUs := fusefs.ParseCPUSetList(rawList)
		var virtCPUs []int
		for _, h := range hostCPUs {
			if v, ok := hostToVirt[h]; ok {
				virtCPUs = append(virtCPUs, v)
			}
		}
		if len(virtCPUs) == 0 {
			continue
		}
		slices.Sort(virtCPUs)
		virtCPUs = slices.Compact(virtCPUs)
		distRaw, _ := readTrimmedFile(filepath.Join(nodeSrc, "distance"))
		active = append(active, activeHostNode{
			hostNodeID: hostNodeID,
			virtCPUs:   virtCPUs,
			distRaw:    distRaw,
		})
	}
	if len(active) == 0 {
		return WriteSysNode(sysNodeDir, numCPUs)
	}

	if err := os.MkdirAll(sysNodeDir, 0o755); err != nil {
		return fmt.Errorf("mkdir sys-node %s: %w", sysNodeDir, err)
	}
	numNodes := len(active)
	nodeRangeNL := FormatCPURange(numNodes) + "\n"
	topFiles := [5][2]string{
		{filepath.Join(sysNodeDir, "online"), nodeRangeNL},
		{filepath.Join(sysNodeDir, "possible"), nodeRangeNL},
		{filepath.Join(sysNodeDir, "has_cpu"), nodeRangeNL},
		{filepath.Join(sysNodeDir, "has_memory"), nodeRangeNL},
		{filepath.Join(sysNodeDir, "has_normal_memory"), nodeRangeNL},
	}
	for _, kv := range topFiles {
		if err := writeTextFile(kv[0], kv[1]); err != nil {
			return err
		}
	}

	for virtNodeIdx, an := range active {
		nDir := filepath.Join(sysNodeDir, "node"+strconv.Itoa(virtNodeIdx))
		if err := os.MkdirAll(nDir, 0o755); err != nil {
			return fmt.Errorf("mkdir sys-node %s: %w", nDir, err)
		}
		if err := writeTextFile(filepath.Join(nDir, "cpulist"), formatCPUList(an.virtCPUs)+"\n"); err != nil {
			return err
		}
		if err := writeTextFile(filepath.Join(nDir, "cpumap"), formatCPUMaskForIDs(an.virtCPUs, numCPUs)+"\n"); err != nil {
			return err
		}
		dist := filterNodeDistance(an.distRaw, virtNodeIdx, active, hostNodePos, len(allHostNodes))
		if err := writeTextFile(filepath.Join(nDir, "distance"), dist); err != nil {
			return err
		}
	}
	pruneNumberedSubdirs(sysNodeDir, "node", numNodes)
	return nil
}

func filterNodeDistance(distRaw string, selfIdx int, active []activeHostNode, hostNodePos map[int]int, totalHostNodes int) string {
	fields := strings.Fields(distRaw)
	if len(fields) == totalHostNodes && totalHostNodes > 0 {
		out := make([]string, 0, len(active))
		valid := true
		for _, a := range active {
			pos, ok := hostNodePos[a.hostNodeID]
			if !ok || pos < 0 || pos >= len(fields) {
				valid = false
				break
			}
			out = append(out, fields[pos])
		}
		if valid && len(out) == len(active) {
			return strings.Join(out, " ") + "\n"
		}
	}
	out := make([]string, len(active))
	for i := range active {
		if i == selfIdx {
			out[i] = "10"
		} else {
			out[i] = "20"
		}
	}
	return strings.Join(out, " ") + "\n"
}

func normalizeCPUIDs(cpuIDs []int) []int {
	if len(cpuIDs) == 0 {
		return nil
	}
	out := make([]int, 0, min(len(cpuIDs), fusefs.MaxVirtualCPUs))
	for _, id := range cpuIDs {
		if id >= 0 {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > fusefs.MaxVirtualCPUs {
		out = out[:fusefs.MaxVirtualCPUs]
	}
	return out
}

func remapCPUList(primary, secondary []byte, fallbackGroup []int, hostToVirt map[int]int, selfVirt int) []int {
	raw := primary
	if len(raw) == 0 {
		raw = secondary
	}
	var out []int
	if len(raw) > 0 {
		for _, hostID := range fusefs.ParseCPUSetList(raw) {
			if virtID, ok := hostToVirt[hostID]; ok {
				out = append(out, virtID)
			}
		}
	} else if len(fallbackGroup) > 0 {
		out = append(out, fallbackGroup...)
	}
	out = append(out, selfVirt)
	slices.Sort(out)
	return slices.Compact(out)
}

func pruneNumberedSubdirs(dir, prefix string, keepCount int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		if idx, err := strconv.Atoi(strings.TrimPrefix(e.Name(), prefix)); err == nil && idx >= keepCount {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}

func readTrimmedFile(path string) (string, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return "", false
	}
	return s, true
}

func readOptionalBytes(path string) []byte {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return raw
}

// WriteSysBlock writes a clean /sys/block view containing only Pod-owned
// block devices so `iostat` recognizes them as whole disks and hides host disks.
func WriteSysBlock(dir string, devices []fusefs.BlockDevice) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir sys-block %s: %w", dir, err)
	}
	for _, dev := range devices {
		if !fusefs.IsSafeDevName(dev.Name) {
			return fmt.Errorf("unsafe block device name %q", dev.Name)
		}
		qDir := filepath.Join(dir, dev.Name, "queue")
		if err := os.MkdirAll(qDir, 0o755); err != nil {
			return err
		}
		sectorSize := dev.HwSectorSize
		if sectorSize == 0 {
			sectorSize = 512
		}
		secStr := strconv.FormatUint(uint64(sectorSize), 10) + "\n"
		files := [8][2]string{
			{filepath.Join(dir, dev.Name, "dev"), fmt.Sprintf("%d:%d\n", dev.Major, dev.Minor)},
			{filepath.Join(dir, dev.Name, "size"), strconv.FormatUint(dev.Sectors, 10) + "\n"},
			{filepath.Join(dir, dev.Name, "stat"), "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"},
			{filepath.Join(dir, dev.Name, "removable"), "0\n"},
			{filepath.Join(dir, dev.Name, "ro"), "0\n"},
			{filepath.Join(qDir, "hw_sector_size"), secStr},
			{filepath.Join(qDir, "logical_block_size"), secStr},
			{filepath.Join(qDir, "physical_block_size"), secStr},
		}
		for _, kv := range files {
			if err := writeTextFile(kv[0], kv[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteProcPartitions writes a clean /proc/partitions file containing only the
// Pod-owned block devices.
func WriteProcPartitions(dst string, devices []fusefs.BlockDevice) error {
	var b strings.Builder
	b.WriteString("major minor  #blocks  name\n\n")
	for _, dev := range devices {
		if !fusefs.IsSafeDevName(dev.Name) {
			continue
		}
		fmt.Fprintf(&b, "%4d %8d %10d %s\n", dev.Major, dev.Minor, dev.Sectors/2, dev.Name)
	}
	return writeTextFile(dst, b.String())
}

// WriteProcSwaps writes an empty /proc/swaps header (no host swap exposed).
func WriteProcSwaps(dst string) error {
	return writeTextFile(dst, "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n")
}

type cacheTemplate struct {
	name  string
	level int
	files map[string]string
}

func readHostCacheTemplates(hostCacheDir string) []cacheTemplate {
	entries, err := os.ReadDir(hostCacheDir)
	if err != nil {
		return nil
	}
	var out []cacheTemplate
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "index") {
			continue
		}
		cDir := filepath.Join(hostCacheDir, e.Name())
		files := readHostSimpleFiles(cDir, []string{
			"id", "level", "type", "size", "coherency_line_size",
			"number_of_sets", "ways_of_associativity", "physical_line_partition",
			"shared_cpu_list", "shared_cpu_map",
		})
		if len(files) == 0 {
			continue
		}
		level, _ := strconv.Atoi(strings.TrimSpace(files["level"]))
		out = append(out, cacheTemplate{name: e.Name(), level: level, files: files})
	}
	return out
}

func readHostSimpleFiles(dir string, names []string) map[string]string {
	out := make(map[string]string, len(names))
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(dir, n))
		if err == nil {
			out[n] = string(raw)
		}
	}
	return out
}

func readAllSmallFiles(srcDir string) map[string]string {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(srcDir, e.Name()))
		if err == nil {
			out[e.Name()] = string(raw)
		}
	}
	return out
}

func writeNewTextFile(path, content string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o444)
	if err != nil {
		if os.IsExist(err) {
			return writeTextFile(path, content)
		}
		return err
	}
	_, werr := f.WriteString(content)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func writeTextFile(path, content string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o444)
	if err == nil {
		_, werr := f.WriteString(content)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}
	if !os.IsExist(err) {
		return err
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmpFile.WriteString(content); err != nil {
		cleanup()
		return err
	}
	if err := tmpFile.Chmod(0o444); err != nil {
		cleanup()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
