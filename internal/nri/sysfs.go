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

		for _, ce := range tmpl.cacheEntries {
			cDir := filepath.Join(cpuDir, "cache", ce.name)
			if !isNewCPU && ce.level < 3 {
				continue
			}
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
				if !isNewCPU && k != "shared_cpu_list" && k != "shared_cpu_map" {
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

	// Prune stale cpu<j> directories if a pod was resized downward.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "cpu") {
			continue
		}
		if idx, err := strconv.Atoi(strings.TrimPrefix(e.Name(), "cpu")); err == nil && idx >= numCPUs {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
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
	if isNew {
		if err := os.MkdirAll(node0, 0o755); err != nil {
			return fmt.Errorf("mkdir sys-node %s: %w", node0, err)
		}
		staticFiles := [6][2]string{
			{filepath.Join(dir, "online"), "0\n"},
			{filepath.Join(dir, "possible"), "0\n"},
			{filepath.Join(dir, "has_cpu"), "0\n"},
			{filepath.Join(dir, "has_memory"), "0\n"},
			{filepath.Join(dir, "has_normal_memory"), "0\n"},
			{filepath.Join(node0, "distance"), "10\n"},
		}
		for _, kv := range staticFiles {
			if err := writeNewTextFile(kv[0], kv[1]); err != nil {
				return err
			}
		}
	}
	if err := writeTextFile(filepath.Join(node0, "cpulist"), FormatCPURange(numCPUs)+"\n"); err != nil {
		return err
	}
	return writeTextFile(filepath.Join(node0, "cpumap"), FormatCPUMask(numCPUs)+"\n")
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
