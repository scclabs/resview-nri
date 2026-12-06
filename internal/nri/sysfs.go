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

	"github.com/scclabs/resview-nri/internal/fusefs"
)

// FormatCPURange formats 0..(n-1) as a Linux cpulist string ("0" or "0-7").
func FormatCPURange(n int) string {
	if n <= 1 {
		return "0"
	}
	return fmt.Sprintf("0-%d", n-1)
}

// FormatCPUMask formats a bitmask for all CPUs 0..(n-1) as comma-separated
// 32-bit hex groups (Linux sysfs cpumap format, MSB group first).
func FormatCPUMask(n int) string {
	if n < 1 {
		n = 1
	}
	words := (n + 31) / 32
	parts := make([]string, words)
	for w := 0; w < words; w++ {
		var mask uint32
		for b := 0; b < 32; b++ {
			cpu := w*32 + b
			if cpu < n {
				mask |= 1 << uint(b)
			}
		}
		parts[words-1-w] = fmt.Sprintf("%08x", mask)
	}
	return strings.Join(parts, ",")
}

// FormatSingleCPUMask formats a bitmask with only cpuIndex set, padded to the
// same 32-bit word width as totalCPUs.
func FormatSingleCPUMask(cpuIndex, totalCPUs int) string {
	if totalCPUs < 1 {
		totalCPUs = 1
	}
	words := (totalCPUs + 31) / 32
	parts := make([]string, words)
	for w := 0; w < words; w++ {
		var mask uint32
		if cpuIndex >= w*32 && cpuIndex < (w+1)*32 {
			mask = 1 << uint(cpuIndex-w*32)
		}
		parts[words-1-w] = fmt.Sprintf("%08x", mask)
	}
	return strings.Join(parts, ",")
}

// WriteSysCPU creates or updates a clean synthetic /sys/devices/system/cpu
// directory for numCPUs logical processors so `lscpu`, glibc, and Python see
// a coherent single-socket CPU topology without nested host sysfs mounts.
func WriteSysCPU(dir, hostSysCPU string, numCPUs int) error {
	if numCPUs < 1 {
		numCPUs = 1
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir sys-cpu %s: %w", dir, err)
	}

	cpuRange := FormatCPURange(numCPUs)
	allMask := FormatCPUMask(numCPUs)

	topFiles := map[string]string{
		"online":     cpuRange + "\n",
		"present":    cpuRange + "\n",
		"possible":   cpuRange + "\n",
		"offline":    "\n",
		"isolated":   "\n",
		"kernel_max": fmt.Sprintf("%d\n", numCPUs-1),
	}
	for name, content := range topFiles {
		if err := writeTextFile(filepath.Join(dir, name), content); err != nil {
			return err
		}
	}

	// Copy host CPU vulnerability mitigations if present (read by lscpu).
	copyDirFiles(filepath.Join(hostSysCPU, "vulnerabilities"), filepath.Join(dir, "vulnerabilities"))

	// Snapshot host cpu0 cache & cpufreq metadata once so lscpu prints real cache sizes and MHz.
	cacheEntries := readHostCacheTemplates(filepath.Join(hostSysCPU, "cpu0", "cache"))
	freqFiles := readHostSimpleFiles(filepath.Join(hostSysCPU, "cpu0", "cpufreq"), []string{
		"cpuinfo_max_freq", "cpuinfo_min_freq", "scaling_cur_freq",
	})

	for i := 0; i < numCPUs; i++ {
		cpuDir := filepath.Join(dir, fmt.Sprintf("cpu%d", i))
		topoDir := filepath.Join(cpuDir, "topology")
		if err := os.MkdirAll(topoDir, 0o755); err != nil {
			return err
		}
		if i > 0 {
			if err := writeTextFile(filepath.Join(cpuDir, "online"), "1\n"); err != nil {
				return err
			}
		}

		idxStr := strconv.Itoa(i)
		singleMask := FormatSingleCPUMask(i, numCPUs)
		topo := map[string]string{
			"physical_package_id": "0\n",
			"die_id":              "0\n",
			"core_id":             idxStr + "\n",
			"thread_siblings_list": idxStr + "\n",
			"thread_siblings":     singleMask + "\n",
			"core_cpus_list":      idxStr + "\n",
			"core_cpus":           singleMask + "\n",
			"core_siblings_list":  cpuRange + "\n",
			"core_siblings":       allMask + "\n",
			"package_cpus_list":   cpuRange + "\n",
			"package_cpus":        allMask + "\n",
			"die_cpus_list":       cpuRange + "\n",
			"die_cpus":            allMask + "\n",
		}
		for k, v := range topo {
			if err := writeTextFile(filepath.Join(topoDir, k), v); err != nil {
				return err
			}
		}

		if len(freqFiles) > 0 {
			freqDir := filepath.Join(cpuDir, "cpufreq")
			if err := os.MkdirAll(freqDir, 0o755); err == nil {
				for k, v := range freqFiles {
					_ = writeTextFile(filepath.Join(freqDir, k), v)
				}
			}
		}

		for _, ce := range cacheEntries {
			cDir := filepath.Join(cpuDir, "cache", ce.name)
			if err := os.MkdirAll(cDir, 0o755); err != nil {
				continue
			}
			sharedList := idxStr
			sharedMap := singleMask
			cacheID := idxStr
			if ce.level >= 3 {
				sharedList = cpuRange
				sharedMap = allMask
				cacheID = "0"
			}
			for k, v := range ce.files {
				switch k {
				case "shared_cpu_list":
					v = sharedList + "\n"
				case "shared_cpu_map":
					v = sharedMap + "\n"
				case "id":
					v = cacheID + "\n"
				}
				_ = writeTextFile(filepath.Join(cDir, k), v)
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
	}
	node0 := filepath.Join(dir, "node0")
	if err := os.MkdirAll(node0, 0o755); err != nil {
		return fmt.Errorf("mkdir sys-node %s: %w", node0, err)
	}
	files := map[string]string{
		filepath.Join(dir, "online"):           "0\n",
		filepath.Join(dir, "possible"):         "0\n",
		filepath.Join(dir, "has_cpu"):          "0\n",
		filepath.Join(dir, "has_memory"):       "0\n",
		filepath.Join(dir, "has_normal_memory"): "0\n",
		filepath.Join(node0, "cpulist"):        FormatCPURange(numCPUs) + "\n",
		filepath.Join(node0, "cpumap"):         FormatCPUMask(numCPUs) + "\n",
		filepath.Join(node0, "distance"):       "10\n",
	}
	for p, content := range files {
		if err := writeTextFile(p, content); err != nil {
			return err
		}
	}
	return nil
}

// WriteSysBlock writes a clean /sys/block view containing only Pod-owned
// block devices so `iostat` recognizes them as whole disks and hides host disks.
func WriteSysBlock(dir string, devices []fusefs.BlockDevice) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir sys-block %s: %w", dir, err)
	}
	for _, dev := range devices {
		qDir := filepath.Join(dir, dev.Name, "queue")
		if err := os.MkdirAll(qDir, 0o755); err != nil {
			return err
		}
		sectorSize := dev.HwSectorSize
		if sectorSize == 0 {
			sectorSize = 512
		}
		files := map[string]string{
			filepath.Join(dir, dev.Name, "dev"):        fmt.Sprintf("%d:%d\n", dev.Major, dev.Minor),
			filepath.Join(dir, dev.Name, "size"):       fmt.Sprintf("%d\n", dev.Sectors),
			filepath.Join(dir, dev.Name, "stat"):       "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
			filepath.Join(dir, dev.Name, "removable"):  "0\n",
			filepath.Join(dir, dev.Name, "ro"):         "0\n",
			filepath.Join(qDir, "hw_sector_size"):      fmt.Sprintf("%d\n", sectorSize),
			filepath.Join(qDir, "logical_block_size"):  fmt.Sprintf("%d\n", sectorSize),
			filepath.Join(qDir, "physical_block_size"): fmt.Sprintf("%d\n", sectorSize),
		}
		for p, content := range files {
			if err := writeTextFile(p, content); err != nil {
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

func copyDirFiles(srcDir, dstDir string) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(srcDir, e.Name()))
		if err == nil {
			_ = writeTextFile(filepath.Join(dstDir, e.Name()), string(raw))
		}
	}
}

func writeTextFile(path, content string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o444); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
