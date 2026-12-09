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
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Host sysfs topology is read lazily (per host CPU, on first use) and cached
// for the lifetime of the FUSE server: CPU topology, caches, and NUMA layout
// do not change without a reboot (CPU hotplug is out of scope).

const (
	cacheFileCount = 10
	maxCacheIndex  = 63 // bounded by the 6-bit sub field in FUSE node IDs
	maxVulnFiles   = 63
)

var cacheFileNames = [cacheFileCount]string{
	"id", "level", "type", "size", "coherency_line_size",
	"number_of_sets", "ways_of_associativity", "physical_line_partition",
	"shared_cpu_list", "shared_cpu_map",
}

var freqFileNames = [3]string{"cpuinfo_max_freq", "cpuinfo_min_freq", "scaling_cur_freq"}

var regsFileNames = [2]string{"midr_el1", "revidr_el1"}

type hostCache struct {
	index  int // N in indexN
	level  int
	files  [cacheFileCount]string // raw host content ("" = absent)
	shared []int                  // host CPU IDs sharing this cache
}

type hostCPU struct {
	ok                                               bool // topology readable
	pkg, die, core                                   string
	threadSibs, coreCPUs, coreSibs, pkgCPUs, dieCPUs []int
	caches                                           []hostCache
	freq                                             [3]string
	regs                                             [2]string
}

type hostNode struct {
	id   int
	cpus []int
	dist []string
}

// HostSysfs lazily reads and caches host CPU and NUMA topology.
type HostSysfs struct {
	cpuRoot  string
	nodeRoot string

	mu        sync.Mutex
	cpus      map[int]*hostCPU
	vulnDone  bool
	vulnNames []string
	vulnVals  []string
	nodesDone bool
	nodes     []hostNode
}

// NewHostSysfs returns a reader rooted at sysRoot (normally "/sys").
func NewHostSysfs(sysRoot string) *HostSysfs {
	return &HostSysfs{
		cpuRoot:  filepath.Join(sysRoot, "devices", "system", "cpu"),
		nodeRoot: filepath.Join(sysRoot, "devices", "system", "node"),
		cpus:     make(map[int]*hostCPU),
	}
}

func readSysString(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 64*1024 {
		return ""
	}
	return string(raw)
}

func ensureNL(s string) string {
	if s == "" || strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

// cpu returns the cached host topology for host CPU id.
func (h *HostSysfs) cpu(id int) *hostCPU {
	h.mu.Lock()
	c, ok := h.cpus[id]
	h.mu.Unlock()
	if ok {
		return c
	}
	c = h.loadCPU(id)
	h.mu.Lock()
	if prev, ok := h.cpus[id]; ok {
		c = prev
	} else {
		h.cpus[id] = c
	}
	h.mu.Unlock()
	return c
}

func (h *HostSysfs) loadCPU(id int) *hostCPU {
	dir := filepath.Join(h.cpuRoot, "cpu"+strconv.Itoa(id))
	topo := filepath.Join(dir, "topology")
	c := &hostCPU{}
	pkg := strings.TrimSpace(readSysString(filepath.Join(topo, "physical_package_id")))
	core := strings.TrimSpace(readSysString(filepath.Join(topo, "core_id")))
	if pkg != "" && core != "" {
		c.ok = true
		c.pkg, c.core = pkg, core
		c.die = strings.TrimSpace(readSysString(filepath.Join(topo, "die_id")))
		if c.die == "" {
			c.die = "0"
		}
		list := func(name string) []int {
			return ParseCPUSetList([]byte(readSysString(filepath.Join(topo, name))))
		}
		c.threadSibs = list("thread_siblings_list")
		c.coreCPUs = list("core_cpus_list")
		c.coreSibs = list("core_siblings_list")
		c.pkgCPUs = list("package_cpus_list")
		c.dieCPUs = list("die_cpus_list")
	}
	if entries, err := os.ReadDir(filepath.Join(dir, "cache")); err == nil {
		for _, e := range entries {
			idx, err := strconv.Atoi(strings.TrimPrefix(e.Name(), "index"))
			if !e.IsDir() || !strings.HasPrefix(e.Name(), "index") || err != nil || idx < 0 || idx > maxCacheIndex {
				continue
			}
			hc := hostCache{index: idx}
			any := false
			for i, n := range cacheFileNames {
				hc.files[i] = ensureNL(readSysString(filepath.Join(dir, "cache", e.Name(), n)))
				any = any || hc.files[i] != ""
			}
			if !any {
				continue
			}
			hc.level, _ = strconv.Atoi(strings.TrimSpace(hc.files[1]))
			hc.shared = ParseCPUSetList([]byte(hc.files[8]))
			c.caches = append(c.caches, hc)
		}
		slices.SortFunc(c.caches, func(a, b hostCache) int { return a.index - b.index })
	}
	for i, n := range freqFileNames {
		c.freq[i] = ensureNL(readSysString(filepath.Join(dir, "cpufreq", n)))
	}
	for i, n := range regsFileNames {
		c.regs[i] = ensureNL(readSysString(filepath.Join(dir, "regs", "identification", n)))
	}
	return c
}

// vulnerabilities returns the sorted host vulnerability files.
func (h *HostSysfs) vulnerabilities() ([]string, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.vulnDone {
		return h.vulnNames, h.vulnVals
	}
	h.vulnDone = true
	dir := filepath.Join(h.cpuRoot, "vulnerabilities")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	for _, e := range entries {
		if e.IsDir() || len(h.vulnNames) >= maxVulnFiles {
			continue
		}
		v := ensureNL(readSysString(filepath.Join(dir, e.Name())))
		if v == "" {
			continue
		}
		h.vulnNames = append(h.vulnNames, e.Name())
		h.vulnVals = append(h.vulnVals, v)
	}
	return h.vulnNames, h.vulnVals
}

// numaNodes returns the host NUMA nodes sorted by ID.
func (h *HostSysfs) numaNodes() []hostNode {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.nodesDone {
		return h.nodes
	}
	h.nodesDone = true
	entries, err := os.ReadDir(h.nodeRoot)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		id, err := strconv.Atoi(strings.TrimPrefix(e.Name(), "node"))
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "node") || err != nil || id < 0 {
			continue
		}
		dir := filepath.Join(h.nodeRoot, e.Name())
		h.nodes = append(h.nodes, hostNode{
			id:   id,
			cpus: ParseCPUSetList([]byte(readSysString(filepath.Join(dir, "cpulist")))),
			dist: strings.Fields(readSysString(filepath.Join(dir, "distance"))),
		})
	}
	slices.SortFunc(h.nodes, func(a, b hostNode) int { return a.id - b.id })
	return h.nodes
}

// ---- per-container views ----

type vCache struct {
	index  int
	files  [cacheFileCount]string
	shared []int // virtual CPU IDs
}

type vCPU struct {
	pkg, die, core                                   string
	threadSibs, coreCPUs, coreSibs, pkgCPUs, dieCPUs []int
	caches                                           []vCache
	freq                                             [3]string
	regs                                             [2]string
}

type vNode struct {
	cpus []int
	dist string
}

// cpuView is the immutable synthetic CPU/NUMA topology of one container.
type cpuView struct {
	n         int
	host      bool
	hostIDs   []int // host mode: virtual index -> host CPU ID
	cpus      []vCPU
	vulnNames []string
	vulnVals  []string
	nodes     []vNode
	all       []int
}

func seqInts(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

// buildCPUView synthesizes the topology for rec. In host mode the record's
// pinned host CPUs are remapped to virtual IDs 0..n-1 keeping the real
// SMT/socket/NUMA grouping; otherwise a single-socket, one-thread-per-core,
// single-NUMA-node topology is presented.
func buildCPUView(h *HostSysfs, rec *ContainerRecord, fallbackCPUs int) *cpuView {
	n := rec.VirtualCPUs()
	if n <= 0 {
		n = fallbackCPUs
	}
	n = clampInt(n, 1, MaxVirtualCPUs)
	v := &cpuView{n: n, all: seqInts(n)}
	vulnNames, vulnVals := h.vulnerabilities()
	if rec.HostTopology() && buildHostCPUView(h, rec.CPUSet, v) {
		v.vulnNames, v.vulnVals = vulnNames, vulnVals
		return v
	}
	// In virtual topology mode, sanitize CPU vulnerability details so host
	// microarchitecture and mitigation flags are not leaked.
	if len(vulnNames) > 0 {
		v.vulnNames = vulnNames
		v.vulnVals = make([]string, len(vulnNames))
		for i := range v.vulnVals {
			v.vulnVals[i] = "Not affected\n"
		}
	}
	tmpl := h.cpu(0)
	v.cpus = make([]vCPU, n)
	for i := range v.cpus {
		self := []int{i}
		c := vCPU{
			pkg: "0", die: "0", core: strconv.Itoa(i),
			threadSibs: self, coreCPUs: self,
			coreSibs: v.all, pkgCPUs: v.all, dieCPUs: v.all,
			freq: tmpl.freq, regs: tmpl.regs,
		}
		for _, hc := range tmpl.caches {
			vc := vCache{index: hc.index, files: hc.files, shared: self}
			vc.files[0] = strconv.Itoa(i) + "\n"
			if hc.level >= 3 {
				vc.shared = v.all
				vc.files[0] = "0\n"
			}
			c.caches = append(c.caches, vc)
		}
		v.cpus[i] = c
	}
	v.nodes = []vNode{{cpus: v.all, dist: "10\n"}}
	return v
}

func remapIDs(hostIDs []int, hostToVirt map[int]int, fallback []int, self int) []int {
	out := make([]int, 0, len(hostIDs)+1)
	if len(hostIDs) > 0 {
		for _, h := range hostIDs {
			if v, ok := hostToVirt[h]; ok {
				out = append(out, v)
			}
		}
	} else {
		out = append(out, fallback...)
	}
	out = append(out, self)
	slices.Sort(out)
	return slices.Compact(out)
}

func firstNonEmpty(a, b []int) []int {
	if len(a) > 0 {
		return a
	}
	return b
}

func buildHostCPUView(h *HostSysfs, cpuSet []int, v *cpuView) bool {
	ids := slices.Clone(cpuSet)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > v.n {
		ids = ids[:v.n]
	}
	if len(ids) == 0 {
		return false
	}
	infos := make([]*hostCPU, len(ids))
	hostToVirt := make(map[int]int, len(ids))
	samePkg := map[string][]int{}
	sameDie := map[string][]int{}
	sameCore := map[string][]int{}
	for vi, id := range ids {
		c := h.cpu(id)
		if !c.ok {
			return false
		}
		infos[vi] = c
		hostToVirt[id] = vi
		dk := c.pkg + ":" + c.die
		ck := dk + ":" + c.core
		samePkg[c.pkg] = append(samePkg[c.pkg], vi)
		sameDie[dk] = append(sameDie[dk], vi)
		sameCore[ck] = append(sameCore[ck], vi)
	}
	tmpl := h.cpu(ids[0])
	v.n = len(ids)
	v.all = seqInts(v.n)
	v.host = true
	v.hostIDs = ids
	v.cpus = make([]vCPU, v.n)
	for vi, c := range infos {
		dk := c.pkg + ":" + c.die
		ck := dk + ":" + c.core
		vc := vCPU{
			pkg: c.pkg, die: c.die, core: c.core,
			threadSibs: remapIDs(firstNonEmpty(c.threadSibs, c.coreCPUs), hostToVirt, sameCore[ck], vi),
			coreCPUs:   remapIDs(firstNonEmpty(c.coreCPUs, c.threadSibs), hostToVirt, sameCore[ck], vi),
			coreSibs:   remapIDs(firstNonEmpty(c.coreSibs, c.pkgCPUs), hostToVirt, samePkg[c.pkg], vi),
			pkgCPUs:    remapIDs(firstNonEmpty(c.pkgCPUs, c.coreSibs), hostToVirt, samePkg[c.pkg], vi),
			dieCPUs:    remapIDs(firstNonEmpty(c.dieCPUs, c.coreSibs), hostToVirt, sameDie[dk], vi),
			freq:       c.freq,
			regs:       c.regs,
		}
		if vc.freq == [3]string{} {
			vc.freq = tmpl.freq
		}
		if vc.regs == [2]string{} {
			vc.regs = tmpl.regs
		}
		caches := c.caches
		if len(caches) == 0 {
			caches = tmpl.caches
		}
		for _, hc := range caches {
			vc.caches = append(vc.caches, vCache{
				index:  hc.index,
				files:  hc.files,
				shared: remapIDs(hc.shared, hostToVirt, nil, vi),
			})
		}
		v.cpus[vi] = vc
	}

	// NUMA: keep host nodes that contain at least one selected CPU.
	hostNodes := h.numaNodes()
	pos := make(map[int]int, len(hostNodes))
	for i, hn := range hostNodes {
		pos[hn.id] = i
	}
	type active struct {
		hn   hostNode
		virt []int
	}
	var act []active
	for _, hn := range hostNodes {
		var virt []int
		for _, hid := range hn.cpus {
			if vi, ok := hostToVirt[hid]; ok {
				virt = append(virt, vi)
			}
		}
		if len(virt) > 0 {
			slices.Sort(virt)
			act = append(act, active{hn: hn, virt: slices.Compact(virt)})
		}
	}
	if len(act) == 0 {
		v.nodes = []vNode{{cpus: v.all, dist: "10\n"}}
		return true
	}
	for self, a := range act {
		fields := make([]string, len(act))
		valid := len(a.hn.dist) == len(hostNodes)
		for j, b := range act {
			if valid {
				fields[j] = a.hn.dist[pos[b.hn.id]]
			} else if j == self {
				fields[j] = "10"
			} else {
				fields[j] = "20"
			}
		}
		v.nodes = append(v.nodes, vNode{cpus: a.virt, dist: strings.Join(fields, " ") + "\n"})
	}
	return true
}

// ---- cpulist / cpumask formatting ----

// AppendCPUList appends ids (sorted ascending) in Linux cpulist form ("0-3,8").
func AppendCPUList(dst []byte, ids []int) []byte {
	for i := 0; i < len(ids); {
		j := i
		for j+1 < len(ids) && ids[j+1] == ids[j]+1 {
			j++
		}
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = strconv.AppendInt(dst, int64(ids[i]), 10)
		if j > i {
			dst = append(dst, '-')
			dst = strconv.AppendInt(dst, int64(ids[j]), 10)
		}
		i = j + 1
	}
	return dst
}

const hexDigits = "0123456789abcdef"

// AppendCPUMask appends ids as a sysfs cpumap (comma-separated 32-bit hex
// words, most significant first) sized for total CPUs.
func AppendCPUMask(dst []byte, ids []int, total int) []byte {
	total = clampInt(total, 1, MaxVirtualCPUs)
	words := (total + 31) / 32
	var stack [8]uint32
	masks := stack[:0]
	if words > len(stack) {
		masks = make([]uint32, words)
	} else {
		masks = stack[:words]
	}
	for _, id := range ids {
		if id >= 0 && id < total {
			masks[id/32] |= 1 << uint(id%32)
		}
	}
	for w := words - 1; w >= 0; w-- {
		if w != words-1 {
			dst = append(dst, ',')
		}
		for shift := 28; shift >= 0; shift -= 4 {
			dst = append(dst, hexDigits[(masks[w]>>uint(shift))&0xf])
		}
	}
	return dst
}
