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
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
)

// MaxSlotDisks is the number of block devices stored per container record.
const MaxSlotDisks = 48

// HolderSockName is the Unix domain socket filename for the detached FUSE FD escrow holder.
const HolderSockName = "holder.sock"

// MaxSlotCPURanges is the number of cpuset ranges stored per container record.
const MaxSlotCPURanges = 64

// BlockDevice maps a container-owned block volume to a clean virtual device
// exposed in /proc/diskstats, /proc/partitions, and /sys/block.
type BlockDevice struct {
	Name         string `json:"name"`
	Major        uint32 `json:"major"`
	Minor        uint32 `json:"minor"`
	Sectors      uint64 `json:"sectors"`
	HwSectorSize uint32 `json:"hwSectorSize"`
	// Exclusive is true for dedicated block volumes (not shared host OS
	// partitions), allowing latency/queue fields to be read from host
	// /proc/diskstats alongside cgroup io.stat counters.
	Exclusive bool `json:"exclusive"`
}

// CPURounding controls how fractional cgroup cpu.max quotas round to logical CPUs.
type CPURounding string

const (
	CPURoundingCeil  CPURounding = "ceil"
	CPURoundingRound CPURounding = "round"
	CPURoundingFloor CPURounding = "floor"
)

// ParseCPURounding parses a CPU rounding policy string, defaulting to CPURoundingCeil.
func ParseCPURounding(s string) CPURounding {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(CPURoundingRound):
		return CPURoundingRound
	case string(CPURoundingFloor):
		return CPURoundingFloor
	default:
		return CPURoundingCeil
	}
}

// ViewScope controls whether FUSE resource counters reflect the whole Pod or a single Container.
type ViewScope string

const (
	ViewScopePod       ViewScope = "pod"
	ViewScopeContainer ViewScope = "container"
)

// ParseViewScope parses a resource view scope string, defaulting to ViewScopeContainer.
func ParseViewScope(s string) ViewScope {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(ViewScopePod):
		return ViewScopePod
	default:
		return ViewScopeContainer
	}
}

// TopologyMode selects how /sys/devices/system/{cpu,node} are synthesized.
type TopologyMode string

const (
	// TopologyVirtual renders a single-socket, single-node, no-SMT topology.
	TopologyVirtual TopologyMode = "virtual"
	// TopologyHost remaps the real host socket/core/SMT/NUMA layout of the
	// container's pinned cpuset onto virtual CPU IDs 0..N-1.
	TopologyHost TopologyMode = "host"
)

// ParseTopologyMode parses a topology mode string, defaulting to TopologyVirtual.
func ParseTopologyMode(s string) TopologyMode {
	if strings.EqualFold(strings.TrimSpace(s), string(TopologyHost)) {
		return TopologyHost
	}
	return TopologyVirtual
}

// ContainerRecord is the per-container resource-view registration shared by
// the NRI plugin (single writer) and the FUSE server (reader) via state.slab.
type ContainerRecord struct {
	ContainerID      string
	PodUID           string
	StartTimeNS      int64
	CPULimit         int // effective virtual CPU count resolved by the NRI plugin
	CPUOverride      int
	MemOverrideBytes int64
	CPURounding      CPURounding
	Scope            ViewScope
	TopologyMode     TopologyMode
	Modules          Modules
	// CPUSet holds the pinned host CPU IDs (sorted, unique) used by
	// TopologyHost. Empty for virtual topology.
	CPUSet       []int
	BlockDevices []BlockDevice
	DiskPrefix   string
}

// VirtualCPUs returns the virtual CPU count the container's views expose.
func (r *ContainerRecord) VirtualCPUs() int {
	switch {
	case r.CPUOverride > 0:
		return min(r.CPUOverride, MaxVirtualCPUs)
	case r.TopologyMode == TopologyHost && len(r.CPUSet) > 0:
		return min(len(r.CPUSet), MaxVirtualCPUs)
	case r.CPULimit > 0:
		return min(r.CPULimit, MaxVirtualCPUs)
	default:
		return 0
	}
}

// HostTopology reports whether the record renders the real host topology.
func (r *ContainerRecord) HostTopology() bool {
	return r.TopologyMode == TopologyHost && r.CPUOverride <= 0 && len(r.CPUSet) > 0
}

const (
	defaultFuseWorkers = 4
	maxFuseWorkers     = 32
)

func normalizeFuseWorkers(w int) int {
	if w <= 0 {
		return defaultFuseWorkers
	}
	if w > maxFuseWorkers {
		return maxFuseWorkers
	}
	return w
}

func normalizeFuseOptions(opts FuseOptions) FuseOptions {
	opts.Workers = normalizeFuseWorkers(opts.Workers)
	opts.DefaultScope = ParseViewScope(string(opts.DefaultScope))
	return opts
}

// FuseOptions configures runtime options for the detached FUSE daemon.
type FuseOptions struct {
	Workers        int       // default 4, clamped 1..32
	DisableLoadAvg bool      // stops the background loadavg sampler
	DefaultScope   ViewScope // scope for callers without a registered record
}

// ServerStatus reports live status and counters from a running FUSE server.
type ServerStatus struct {
	Version               string            `json:"version"`
	PID                   int               `json:"pid"`
	UptimeSeconds         float64           `json:"uptimeSeconds"`
	Workers               int               `json:"workers"`
	OpenHandles           int               `json:"openHandles"`
	TotalRequests         uint64            `json:"totalRequests"`
	TotalErrors           uint64            `json:"totalErrors"`
	EACCESErrors          uint64            `json:"eaccesErrors"`
	EMFILEErrors          uint64            `json:"emfileErrors"`
	RenderCacheHits       uint64            `json:"renderCacheHits"`
	TrackedLoadAvgCgroups int               `json:"trackedLoadAvgCgroups"`
	RegisteredContainers  int               `json:"registeredContainers"`
	SlabCapacity          int               `json:"slabCapacity"`
	LoadAvgEnabled        bool              `json:"loadAvgEnabled"`
	DefaultScope          ViewScope         `json:"defaultScope"`
	CapabilitiesDropped   bool              `json:"capabilitiesDropped"`
	NodeRequests          map[string]uint64 `json:"nodeRequests"`
}

// StatusMatchesConfig reports whether a running FUSE server matches version and opts.
func StatusMatchesConfig(st *ServerStatus, version string, opts FuseOptions) bool {
	if st == nil {
		return false
	}
	opts = normalizeFuseOptions(opts)
	return st.Version == version &&
		st.Workers == opts.Workers &&
		st.LoadAvgEnabled == !opts.DisableLoadAvg &&
		st.DefaultScope == opts.DefaultScope
}

func isValidSafeIdentifier(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen || s == "." || s == ".." {
		return false
	}
	if strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// IsValidPodUID reports whether podUID is a safe single-segment identifier
// (1..64 chars in [a-zA-Z0-9._-], no "..").
func IsValidPodUID(podUID string) bool {
	return isValidSafeIdentifier(podUID, 64)
}

// IsValidContainerID reports whether id is a safe single-segment container ID
// (1..128 chars in [a-zA-Z0-9._-], no "..", not ".").
func IsValidContainerID(id string) bool {
	return isValidSafeIdentifier(id, 128)
}

// IsSafeDevName reports whether name is a safe single-segment block device name
// (e.g., "vda") free of path separators, traversal, or procfs line injection.
func IsSafeDevName(name string) bool {
	if name == "" || len(name) > 32 || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// IsSafeDiskPrefix reports whether prefix can be used to name virtual disks.
func IsSafeDiskPrefix(prefix string) bool {
	return len(prefix) >= 1 && len(prefix) <= 15 && IsSafeDevName(prefix+"a")
}

// UnescapeMountinfoField decodes kernel 3-digit octal escapes (\040, \011,
// \012, \134, etc.) in /proc/<pid>/mountinfo fields.
func UnescapeMountinfoField(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+3 < len(s) &&
			s[i+1] >= '0' && s[i+1] <= '3' &&
			s[i+2] >= '0' && s[i+2] <= '7' &&
			s[i+3] >= '0' && s[i+3] <= '7' {
			v := (s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0')
			b = append(b, v)
			i += 4
			continue
		}
		b = append(b, s[i])
		i++
	}
	return string(b)
}

// VirtualDiskName returns the idx-th virtual disk name: <prefix>a..<prefix>z,
// then <prefix>26, <prefix>27, ...
func VirtualDiskName(prefix string, idx int) string {
	if idx < 26 {
		return prefix + string(rune('a'+idx))
	}
	return prefix + strconv.Itoa(idx)
}

// ParseVirtualDiskName inverts VirtualDiskName, returning the disk index.
func ParseVirtualDiskName(prefix, name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok || rest == "" {
		return 0, false
	}
	if len(rest) == 1 && rest[0] >= 'a' && rest[0] <= 'z' {
		return int(rest[0] - 'a'), true
	}
	if rest[0] < '1' || rest[0] > '9' || len(rest) > 6 {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 26 {
		return 0, false
	}
	return n, true
}

// ContainerKey returns the stable "c-<16 hex>" key for a container ID.
func ContainerKey(containerID string) string {
	return "c-" + hex.EncodeToString(containerKeyBytes(containerID))
}

func containerKeyBytes(containerID string) []byte {
	sum := sha256.Sum256([]byte(containerID))
	return sum[:8]
}

// containerKeyWord returns the 64-bit slab key for a container ID (never 0).
func containerKeyWord(containerID string) uint64 {
	k := binary.BigEndian.Uint64(containerKeyBytes(containerID))
	if k == 0 {
		k = 1
	}
	return k
}

// ParseContainerKey parses a "c-<16 hex>" key into its 64-bit slab key.
func ParseContainerKey(key string) (uint64, bool) {
	raw, ok := strings.CutPrefix(key, "c-")
	if !ok || len(raw) != 16 {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(raw, 16, 64)
	if err != nil {
		return 0, false
	}
	if v == 0 {
		v = 1
	}
	return v, true
}

func nextCgroupSegment(cgroupPath string, pos int) (seg string, nextPos int, ok bool) {
	n := len(cgroupPath)
	for pos < n && cgroupPath[pos] == '/' {
		pos++
	}
	if pos >= n {
		return "", n, false
	}
	end := pos
	for end < n && cgroupPath[end] != '/' {
		end++
	}
	return cgroupPath[pos:end], end, true
}

func extractSegmentPodUID(seg string) string {
	var uid string
	switch {
	case strings.HasPrefix(seg, "pod"):
		uid = seg[3:]
	default:
		if idx := strings.Index(seg, "-pod"); idx >= 0 {
			uid = seg[idx+4:]
		} else if idx := strings.Index(seg, "_pod"); idx >= 0 {
			uid = seg[idx+4:]
		} else {
			return ""
		}
	}
	uid = strings.TrimSuffix(uid, ".slice")
	if len(uid) != 36 {
		return ""
	}
	if normalized, ok := normalizeUUID(uid); ok {
		return normalized
	}
	return ""
}

// ExtractPodUIDFromCgroup extracts a Kubernetes Pod UID (canonical hyphenated
// form) from a cgroup v2 path produced by either the systemd or cgroupfs driver.
func ExtractPodUIDFromCgroup(cgroupPath string) string {
	pos := 0
	for {
		seg, next, ok := nextCgroupSegment(cgroupPath, pos)
		if !ok {
			return ""
		}
		pos = next
		if uid := extractSegmentPodUID(seg); uid != "" {
			return uid
		}
	}
}

// ExtractContainerIDFromCgroup extracts the outer Kubernetes container ID from
// a cgroup v2 path by inspecting segments strictly after the Pod UID segment.
func ExtractContainerIDFromCgroup(cgroupPath string) string {
	pos := 0
	foundPod := false
	for {
		seg, next, ok := nextCgroupSegment(cgroupPath, pos)
		if !ok {
			return ""
		}
		pos = next
		if !foundPod {
			if extractSegmentPodUID(seg) != "" {
				foundPod = true
			}
			continue
		}
		if strings.HasPrefix(seg, "crio-conmon-") || seg == "docker" || seg == "docker-daemon" {
			return ""
		}
		if id, ok := strings.CutPrefix(seg, "cri-containerd-"); ok {
			id = strings.TrimSuffix(id, ".scope")
			if IsValidContainerID(id) {
				return id
			}
			return ""
		}
		if id, ok := strings.CutPrefix(seg, "crio-"); ok {
			id = strings.TrimSuffix(id, ".scope")
			if IsValidContainerID(id) {
				return id
			}
			return ""
		}
		if strings.HasSuffix(seg, ".scope") || strings.HasSuffix(seg, ".slice") {
			return ""
		}
		if IsValidContainerID(seg) {
			return seg
		}
		return ""
	}
}

func normalizeUUID(uid string) (string, bool) {
	if len(uid) != 36 {
		return "", false
	}
	var buf [36]byte
	for i := 0; i < 36; i++ {
		c := uid[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' && c != '_' {
				return "", false
			}
			buf[i] = '-'
			continue
		}
		if c >= '0' && c <= '9' {
			buf[i] = c
			continue
		}
		if c >= 'a' && c <= 'f' {
			buf[i] = c
			continue
		}
		if c >= 'A' && c <= 'F' {
			buf[i] = c + ('a' - 'A')
			continue
		}
		return "", false
	}
	return string(buf[:]), true
}
