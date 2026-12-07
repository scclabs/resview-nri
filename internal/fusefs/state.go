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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
)

const maxStateCacheEntries = 16384

// BlockDevice maps a Pod-owned block storage mount to a clean virtual device
// name exposed in /proc/diskstats, /proc/partitions, and /sys/block.
type BlockDevice struct {
	Name         string `json:"name"`
	MountDest    string `json:"mountDest"`
	Major        uint32 `json:"major"`
	Minor        uint32 `json:"minor"`
	Sectors      uint64 `json:"sectors"`
	HwSectorSize uint32 `json:"hwSectorSize"`
	// Exclusive is true for dedicated RWO block PVs (e.g. RBD, VAST block, loop)
	// that are not shared host OS partitions, allowing latency/queue fields to
	// be read from host /proc/diskstats alongside cgroup io.stat counters.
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

// ParseViewScope parses a resource view scope string, defaulting to ViewScopePod.
func ParseViewScope(s string) ViewScope {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(ViewScopeContainer):
		return ViewScopeContainer
	default:
		return ViewScopePod
	}
}

// ContainerState stores per-container resource-view metadata within a PodState.
type ContainerState struct {
	ContainerID      string        `json:"containerId"`
	ContainerName    string        `json:"containerName,omitempty"`
	ContainerKey     string        `json:"containerKey,omitempty"`
	StartTimeNS      int64         `json:"startTimeNs"`
	CPULimit         int           `json:"cpuLimit"`
	CPUOverride      int           `json:"cpuOverride,omitempty"`
	MemOverrideBytes int64         `json:"memOverrideBytes,omitempty"`
	CPURounding      CPURounding   `json:"cpuRounding,omitempty"`
	Scope            ViewScope     `json:"scope,omitempty"`
	TopologyMode     string        `json:"topologyMode,omitempty"`
	BlockDevices     []BlockDevice `json:"blockDevices,omitempty"`
}

// PodState stores per-Pod resource-view metadata persisted under <runtimeRoot>/state/.
type PodState struct {
	PodUID       string                    `json:"podUid"`
	PodKey       string                    `json:"podKey"`
	ContainerID  string                    `json:"containerId,omitempty"`
	StartTimeNS  int64                     `json:"startTimeNs"`
	CPULimit     int                       `json:"cpuLimit"`
	BlockDevices []BlockDevice             `json:"blockDevices,omitempty"`
	Containers   map[string]ContainerState `json:"containers,omitempty"`
}

// FuseOptions configures runtime options for the detached FUSE daemon.
type FuseOptions struct {
	Workers        int       // default 4, clamped 1..32
	DisableLoadAvg bool
	DefaultScope   ViewScope // default ViewScopePod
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
	TrackedLoadAvgCgroups int               `json:"trackedLoadAvgCgroups"`
	RegisteredStates      int               `json:"registeredStates"`
	LoadAvgEnabled        bool              `json:"loadAvgEnabled"`
	NodeRequests          map[string]uint64 `json:"nodeRequests"`
}

func isValidSafeIdentifier(s string) bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." {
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
// without path traversal characters.
func IsValidPodUID(podUID string) bool {
	return isValidSafeIdentifier(podUID)
}

// IsValidContainerID reports whether id is a safe single-segment container ID
// (1..128 chars in [a-zA-Z0-9._-], no "..", not ".").
func IsValidContainerID(id string) bool {
	return isValidSafeIdentifier(id)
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

// SavePodState atomically writes state to <stateDir>/<podUID>.json.
func SavePodState(stateDir string, st PodState) error {
	if !IsValidPodUID(st.PodUID) {
		return fmt.Errorf("invalid pod UID %q", st.PodUID)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("mkdir state dir %s: %w", stateDir, err)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("marshal pod state: %w", err)
	}
	dst := filepath.Join(stateDir, st.PodUID+".json")
	tmpFile, err := os.CreateTemp(stateDir, st.PodUID+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp pod state in %s: %w", stateDir, err)
	}
	tmpName := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmpFile.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("write pod state %s: %w", tmpName, err)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod pod state %s: %w", tmpName, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close pod state %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("commit pod state %s: %w", dst, err)
	}
	return nil
}

// DeletePodState removes the persisted state file for podUID.
func DeletePodState(stateDir, podUID string) {
	if !IsValidPodUID(podUID) {
		return
	}
	_ = os.Remove(filepath.Join(stateDir, podUID+".json"))
}

// StateStore lazily loads and caches PodState JSON files keyed by Pod UID,
// reloading automatically when a file's mtime, size, or device/inode changes.
type StateStore struct {
	dir   string
	mu    sync.RWMutex
	cache map[string]cachedPodState
}

type cachedPodState struct {
	mtimeNS int64
	size    int64
	dev     uint64
	ino     uint64
	state   PodState
}

func fileMeta(fi os.FileInfo) (mtimeNS, size int64, dev, ino uint64) {
	mtimeNS = fi.ModTime().UnixNano()
	size = fi.Size()
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		dev = uint64(st.Dev)
		ino = uint64(st.Ino)
	}
	return mtimeNS, size, dev, ino
}

func cloneContainerState(cs ContainerState) ContainerState {
	cs.BlockDevices = slices.Clone(cs.BlockDevices)
	return cs
}

func clonePodState(st PodState) PodState {
	st.BlockDevices = slices.Clone(st.BlockDevices)
	if st.Containers != nil {
		cloned := make(map[string]ContainerState, len(st.Containers))
		for k, v := range st.Containers {
			cloned[k] = cloneContainerState(v)
		}
		st.Containers = cloned
	}
	return st
}

// NewStateStore returns a StateStore backed by stateDir.
func NewStateStore(stateDir string) *StateStore {
	return &StateStore{
		dir:   stateDir,
		cache: make(map[string]cachedPodState),
	}
}

func (s *StateStore) lookupCached(podUID string) (PodState, bool) {
	if s == nil || !IsValidPodUID(podUID) {
		return PodState{}, false
	}
	path := filepath.Join(s.dir, podUID+".json")
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		s.mu.Lock()
		delete(s.cache, podUID)
		s.mu.Unlock()
		return PodState{}, false
	}
	mtimeNS, size, dev, ino := fileMeta(fi)

	s.mu.RLock()
	if entry, ok := s.cache[podUID]; ok &&
		entry.mtimeNS == mtimeNS &&
		entry.size == size &&
		entry.dev == dev &&
		entry.ino == ino {
		st := entry.state
		s.mu.RUnlock()
		return st, true
	}
	s.mu.RUnlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		return PodState{}, false
	}
	var st PodState
	if err := json.Unmarshal(raw, &st); err != nil {
		return PodState{}, false
	}
	if st.PodUID != podUID {
		return PodState{}, false
	}
	s.mu.Lock()
	if len(s.cache) >= maxStateCacheEntries {
		s.pruneMissingLocked()
	}
	if len(s.cache) >= maxStateCacheEntries {
		clear(s.cache)
	}
	s.cache[podUID] = cachedPodState{
		mtimeNS: mtimeNS,
		size:    size,
		dev:     dev,
		ino:     ino,
		state:   st,
	}
	s.mu.Unlock()
	return st, true
}

// Lookup returns a cloned copy of the latest PodState for podUID, reloading
// from disk if updated.
func (s *StateStore) Lookup(podUID string) (PodState, bool) {
	st, ok := s.lookupCached(podUID)
	if !ok {
		return PodState{}, false
	}
	return clonePodState(st), true
}

func (s *StateStore) pruneMissingLocked() {
	for uid := range s.cache {
		if _, err := os.Lstat(filepath.Join(s.dir, uid+".json")); err != nil {
			delete(s.cache, uid)
		}
	}
}

// LookupContainer returns a cloned ContainerState for (podUID, containerID),
// falling back to synthesizing a ContainerState from PodState top-level fields
// when the pod uses legacy state or a DinD sibling container.
func (s *StateStore) LookupContainer(podUID, containerID string) (ContainerState, bool) {
	st, ok := s.lookupCached(podUID)
	if !ok {
		return ContainerState{}, false
	}
	if containerID != "" {
		if cs, exists := st.Containers[containerID]; exists {
			return cloneContainerState(cs), true
		}
	}
	return ContainerState{
		ContainerID:  st.ContainerID,
		StartTimeNS:  st.StartTimeNS,
		CPULimit:     st.CPULimit,
		BlockDevices: slices.Clone(st.BlockDevices),
	}, true
}

// Count returns the number of persisted pod state JSON files in the store directory.
func (s *StateStore) Count() int {
	if s == nil || s.dir == "" {
		return 0
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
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
		if strings.HasPrefix(seg, "crio-conmon-") {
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
