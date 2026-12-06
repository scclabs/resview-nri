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
	"strings"
	"sync"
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

// PodState stores per-Pod resource-view metadata persisted under <runtimeRoot>/state/.
type PodState struct {
	PodUID       string        `json:"podUid"`
	PodKey       string        `json:"podKey"`
	ContainerID  string        `json:"containerId,omitempty"`
	StartTimeNS  int64         `json:"startTimeNs"`
	CPULimit     int           `json:"cpuLimit"`
	BlockDevices []BlockDevice `json:"blockDevices,omitempty"`
}

// IsValidPodUID reports whether podUID is a safe single-segment identifier
// without path traversal characters.
func IsValidPodUID(podUID string) bool {
	if podUID == "" || len(podUID) > 128 || podUID == "." || podUID == ".." {
		return false
	}
	if strings.Contains(podUID, "..") {
		return false
	}
	for i := 0; i < len(podUID); i++ {
		c := podUID[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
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
// reloading automatically when a file's mtime changes.
type StateStore struct {
	dir   string
	mu    sync.RWMutex
	cache map[string]cachedPodState
}

type cachedPodState struct {
	mtimeNS int64
	state   PodState
}

// NewStateStore returns a StateStore backed by stateDir.
func NewStateStore(stateDir string) *StateStore {
	return &StateStore{
		dir:   stateDir,
		cache: make(map[string]cachedPodState),
	}
}

// Lookup returns the latest PodState for podUID, reloading from disk if updated.
func (s *StateStore) Lookup(podUID string) (PodState, bool) {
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
	mtime := fi.ModTime().UnixNano()

	s.mu.RLock()
	if entry, ok := s.cache[podUID]; ok && entry.mtimeNS == mtime {
		s.mu.RUnlock()
		return entry.state, true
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
	s.cache[podUID] = cachedPodState{mtimeNS: mtime, state: st}
	s.mu.Unlock()
	return st, true
}

func (s *StateStore) pruneMissingLocked() {
	for uid := range s.cache {
		if _, err := os.Lstat(filepath.Join(s.dir, uid+".json")); err != nil {
			delete(s.cache, uid)
		}
	}
}

// ExtractPodUIDFromCgroup extracts a Kubernetes Pod UID (canonical hyphenated
// form) from a cgroup v2 path produced by either the systemd or cgroupfs driver.
func ExtractPodUIDFromCgroup(cgroupPath string) string {
	n := len(cgroupPath)
	i := 0
	for i < n {
		for i < n && cgroupPath[i] == '/' {
			i++
		}
		if i >= n {
			break
		}
		end := i
		for end < n && cgroupPath[end] != '/' {
			end++
		}
		seg := cgroupPath[i:end]
		i = end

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
				continue
			}
		}
		uid = strings.TrimSuffix(uid, ".slice")
		if len(uid) != 36 {
			continue
		}
		if normalized, ok := normalizeUUID(uid); ok {
			return normalized
		}
	}
	return ""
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
