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

// SavePodState atomically writes state to <stateDir>/<podUID>.json.
func SavePodState(stateDir string, st PodState) error {
	if st.PodUID == "" {
		return fmt.Errorf("pod UID is empty")
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("mkdir state dir %s: %w", stateDir, err)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("marshal pod state: %w", err)
	}
	dst := filepath.Join(stateDir, st.PodUID+".json")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return fmt.Errorf("write pod state %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit pod state %s: %w", dst, err)
	}
	return nil
}

// DeletePodState removes the persisted state file for podUID.
func DeletePodState(stateDir, podUID string) {
	if podUID == "" {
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
	if s == nil || podUID == "" || strings.ContainsAny(podUID, "/\\") {
		return PodState{}, false
	}
	path := filepath.Join(s.dir, podUID+".json")
	fi, err := os.Stat(path)
	if err != nil {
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
	s.mu.Lock()
	s.cache[podUID] = cachedPodState{mtimeNS: mtime, state: st}
	s.mu.Unlock()
	return st, true
}

// ExtractPodUIDFromCgroup extracts a Kubernetes Pod UID (canonical hyphenated
// form) from a cgroup v2 path produced by either the systemd or cgroupfs driver.
func ExtractPodUIDFromCgroup(cgroupPath string) string {
	for seg := range strings.SplitSeq(cgroupPath, "/") {
		var uid string
		switch {
		case strings.HasPrefix(seg, "pod"):
			uid = seg[3:]
		case strings.Contains(seg, "-pod"):
			_, uid, _ = strings.Cut(seg, "-pod")
		case strings.Contains(seg, "_pod"):
			_, uid, _ = strings.Cut(seg, "_pod")
		default:
			continue
		}
		uid = strings.TrimSuffix(uid, ".slice")
		uid = strings.ReplaceAll(uid, "_", "-")
		if len(uid) == 36 && uid[8] == '-' && uid[13] == '-' && uid[18] == '-' && uid[23] == '-' {
			return uid
		}
	}
	return ""
}
