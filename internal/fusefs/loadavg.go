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
	"math"
	"sync"
	"time"
)

const (
	defaultLoadAvgInterval = 5 * time.Second
	loadAvgIdleTTL         = 10 * time.Minute
	maxTrackedCgroups      = 16384

	// Linux kernel EWMA decay constants for the standard 5s sample interval
	// (kernel/sched/loadavg.c).
	exp1  = 0.9200444146293232 // math.Exp(-5.0 / 60.0)
	exp5  = 0.9834714538216174 // math.Exp(-5.0 / 300.0)
	exp15 = 0.9944598480048967 // math.Exp(-5.0 / 900.0)
)

// LoadAvgSnapshot holds container/pod-scoped load average and task summary counters.
type LoadAvgSnapshot struct {
	Load1   float64
	Load5   float64
	Load15  float64
	Running uint64
	Blocked uint64
	Total   uint64
	LastPID uint32
}

type loadAvgEntry struct {
	snap     LoadAvgSnapshot
	lastRead time.Time
}

type loadAvgSampleFunc func(cgDir string) (running, blocked, total uint64, lastPID uint32, ok bool)

// LoadAvgTracker maintains bounded per-cgroup EWMA load averages sampled in the background.
type LoadAvgTracker struct {
	sampleFn loadAvgSampleFunc
	nowFn    func() time.Time

	lifecycleMu sync.Mutex
	running     bool
	stopCh      chan struct{}
	doneCh      chan struct{}

	mu       sync.Mutex
	interval time.Duration
	entries  map[string]*loadAvgEntry
}

// NewLoadAvgTracker constructs a LoadAvgTracker backed by SampleCgroupProcesses.
func NewLoadAvgTracker() *LoadAvgTracker {
	return newLoadAvgTrackerWithSampler(SampleCgroupProcesses, time.Now)
}

func newLoadAvgTrackerWithSampler(sampleFn loadAvgSampleFunc, nowFn func() time.Time) *LoadAvgTracker {
	if sampleFn == nil {
		sampleFn = SampleCgroupProcesses
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &LoadAvgTracker{
		sampleFn: sampleFn,
		nowFn:    nowFn,
		interval: defaultLoadAvgInterval,
		entries:  make(map[string]*loadAvgEntry),
	}
}

func calcLoadAvgExponents(interval time.Duration) (e1, e5, e15 float64) {
	if interval <= 0 || interval == defaultLoadAvgInterval {
		return exp1, exp5, exp15
	}
	sec := interval.Seconds()
	return math.Exp(-sec / 60.0), math.Exp(-sec / 300.0), math.Exp(-sec / 900.0)
}

func calcLoadEWMA(prev, exp, active float64) float64 {
	return prev*exp + active*(1.0-exp)
}

// Start begins periodic background sampling at interval (defaulting to 5s if <= 0).
func (t *LoadAvgTracker) Start(interval time.Duration) {
	if t == nil {
		return
	}
	if interval <= 0 {
		interval = defaultLoadAvgInterval
	}
	t.lifecycleMu.Lock()
	defer t.lifecycleMu.Unlock()
	if t.running {
		return
	}
	t.mu.Lock()
	t.interval = interval
	t.mu.Unlock()

	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	t.stopCh = stopCh
	t.doneCh = doneCh
	t.running = true
	go t.loop(interval, stopCh, doneCh)
}

// Stop halts background sampling and waits for the sampler goroutine to exit.
func (t *LoadAvgTracker) Stop() {
	if t == nil {
		return
	}
	t.lifecycleMu.Lock()
	if !t.running {
		t.lifecycleMu.Unlock()
		return
	}
	stopCh := t.stopCh
	doneCh := t.doneCh
	t.running = false
	t.stopCh = nil
	t.doneCh = nil
	t.lifecycleMu.Unlock()

	close(stopCh)
	<-doneCh
}

func (t *LoadAvgTracker) loop(interval time.Duration, stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			t.sampleAll()
		}
	}
}

func (t *LoadAvgTracker) sampleAll() {
	now := t.nowFn()
	t.mu.Lock()
	dirs := make([]string, 0, len(t.entries))
	for dir, entry := range t.entries {
		if now.Sub(entry.lastRead) > loadAvgIdleTTL {
			delete(t.entries, dir)
			continue
		}
		dirs = append(dirs, dir)
	}
	e1, e5, e15 := calcLoadAvgExponents(t.interval)
	t.mu.Unlock()

	if len(dirs) == 0 {
		return
	}

	type sampleResult struct {
		dir     string
		running uint64
		blocked uint64
		total   uint64
		lastPID uint32
		ok      bool
	}
	results := make([]sampleResult, len(dirs))
	for i, dir := range dirs {
		r, b, tot, pid, ok := t.sampleFn(dir)
		results[i] = sampleResult{
			dir:     dir,
			running: r,
			blocked: b,
			total:   tot,
			lastPID: pid,
			ok:      ok,
		}
	}

	t.mu.Lock()
	for _, res := range results {
		entry, exists := t.entries[res.dir]
		if !exists {
			continue
		}
		if !res.ok {
			delete(t.entries, res.dir)
			continue
		}
		active := float64(res.running + res.blocked)
		entry.snap = LoadAvgSnapshot{
			Load1:   calcLoadEWMA(entry.snap.Load1, e1, active),
			Load5:   calcLoadEWMA(entry.snap.Load5, e5, active),
			Load15:  calcLoadEWMA(entry.snap.Load15, e15, active),
			Running: res.running,
			Blocked: res.blocked,
			Total:   res.total,
			LastPID: res.lastPID,
		}
	}
	t.mu.Unlock()
}

// Read returns the tracked LoadAvgSnapshot for cgDir, performing an immediate
// synchronous sample on first access so the initial read is accurate.
func (t *LoadAvgTracker) Read(cgDir string) (LoadAvgSnapshot, bool) {
	if t == nil || cgDir == "" {
		return LoadAvgSnapshot{}, false
	}
	now := t.nowFn()

	t.mu.Lock()
	if entry, ok := t.entries[cgDir]; ok {
		entry.lastRead = now
		snap := entry.snap
		t.mu.Unlock()
		return snap, true
	}
	interval := t.interval
	t.mu.Unlock()

	running, blocked, total, lastPID, ok := t.sampleFn(cgDir)
	if !ok {
		return LoadAvgSnapshot{}, false
	}
	e1, e5, e15 := calcLoadAvgExponents(interval)
	active := float64(running + blocked)

	t.mu.Lock()
	if entry, exists := t.entries[cgDir]; exists {
		entry.lastRead = now
		snap := entry.snap
		t.mu.Unlock()
		return snap, true
	}
	if len(t.entries) >= maxTrackedCgroups {
		t.evictLocked(now)
	}
	snap := LoadAvgSnapshot{
		Load1:   calcLoadEWMA(0, e1, active),
		Load5:   calcLoadEWMA(0, e5, active),
		Load15:  calcLoadEWMA(0, e15, active),
		Running: running,
		Blocked: blocked,
		Total:   total,
		LastPID: lastPID,
	}
	t.entries[cgDir] = &loadAvgEntry{
		snap:     snap,
		lastRead: now,
	}
	t.mu.Unlock()
	return snap, true
}

func (t *LoadAvgTracker) evictLocked(now time.Time) {
	for dir, entry := range t.entries {
		if now.Sub(entry.lastRead) > loadAvgIdleTTL {
			delete(t.entries, dir)
		}
	}
	if len(t.entries) < maxTrackedCgroups {
		return
	}
	var oldestDir string
	var oldestAt time.Time
	first := true
	for dir, entry := range t.entries {
		if first || entry.lastRead.Before(oldestAt) {
			oldestDir = dir
			oldestAt = entry.lastRead
			first = false
		}
	}
	if !first {
		delete(t.entries, oldestDir)
	}
}

// TrackedCount returns the number of cgroups currently tracked by the tracker.
func (t *LoadAvgTracker) TrackedCount() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	n := len(t.entries)
	t.mu.Unlock()
	return n
}
