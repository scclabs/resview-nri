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
	"fmt"
	"math"
	"sync"
	"testing"
	"time"
)

func TestLoadAvgTrackerImmediateReadAndEWMA(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var mu sync.Mutex
	activeRunning := uint64(3)
	activeBlocked := uint64(1)
	totalTasks := uint64(10)
	lastPID := uint32(555)
	alive := true

	tr := newLoadAvgTrackerWithSampler(
		func(cgDir string) (uint64, uint64, uint64, uint32, bool) {
			mu.Lock()
			defer mu.Unlock()
			if !alive || cgDir != "/cg/pod1" {
				return 0, 0, 0, 0, false
			}
			return activeRunning, activeBlocked, totalTasks, lastPID, true
		},
		func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	)

	if _, ok := tr.Read("/cg/missing"); ok {
		t.Fatalf("expected Read on missing cgroup to fail")
	}
	if tr.TrackedCount() != 0 {
		t.Fatalf("TrackedCount after failed read = %d, want 0", tr.TrackedCount())
	}

	snap, ok := tr.Read("/cg/pod1")
	if !ok {
		t.Fatalf("expected immediate synchronous Read to succeed")
	}
	wantL1 := 4.0 * (1.0 - math.Exp(-5.0/60.0))
	if math.Abs(snap.Load1-wantL1) > 1e-6 || snap.Running != 3 || snap.Blocked != 1 || snap.Total != 10 || snap.LastPID != 555 {
		t.Fatalf("initial snapshot mismatch: %+v (want Load1=%v)", snap, wantL1)
	}
	if tr.TrackedCount() != 1 {
		t.Fatalf("TrackedCount = %d, want 1", tr.TrackedCount())
	}

	// Simulate two more 5s EWMA ticks.
	tr.sampleAll()
	tr.sampleAll()
	snap2, ok := tr.Read("/cg/pod1")
	if !ok {
		t.Fatalf("second Read failed")
	}
	wantL1Step2 := calcLoadEWMA(calcLoadEWMA(wantL1, exp1, 4.0), exp1, 4.0)
	if math.Abs(snap2.Load1-wantL1Step2) > 1e-6 {
		t.Fatalf("EWMA Load1 after 3 samples = %v, want %v", snap2.Load1, wantL1Step2)
	}

	// When cgroup vanishes, sampleAll evicts it.
	mu.Lock()
	alive = false
	mu.Unlock()
	tr.sampleAll()
	if tr.TrackedCount() != 0 {
		t.Fatalf("expected deleted cgroup evicted, TrackedCount = %d", tr.TrackedCount())
	}
}

func TestLoadAvgTrackerEvictionAndMaxCap(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var mu sync.Mutex
	tr := newLoadAvgTrackerWithSampler(
		func(cgDir string) (uint64, uint64, uint64, uint32, bool) {
			return 1, 0, 2, 100, true
		},
		func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	)

	if _, ok := tr.Read("/cg/idle"); !ok {
		t.Fatalf("Read(/cg/idle) failed")
	}
	mu.Lock()
	now = now.Add(loadAvgIdleTTL + time.Second)
	mu.Unlock()

	if _, ok := tr.Read("/cg/fresh"); !ok {
		t.Fatalf("Read(/cg/fresh) failed")
	}
	tr.sampleAll()
	if tr.TrackedCount() != 1 {
		t.Fatalf("expected idle cgroup evicted after 10m, TrackedCount = %d", tr.TrackedCount())
	}

	// Verify bound at maxTrackedCgroups (4096).
	for i := 0; i < maxTrackedCgroups+50; i++ {
		mu.Lock()
		now = now.Add(time.Millisecond)
		mu.Unlock()
		if _, ok := tr.Read(fmt.Sprintf("/cg/pod-%d", i)); !ok {
			t.Fatalf("Read(%d) failed", i)
		}
	}
	if got := tr.TrackedCount(); got != maxTrackedCgroups {
		t.Fatalf("TrackedCount = %d, want %d", got, maxTrackedCgroups)
	}
}

func TestLoadAvgTrackerConcurrentStartStop(t *testing.T) {
	tr := newLoadAvgTrackerWithSampler(
		func(cgDir string) (uint64, uint64, uint64, uint32, bool) {
			return 2, 0, 5, 123, true
		},
		time.Now,
	)
	tr.Start(10 * time.Millisecond)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				_, _ = tr.Read(fmt.Sprintf("/cg/c-%d", id))
				_ = tr.TrackedCount()
				time.Sleep(time.Millisecond)
			}
		}(g)
	}
	wg.Wait()
	tr.Stop()
	tr.Stop() // idempotent
}
