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
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"
)

const testPodUID = "12345678-1234-1234-1234-123456789abc"

func fullRecord(id string) ContainerRecord {
	return ContainerRecord{
		ContainerID:      id,
		PodUID:           testPodUID,
		StartTimeNS:      1_700_000_000_123_456_789,
		CPULimit:         3,
		CPUOverride:      5,
		MemOverrideBytes: 7 << 30,
		CPURounding:      CPURoundingFloor,
		Scope:            ViewScopePod,
		TopologyMode:     TopologyHost,
		Modules:          ModAll &^ ModLoadAvg,
		CPUSet:           []int{0, 1, 2, 3, 8, 10, 11},
		BlockDevices: []BlockDevice{
			{Name: "vda", Major: 252, Minor: 16, Sectors: 2097152, HwSectorSize: 4096, Exclusive: true},
			{Name: "vdb", Major: 8, Minor: 32, Sectors: 1024, HwSectorSize: 512},
		},
		DiskPrefix: "vd",
	}
}

func openTestSlab(t testing.TB) (*SlabWriter, *SlabReader, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), SlabFileName)
	w, err := OpenSlabWriter(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r := NewSlabReader(path)
	t.Cleanup(func() { w.Close(); r.Close() })
	return w, r, path
}

func TestSlabRoundTrip(t *testing.T) {
	w, r, path := openTestSlab(t)
	rec := fullRecord("ctr-roundtrip")
	slot, err := w.Upsert(&rec)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := r.LookupContainer("ctr-roundtrip")
	if !ok || got.Slot != slot || got.Gen == 0 {
		t.Fatalf("LookupContainer = %+v, %v", got, ok)
	}
	if !reflect.DeepEqual(got.Rec, rec) {
		t.Fatalf("decoded record mismatch:\n got %+v\nwant %+v", got.Rec, rec)
	}
	if byPod, ok := r.LookupPod(testPodUID); !ok || byPod.Rec.ContainerID != "ctr-roundtrip" {
		t.Fatalf("LookupPod = %+v, %v", byPod, ok)
	}
	if k, ok := ParseContainerKey(ContainerKey("ctr-roundtrip")); !ok {
		t.Fatal("ParseContainerKey failed")
	} else if byKey, ok := r.LookupKey(k); !ok || byKey.Slot != slot {
		t.Fatalf("LookupKey = %+v, %v", byKey, ok)
	}
	if w.Len() != 1 || r.Count() != 1 {
		t.Fatalf("Len=%d Count=%d", w.Len(), r.Count())
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("slab mode = %v err=%v, want 0600", st.Mode(), err)
	}
}

func TestSlabUpsertKeepsSlotAndGen(t *testing.T) {
	w, r, _ := openTestSlab(t)
	rec := fullRecord("ctr-a")
	slot1, _ := w.Upsert(&rec)
	first, _ := r.LookupContainer("ctr-a")
	gen1 := first.Gen

	rec.CPULimit = 9
	slot2, _ := w.Upsert(&rec)
	second, ok := r.LookupContainer("ctr-a")
	if !ok || slot1 != slot2 || second.Gen != gen1 || second.Rec.CPULimit != 9 || second.Seq == first.Seq {
		t.Fatalf("update: slot %d->%d gen %d->%d seq %d->%d limit=%d", slot1, slot2, gen1, second.Gen, first.Seq, second.Seq, second.Rec.CPULimit)
	}

	// Delete + re-add in the same slot must bump the generation so stale
	// FUSE node IDs from the old container are rejected.
	if !w.Delete("ctr-a") {
		t.Fatal("Delete returned false")
	}
	if _, ok := r.LookupContainer("ctr-a"); ok {
		t.Fatal("deleted container still visible")
	}
	if _, ok := r.Record(slot1); ok {
		t.Fatal("deleted slot still decodes")
	}
	other := fullRecord("ctr-b")
	slot3, _ := w.Upsert(&other)
	third, _ := r.LookupContainer("ctr-b")
	if slot3 == slot1 && third.Gen == gen1 {
		t.Fatalf("slot %d reused with the same generation %d", slot3, gen1)
	}
}

func TestSlabDeletePodAndRetain(t *testing.T) {
	w, r, _ := openTestSlab(t)
	for i := range 6 {
		rec := fullRecord(fmt.Sprintf("ctr-%d", i))
		if i >= 3 {
			rec.PodUID = "aaaaaaaa-1234-1234-1234-123456789abc"
		}
		if _, err := w.Upsert(&rec); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.DeletePod(testPodUID); n != 3 {
		t.Fatalf("DeletePod = %d, want 3", n)
	}
	if _, ok := r.LookupPod(testPodUID); ok {
		t.Fatal("pod still visible after DeletePod")
	}
	if n := w.Retain(func(rec *ContainerRecord) bool { return rec.ContainerID == "ctr-4" }); n != 2 {
		t.Fatalf("Retain removed %d, want 2", n)
	}
	if r.Count() != 1 {
		t.Fatalf("Count = %d, want 1", r.Count())
	}
	if _, ok := r.LookupContainer("ctr-4"); !ok {
		t.Fatal("retained container missing")
	}
}

func TestSlabGrowAndReaderRemap(t *testing.T) {
	w, r, _ := openTestSlab(t)
	rec := fullRecord("ctr-0")
	if _, err := w.Upsert(&rec); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.LookupContainer("ctr-0"); !ok {
		t.Fatal("initial lookup failed")
	}
	initial := r.Capacity()
	n := slabInitialSlots + 10
	for i := 1; i < n; i++ {
		rec := fullRecord(fmt.Sprintf("ctr-%d", i))
		if _, err := w.Upsert(&rec); err != nil {
			t.Fatalf("upsert %d: %v", i, err)
		}
	}
	if w.Len() != n {
		t.Fatalf("Len = %d, want %d", w.Len(), n)
	}
	last := fmt.Sprintf("ctr-%d", n-1)
	got, ok := r.LookupContainer(last)
	if !ok || got.Rec.ContainerID != last {
		t.Fatalf("lookup after grow = %+v, %v", got, ok)
	}
	if r.Capacity() <= initial || r.Count() != n {
		t.Fatalf("capacity %d -> %d, count %d", initial, r.Capacity(), r.Count())
	}
}

func TestSlabWriterReopenPreservesRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), SlabFileName)
	w, err := OpenSlabWriter(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rec := fullRecord("ctr-persist")
	slot, _ := w.Upsert(&rec)
	w.Close()

	w2, err := OpenSlabWriter(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	got, ok := w2.Get("ctr-persist")
	if !ok || !reflect.DeepEqual(got, rec) {
		t.Fatalf("Get after reopen = %+v, %v", got, ok)
	}
	slot2, _ := w2.Upsert(&rec)
	if slot2 != slot {
		t.Fatalf("slot changed across reopen: %d -> %d", slot, slot2)
	}
}

func TestSlabRejectsForeignFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), SlabFileName)
	if err := os.WriteFile(path, []byte("not a slab"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := NewSlabReader(path)
	defer r.Close()
	if _, ok := r.LookupContainer("x"); ok || r.Count() != 0 {
		t.Fatal("reader accepted a foreign file")
	}
	w, err := OpenSlabWriter(path, time.Second)
	if err != nil {
		t.Fatalf("writer should reinitialize a foreign file: %v", err)
	}
	defer w.Close()
	rec := fullRecord("ctr-x")
	if _, err := w.Upsert(&rec); err != nil {
		t.Fatal(err)
	}
	r2 := NewSlabReader(path)
	defer r2.Close()
	if _, ok := r2.LookupContainer("ctr-x"); !ok {
		t.Fatal("record missing after reinitialize")
	}
}

func TestSlabRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, SlabFileName)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if w, err := OpenSlabWriter(link, time.Second); err == nil {
		w.Close()
		if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink != 0 {
			t.Fatal("writer wrote through a symlink")
		}
	}
	if fi, _ := os.Stat(target); fi.Size() != 0 {
		t.Fatal("symlink target was modified")
	}
}

func TestSlabTruncatesOversizedRecord(t *testing.T) {
	w, r, _ := openTestSlab(t)
	rec := fullRecord("ctr-big")
	for i := range 200 {
		rec.BlockDevices = append(rec.BlockDevices, BlockDevice{Name: VirtualDiskName("vd", i), Major: 8, Minor: uint32(i)})
	}
	rec.CPUSet = nil
	for i := 0; i < 1024; i += 2 {
		rec.CPUSet = append(rec.CPUSet, i)
	}
	if _, err := w.Upsert(&rec); err != nil {
		t.Fatal(err)
	}
	got, ok := r.LookupContainer("ctr-big")
	if !ok {
		t.Fatal("missing")
	}
	if len(got.Rec.BlockDevices) > 48 || len(got.Rec.BlockDevices) == 0 {
		t.Fatalf("disks = %d, want 1..48", len(got.Rec.BlockDevices))
	}
	if len(got.Rec.CPUSet) == 0 || len(got.Rec.CPUSet) > len(rec.CPUSet) {
		t.Fatalf("cpuset len = %d", len(got.Rec.CPUSet))
	}
}

// TestSlabConcurrentReadersSeeConsistentRecords exercises the seqlock: a
// reader must never observe a torn record while the writer updates it.
func TestSlabConcurrentReadersSeeConsistentRecords(t *testing.T) {
	w, r, path := openTestSlab(t)
	base := fullRecord("ctr-race")
	if _, err := w.Upsert(&base); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rd := NewSlabReader(path)
			defer rd.Close()
			for {
				select {
				case <-stop:
					return
				default:
				}
				sr, ok := rd.LookupContainer("ctr-race")
				if !ok {
					continue
				}
				// Writer keeps CPULimit == CPUOverride == len(disks).
				rec := sr.Rec
				if rec.CPULimit != rec.CPUOverride || rec.CPULimit != len(rec.BlockDevices) {
					t.Errorf("torn read: limit=%d override=%d disks=%d", rec.CPULimit, rec.CPUOverride, len(rec.BlockDevices))
					return
				}
			}
		}()
	}
	for i := range 2000 {
		rec := base
		n := i%40 + 1
		rec.CPULimit, rec.CPUOverride = n, n
		rec.BlockDevices = make([]BlockDevice, n)
		for j := range rec.BlockDevices {
			rec.BlockDevices[j] = BlockDevice{Name: VirtualDiskName("vd", j), Major: 8, Minor: uint32(j)}
		}
		if _, err := w.Upsert(&rec); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	_ = r
}

func TestSlabSecondWriterTimesOut(t *testing.T) {
	_, _, path := openTestSlab(t)
	start := time.Now()
	if w2, err := OpenSlabWriter(path, 200*time.Millisecond); err == nil {
		w2.Close()
		t.Fatal("second writer acquired the lock")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("lock timeout not honored")
	}
}

func TestSlabPodIndexAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), SlabFileName)
	w, err := OpenSlabWriter(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	const other = "aaaaaaaa-1234-1234-1234-123456789abc"
	for i := range 2000 { // forces growth past the initial capacity
		rec := fullRecord(fmt.Sprintf("ctr-%d", i))
		if i%2 == 1 {
			rec.PodUID = other
		}
		if _, err := w.Upsert(&rec); err != nil {
			t.Fatal(err)
		}
	}
	w.Delete("ctr-0")
	w.Close()

	w2, err := OpenSlabWriter(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	if n := w2.DeletePod(testPodUID); n != 999 {
		t.Fatalf("DeletePod after reopen = %d, want 999", n)
	}
	if n := w2.DeletePod(testPodUID); n != 0 {
		t.Fatalf("second DeletePod = %d, want 0", n)
	}
	// Moving a container to another pod re-indexes it.
	rec := fullRecord("ctr-1")
	rec.PodUID = testPodUID
	if _, err := w2.Upsert(&rec); err != nil {
		t.Fatal(err)
	}
	if n := w2.DeletePod(other); n != 999 {
		t.Fatalf("DeletePod(other) = %d, want 999", n)
	}
	if w2.Len() != 1 || w2.DeletePod(testPodUID) != 1 || w2.Len() != 0 {
		t.Fatalf("pod index out of sync: len=%d", w2.Len())
	}
}

func TestSlabUpdateCPUInPlace(t *testing.T) {
	w, r, _ := openTestSlab(t)
	rec := fullRecord("ctr-upd")
	slot, err := w.Upsert(&rec)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := r.LookupContainer("ctr-upd")
	cpus := []int{4, 5, 5, 6} // sorted with a duplicate: must not be mutated
	if !w.UpdateCPU("ctr-upd", CPUUpdate{CPULimit: 7, CPURounding: CPURoundingCeil, TopologyMode: TopologyVirtual, CPUSet: cpus}) {
		t.Fatal("UpdateCPU reported unregistered container")
	}
	if !slices.Equal(cpus, []int{4, 5, 5, 6}) {
		t.Fatalf("caller cpuset mutated: %v", cpus)
	}
	after, ok := r.LookupContainer("ctr-upd")
	if !ok || after.Slot != slot || after.Gen != before.Gen {
		t.Fatalf("slot/gen changed: before=%+v after=%+v", before, after)
	}
	want := rec
	want.CPULimit, want.CPUOverride = 7, 0
	want.CPURounding, want.TopologyMode = CPURoundingCeil, TopologyVirtual
	want.CPUSet = []int{4, 5, 6}
	if !reflect.DeepEqual(after.Rec, want) {
		t.Fatalf("record after UpdateCPU:\n got %+v\nwant %+v", after.Rec, want)
	}
	if w.UpdateCPU("ctr-missing", CPUUpdate{CPULimit: 1}) {
		t.Fatal("UpdateCPU on unknown container returned true")
	}
}

func TestSlabReaderColdStartNoDelay(t *testing.T) {
	path := filepath.Join(t.TempDir(), SlabFileName)
	r := NewSlabReader(path)
	defer r.Close()

	// Probe before state.slab exists (simulates FUSE server booting ahead of writer).
	if _, ok := r.LookupContainer("ctr-cold"); ok {
		t.Fatal("expected miss before slab exists")
	}

	w, err := OpenSlabWriter(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	rec := fullRecord("ctr-cold")
	if _, err := w.Upsert(&rec); err != nil {
		t.Fatal(err)
	}

	// Must map immediately without waiting for the 1s recheck interval.
	if sr, ok := r.LookupContainer("ctr-cold"); !ok || sr.Rec.ContainerID != "ctr-cold" {
		t.Fatalf("cold-start lookup failed immediately after writer created slab: ok=%v", ok)
	}
}
