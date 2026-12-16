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

package e2e

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

// helperSlabLockHolder runs in a child process to hold an exclusive flock on
// state.slab, commit a record, signal readiness on stdout, and wait until stdin closes.
func helperSlabLockHolder() int {
	slabPath := os.Getenv("RESVIEW_HELPER_SLAB")
	w, err := fusefs.OpenSlabWriter(slabPath, 5*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "OpenSlabWriter: %v\n", err)
		return 1
	}
	defer w.Close()

	if _, err := w.Upsert(&fusefs.ContainerRecord{
		ContainerID: "child-committed-ctr",
		PodUID:      "88888888-1111-2222-3333-444444444444",
		CPULimit:    4,
		Modules:     fusefs.ModAll,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "Upsert: %v\n", err)
		return 1
	}
	fmt.Println("LOCKED")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	return 0
}

// helperSlabCrashOddSeq runs in a child process: writes two valid containers,
// corrupts slot 1's seqlock word to an odd value (simulating mid-write crash),
// signals readiness, and blocks until SIGKILL'd by parent.
func helperSlabCrashOddSeq() int {
	slabPath := os.Getenv("RESVIEW_HELPER_SLAB")
	w, err := fusefs.OpenSlabWriter(slabPath, 5*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "OpenSlabWriter: %v\n", err)
		return 1
	}
	if _, err := w.Upsert(&fusefs.ContainerRecord{
		ContainerID: "survivor-ctr",
		PodUID:      "99999999-1111-2222-3333-444444444444",
		CPULimit:    2,
		Modules:     fusefs.ModAll,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "Upsert survivor: %v\n", err)
		return 1
	}
	tornSlot, err := w.Upsert(&fusefs.ContainerRecord{
		ContainerID: "torn-ctr",
		PodUID:      "99999999-1111-2222-3333-444444444444",
		CPULimit:    4,
		Modules:     fusefs.ModAll,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Upsert torn: %v\n", err)
		return 1
	}

	// Simulate an interrupted write: flip tornSlot's seq word to odd right in the file.
	f, err := os.OpenFile(slabPath, os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open raw slab: %v\n", err)
		return 1
	}
	off := int64(4096 + int(tornSlot)*2048)
	var b [8]byte
	if _, err := f.ReadAt(b[:], off); err != nil {
		fmt.Fprintf(os.Stderr, "read seq: %v\n", err)
		return 1
	}
	seq := binary.LittleEndian.Uint64(b[:]) | 1
	binary.LittleEndian.PutUint64(b[:], seq)
	if _, err := f.WriteAt(b[:], off); err != nil {
		fmt.Fprintf(os.Stderr, "write odd seq: %v\n", err)
		return 1
	}
	_ = f.Close()

	fmt.Println("READY_FOR_SIGKILL")
	select {} // stay alive holding flock until SIGKILL
}

func TestE2ESlabCrossProcessFlockContentionAndHandoff(t *testing.T) {
	slabPath := filepath.Join(t.TempDir(), fusefs.SlabFileName)

	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(),
		"RESVIEW_E2E_HELPER=slab-lock-holder",
		"RESVIEW_HELPER_SLAB="+slabPath,
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "LOCKED" {
		t.Fatalf("child failed to acquire slab lock: line=%q err=%v", line, err)
	}

	// While child holds exclusive flock, parent OpenSlabWriter with short timeout MUST fail.
	if w, err := fusefs.OpenSlabWriter(slabPath, 250*time.Millisecond); err == nil {
		w.Close()
		t.Fatal("expected OpenSlabWriter to block/fail while child holds exclusive flock")
	}

	// Concurrent reader works lock-free even while child holds writer flock.
	reader := fusefs.NewSlabReader(slabPath)
	t.Cleanup(reader.Close)
	sr, ok := reader.LookupContainer("child-committed-ctr")
	if !ok || sr.Rec.CPULimit != 4 {
		t.Fatalf("lock-free reader failed while child holds flock: ok=%v sr=%+v", ok, sr)
	}

	// Release child lock asynchronously while parent retries OpenSlabWriter (simulating rolling upgrade).
	go func() {
		time.Sleep(250 * time.Millisecond)
		_, _ = stdin.Write([]byte("release\n"))
		_ = stdin.Close()
	}()

	w, err := fusefs.OpenSlabWriter(slabPath, 5*time.Second)
	if err != nil {
		t.Fatalf("parent OpenSlabWriter failed to take over lock after child exit: %v", err)
	}
	defer w.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child exited with error: %v", err)
	}

	// Parent sees child's committed state after lock takeover.
	rec, ok := w.Get("child-committed-ctr")
	if !ok || rec.CPULimit != 4 {
		t.Fatalf("expected parent writer to inherit child record, ok=%v rec=%+v", ok, rec)
	}
}

func TestE2ESlabAbruptSIGKILLAndTornSeqlockRecovery(t *testing.T) {
	slabPath := filepath.Join(t.TempDir(), fusefs.SlabFileName)

	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(),
		"RESVIEW_E2E_HELPER=slab-crash-odd-seq",
		"RESVIEW_HELPER_SLAB="+slabPath,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "READY_FOR_SIGKILL" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("child setup failed: line=%q err=%v", line, err)
	}

	// Abruptly crash the writer process with SIGKILL.
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL child: %v", err)
	}
	_ = cmd.Wait()

	// New writer must immediately reclaim OS flock, discard torn odd-seq slot, and keep survivor.
	w, err := fusefs.OpenSlabWriter(slabPath, 2*time.Second)
	if err != nil {
		t.Fatalf("OpenSlabWriter after SIGKILL: %v", err)
	}
	defer w.Close()

	if w.Len() != 1 {
		t.Fatalf("expected 1 valid record after torn-slot recovery, got %d", w.Len())
	}
	if _, ok := w.Get("survivor-ctr"); !ok {
		t.Fatal("survivor-ctr lost during crash recovery")
	}
	if _, ok := w.Get("torn-ctr"); ok {
		t.Fatal("torn odd-seq slot should have been discarded during rebuild")
	}

	// Lock-free reader must also see only the clean recovered state.
	reader := fusefs.NewSlabReader(slabPath)
	defer reader.Close()
	if reader.Count() != 1 {
		t.Fatalf("reader count = %d, want 1", reader.Count())
	}
	if _, ok := reader.LookupContainer("survivor-ctr"); !ok {
		t.Fatal("reader did not find survivor-ctr after recovery")
	}
	if _, ok := reader.LookupContainer("torn-ctr"); ok {
		t.Fatal("reader saw discarded torn-ctr")
	}
}

func TestE2ESlabCorruptionSymlinkProtectionAndGrowth(t *testing.T) {
	dir := t.TempDir()

	// 1. Symlink at state.slab must be rejected by O_NOFOLLOW.
	realTarget := filepath.Join(dir, "target")
	if err := os.WriteFile(realTarget, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	symSlab := filepath.Join(dir, "sym.slab")
	if err := os.Symlink(realTarget, symSlab); err != nil {
		t.Fatal(err)
	}
	if w, err := fusefs.OpenSlabWriter(symSlab, time.Second); err == nil {
		w.Close()
		t.Fatal("OpenSlabWriter followed a symlink at state.slab")
	}

	// 2. Corrupted/truncated slab is atomically reinitialized and live reader remaps cleanly.
	slabPath := filepath.Join(dir, fusefs.SlabFileName)
	w1, err := fusefs.OpenSlabWriter(slabPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w1.Upsert(&fusefs.ContainerRecord{
		ContainerID: "before-corrupt",
		PodUID:      "11111111-1111-1111-1111-111111111111",
		CPULimit:    2,
		Modules:     fusefs.ModAll,
	}); err != nil {
		t.Fatal(err)
	}
	reader := fusefs.NewSlabReader(slabPath)
	defer reader.Close()
	if _, ok := reader.LookupContainer("before-corrupt"); !ok {
		t.Fatal("reader failed initial lookup")
	}
	w1.Close()

	// Atomically replace slabPath with a truncated/corrupted foreign file (preserving
	// the old inode mapped by reader so no POSIX SIGBUS occurs) and verify writer
	// reinitializes cleanly while reader transparently remaps to the new inode.
	badTmp := filepath.Join(dir, "bad.slab")
	if err := os.WriteFile(badTmp, []byte("CORRUPTED_HEADER"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(badTmp, slabPath); err != nil {
		t.Fatal(err)
	}
	w2, err := fusefs.OpenSlabWriter(slabPath, time.Second)
	if err != nil {
		t.Fatalf("OpenSlabWriter failed to reinitialize corrupted slab: %v", err)
	}
	defer w2.Close()

	// Ensure no leftover .init temp file remains.
	if _, err := os.Stat(slabPath + ".init"); !os.IsNotExist(err) {
		t.Fatalf("expected %s.init removed after atomic rename, err=%v", slabPath, err)
	}
	// Verify file permissions are strictly 0600.
	var st unix.Stat_t
	if err := unix.Lstat(slabPath, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o777 != 0o600 {
		t.Fatalf("state.slab perms = %#o, want 0600", st.Mode&0o777)
	}

	if _, err := w2.Upsert(&fusefs.ContainerRecord{
		ContainerID: "after-reinit",
		PodUID:      "22222222-2222-2222-2222-222222222222",
		CPULimit:    4,
		Modules:     fusefs.ModAll,
	}); err != nil {
		t.Fatal(err)
	}
	// Reader rechecks inode after slabRecheckInterval (1s) and must transparently remap to new inode.
	waitUntil(t, 3*time.Second, "SlabReader inode remap after reinitialize", func() bool {
		sr, ok := reader.LookupContainer("after-reinit")
		return ok && sr.Rec.CPULimit == 4
	})

	// Also verify in-place header magic corruption (same file size) triggers immediate
	// SlabReader remap once a new writer reinitializes.
	w2.Close()
	rawF, err := os.OpenFile(slabPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawF.WriteAt([]byte("BADMAGIC"), 0); err != nil {
		_ = rawF.Close()
		t.Fatal(err)
	}
	_ = rawF.Close()
	w2, err = fusefs.OpenSlabWriter(slabPath, time.Second)
	if err != nil {
		t.Fatalf("OpenSlabWriter after in-place magic corruption: %v", err)
	}
	defer w2.Close()
	if _, err := w2.Upsert(&fusefs.ContainerRecord{
		ContainerID: "after-magic-heal",
		PodUID:      "22222222-2222-2222-2222-222222222222",
		CPULimit:    6,
		Modules:     fusefs.ModAll,
	}); err != nil {
		t.Fatal(err)
	}
	// Should remap immediately (well under slabRecheckInterval) because validSlabHeader(mem) is false.
	srHeal, ok := reader.LookupContainer("after-magic-heal")
	if !ok || srHeal.Rec.CPULimit != 6 {
		t.Fatalf("expected immediate reader remap after header magic corruption: ok=%v sr=%+v", ok, srHeal)
	}

	// 3. Dynamic growth across initial 1024-slot capacity -> 2048 under concurrent readers.
	const total = 1100
	stop := make(chan struct{})
	var rwg sync.WaitGroup
	for range 4 {
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = reader.LookupContainer("grow-ctr-1050")
					_ = reader.Count()
					_ = reader.Capacity()
				}
			}
		}()
	}

	for i := range total {
		if _, err := w2.Upsert(&fusefs.ContainerRecord{
			ContainerID: fmt.Sprintf("grow-ctr-%04d", i),
			PodUID:      fmt.Sprintf("aaaaaaaa-0000-0000-0000-%012d", i%50),
			CPULimit:    (i % 8) + 1,
			Modules:     fusefs.ModAll,
		}); err != nil {
			close(stop)
			rwg.Wait()
			t.Fatalf("Upsert %d during growth: %v", i, err)
		}
	}
	close(stop)
	rwg.Wait()

	if capGot := reader.Capacity(); capGot != 2048 {
		t.Fatalf("expected slab capacity 2048 after growth, got %d", capGot)
	}
	if cnt := reader.Count(); cnt != total+1 {
		t.Fatalf("expected %d active records after growth, got %d", total+1, cnt)
	}
	srLast, ok := reader.LookupContainer(fmt.Sprintf("grow-ctr-%04d", total-1))
	if !ok || srLast.Rec.CPULimit != ((total-1)%8)+1 {
		t.Fatalf("lookup after growth failed: ok=%v sr=%+v", ok, srLast)
	}

	// Clean up all records and confirm zero active slots remain.
	removed := w2.Retain(func(*fusefs.ContainerRecord) bool { return false })
	if removed != total+1 || w2.Len() != 0 || reader.Count() != 0 {
		t.Fatalf("cleanup mismatch: removed=%d writerLen=%d readerCount=%d", removed, w2.Len(), reader.Count())
	}
}
