//go:build linux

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
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestServerScopeOverridesAndVirtualNodes(t *testing.T) {
	tmp := t.TempDir()
	cgRoot := filepath.Join(tmp, "cgroup")
	procRoot := filepath.Join(tmp, "proc")

	podUID := "12345678-1234-1234-1234-123456789abc"
	podRel := "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice"
	ctrARel := podRel + "/cri-containerd-ctrA.scope"
	ctrBRel := podRel + "/cri-containerd-ctrB.scope"
	ctrSiblingRel := podRel + "/cri-containerd-dindSibling.scope"

	podDir := filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"))
	ctrADir := filepath.Join(cgRoot, strings.TrimPrefix(ctrARel, "/"))
	ctrBDir := filepath.Join(cgRoot, strings.TrimPrefix(ctrBRel, "/"))
	ctrSibDir := filepath.Join(cgRoot, strings.TrimPrefix(ctrSiblingRel, "/"))
	for _, d := range []string{podDir, ctrADir, ctrBDir, ctrSibDir, procRoot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Host /proc templates
	if err := os.WriteFile(filepath.Join(procRoot, "meminfo"), []byte("MemTotal:       104857600 kB\nMemFree:         80000000 kB\nMemAvailable:    90000000 kB\nBuffers:                0 kB\nCached:                 0 kB\nShmem:                  0 kB\nSwapTotal:        4194304 kB\nSwapFree:         4194304 kB\nCommitLimit:     50000000 kB\nCommitted_AS:    10000000 kB\nHugePages_Total:       16\nDirectMap4k:        100000 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "cpuinfo"), []byte("processor\t: 0\nBogoMIPS\t: 100.00\nCPU architecture: 8\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Pod cgroup files (shared view)
	writeFiles := func(dir string, files map[string]string) {
		for k, v := range files {
			if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	gi := int64(1024 * 1024 * 1024)
	writeFiles(podDir, map[string]string{
		"memory.max":          fmt.Sprintf("%d\n", 8*gi),
		"memory.current":      fmt.Sprintf("%d\n", 2*gi),
		"memory.stat":         "anon 1073741824\nfile 1073741824\nshmem 0\n",
		"memory.swap.max":     fmt.Sprintf("%d\n", 1*gi),
		"memory.swap.current": fmt.Sprintf("%d\n", 256*1024*1024),
		"cpu.max":             "400000 100000\n",
		"cpu.stat":            "usage_usec 500000\nuser_usec 400000\nsystem_usec 100000\n",
		"cpu.pressure":        "some avg10=0.50 avg60=0.10 avg300=0.05 total=42\n",
		"memory.pressure":     "some avg10=0.20 avg60=0.10 avg300=0.01 total=10\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
		"io.pressure":         "invalid-garbage",
		"pids.current":        "12\n",
		"cgroup.threads":      "",
	})
	// Container A (container-scoped with overrides & floor rounding)
	writeFiles(ctrADir, map[string]string{
		"memory.max":      fmt.Sprintf("%d\n", 4*gi),
		"memory.current":  fmt.Sprintf("%d\n", 1*gi),
		"memory.stat":     "anon 536870912\nfile 0\nshmem 0\n",
		"memory.swap.max": "0\n",
		"cpu.max":         "250000 100000\n",
		"cpu.stat":        "usage_usec 100000\nuser_usec 80000\nsystem_usec 20000\n",
		"cpu.pressure":    "some avg10=1.25 avg60=0.50 avg300=0.10 total=99\n",
		"pids.current":    "3\n",
		"cgroup.threads":  "1001\n1002\n",
	})
	// Container B (container-scoped without CPUOverride -> exercises CPURoundingFloor: 250000/100000 -> 2)
	writeFiles(ctrBDir, map[string]string{
		"cpu.max":        "250000 100000\n",
		"cgroup.threads": "1002\n",
	})
	writeFiles(ctrSibDir, map[string]string{
		"cgroup.threads": "1003\n1004\n",
	})

	// Fake /proc/<pid> entries
	makeProc := func(pid uint32, cgRel, statLine string) {
		pdir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "cgroup"), []byte("0::"+cgRel+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "stat"), []byte(statLine), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	makeProc(1001, ctrARel, "1001 (appA) R 1\n")
	makeProc(1002, ctrBRel, "1002 (appB) S 1\n")
	makeProc(1003, ctrSiblingRel, "1003 (sib) R 1\n")
	makeProc(1004, ctrSiblingRel, "1004 (ioWait) D 1\n")
	makeProc(2000, "/", "2000 (host) R 1\n")

	lt := newLoadAvgTrackerWithSampler(func(cgDir string) (uint64, uint64, uint64, uint32, bool) {
		return sampleCgroupProcessesWithProc(cgDir, procRoot)
	}, time.Now)

	srv := newTestServer(t, tmp, cgRoot, procRoot, ViewScopePod,
		ContainerRecord{
			ContainerID:      "ctrA",
			PodUID:           podUID,
			StartTimeNS:      time.Now().Add(-30 * time.Second).UnixNano(),
			CPULimit:         2,
			CPUOverride:      6,
			MemOverrideBytes: 6 * gi,
			CPURounding:      CPURoundingFloor,
			Scope:            ViewScopeContainer,
		},
		ContainerRecord{
			ContainerID: "ctrB",
			PodUID:      podUID,
			StartTimeNS: time.Now().Add(-30 * time.Second).UnixNano(),
			CPULimit:    2,
			CPURounding: CPURoundingFloor,
			Scope:       ViewScopeContainer,
		},
	)
	srv.Version = "0.2.0-test"
	srv.workers = 4
	srv.hostCPUs = max(srv.hostCPUs, 8)
	srv.loadTracker = lt

	var scratch [8192]byte

	// 1. Host process fails closed with EACCES and increments counters.
	if _, errno := srv.renderNodeForPIDScratch(nodeMeminfo, 2000, &scratch); errno != -int32(unix.EACCES) {
		t.Fatalf("host pid meminfo errno = %d, want %d", errno, -int32(unix.EACCES))
	}

	// 2. Container A: container-scoped with MemOverrideBytes=6Gi & CPUOverride=6.
	memA, errno := srv.renderNodeForPIDScratch(nodeMeminfo, 1001, &scratch)
	if errno != 0 {
		t.Fatalf("ctrA meminfo errno = %d", errno)
	}
	if got := parseMeminfoKB(memA, "MemTotal"); got != 6*1024*1024 {
		t.Fatalf("ctrA MemTotal = %d, want %d", got, 6*1024*1024)
	}
	if got := parseMeminfoKB(memA, "MemFree"); got != 5*1024*1024 {
		t.Fatalf("ctrA MemFree = %d, want %d", got, 5*1024*1024)
	}
	if got := parseMeminfoKB(memA, "HugePages_Total"); got != 0 {
		t.Fatalf("ctrA HugePages_Total = %d, want 0", got)
	}

	cpuA, errno := srv.renderNodeForPIDScratch(nodeCPUInfo, 1001, &scratch)
	if errno != 0 || strings.Count(string(cpuA), "processor\t:") != 6 {
		t.Fatalf("ctrA cpuinfo expected 6 CPUs (CPUOverride), errno=%d:\n%s", errno, string(cpuA))
	}

	// Container B: CPURoundingFloor on 250000/100000 = 2 CPUs.
	cpuB, errno := srv.renderNodeForPIDScratch(nodeCPUInfo, 1002, &scratch)
	if errno != 0 || strings.Count(string(cpuB), "processor\t:") != 2 {
		t.Fatalf("ctrB cpuinfo expected 2 CPUs (CPURoundingFloor), errno=%d:\n%s", errno, string(cpuB))
	}

	// DinD sibling falls back to pod-level scope (ViewScopePod -> 8Gi mem, pod PSI, pod swaps).
	memSib, errno := srv.renderNodeForPIDScratch(nodeMeminfo, 1003, &scratch)
	if errno != 0 || parseMeminfoKB(memSib, "MemTotal") != 8*1024*1024 {
		t.Fatalf("sibling MemTotal = %d errno=%d, want 8Gi", parseMeminfoKB(memSib, "MemTotal"), errno)
	}
	swapsSib, errno := srv.renderNodeForPIDScratch(nodeSwaps, 1003, &scratch)
	if errno != 0 || !strings.Contains(string(swapsSib), "/dev/swap\t\t\t\tpartition\t1048576\t\t262144\t\t-2\n") {
		t.Fatalf("sibling swaps mismatch (errno=%d):\n%s", errno, string(swapsSib))
	}

	// Pressure CPU (container A vs invalid io.pressure on pod).
	pCPU, errno := srv.renderNodeForPIDScratch(nodePressureCPU, 1001, &scratch)
	if errno != 0 || string(pCPU) != "some avg10=1.25 avg60=0.50 avg300=0.10 total=99\n" {
		t.Fatalf("ctrA cpu pressure = %q errno=%d", string(pCPU), errno)
	}
	pIO, errno := srv.renderNodeForPIDScratch(nodePressureIO, 1003, &scratch)
	if errno != 0 || string(pIO) != "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n" {
		t.Fatalf("sibling invalid io.pressure fallback = %q errno=%d", string(pIO), errno)
	}

	// Loadavg and Stat with live ProcCounts (including procs_blocked from LoadAvgSnapshot).
	// RNRI-03 translates last_pid into the caller's inner PID namespace (fallback 1 when
	// synthetic host PID 1004 has no /proc/1004/status NSpid entry).
	la, errno := srv.renderNodeForPIDScratch(nodeLoadavg, 1003, &scratch)
	if errno != 0 || !strings.Contains(string(la), " 2/4 1\n") {
		t.Fatalf("sibling loadavg = %q errno=%d", string(la), errno)
	}
	stOut, errno := srv.renderNodeForPIDScratch(nodeStat, 1003, &scratch)
	if errno != 0 || !strings.Contains(string(stOut), "\nprocesses 4\nprocs_running 2\nprocs_blocked 1\n") {
		t.Fatalf("sibling stat = %q errno=%d", string(stOut), errno)
	}

	// Per-NUMA-node meminfo is cached across repeated reads within 50ms.
	keyA, _ := ParseContainerKey(ContainerKey("ctrA"))
	srA, _ := srv.slab.LookupKey(keyA)
	nodeMemID := encodeDyn(srA.Slot, srA.Gen, 0, tNodeMeminfo, 0)
	hitsBefore := srv.renderHits.Load()
	nm1, errno1 := srv.renderNodeForPIDScratch(nodeMemID, 1001, &scratch)
	nm2, errno2 := srv.renderNodeForPIDScratch(nodeMemID, 1001, &scratch)
	if errno1 != 0 || errno2 != 0 || string(nm1) != string(nm2) || !strings.Contains(string(nm1), "Node 0 MemTotal:") {
		t.Fatalf("node0/meminfo failed: err=(%d,%d)\n%s", errno1, errno2, string(nm1))
	}
	if srv.renderHits.Load() != hitsBefore+1 {
		t.Fatalf("tNodeMeminfo second read should hit render cache: hits=%d, want %d", srv.renderHits.Load(), hitsBefore+1)
	}

	// Check ServerStatus counters (ctrA + sibling = 2 rendered meminfo requests;
	// the EACCES caller is rejected before rendering).
	status := srv.buildStatus()
	if status.Workers != 4 || status.RegisteredContainers != 2 || !status.LoadAvgEnabled || status.DefaultScope != ViewScopePod || status.TrackedLoadAvgCgroups < 1 {
		t.Fatalf("unexpected status summary: %+v", status)
	}
	if status.NodeRequests["meminfo"] != 2 || status.NodeRequests["loadavg"] != 1 {
		t.Fatalf("unexpected NodeRequests: %+v", status.NodeRequests)
	}

	// All new virtual nodes must fail closed with -EACCES for PID 0 and host PID 2000.
	for _, node := range []uint64{nodeLoadavg, nodePressureCPU, nodePressureMemory, nodePressureIO, nodeSwaps} {
		for _, badPID := range []uint32{0, 2000} {
			if data, errno := srv.renderNodeForPID(node, badPID); errno != -int32(unix.EACCES) || data != nil {
				t.Fatalf("node=%d pid=%d got (%d, %v), want (-EACCES, nil)", node, badPID, errno, data)
			}
		}
	}
}

func TestHandoffStatusAndShutdown(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "handoff.sock")
	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	var dummyFDs [2]int
	if err := unix.Pipe2(dummyFDs[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = unix.Close(pipeFDs[0])
		_ = unix.Close(dummyFDs[0])
		_ = unix.Close(dummyFDs[1])
	}()

	srv := newTestServer(t, dir, filepath.Join(dir, "cgroup"), filepath.Join(dir, "proc"), ViewScopeContainer)
	srv.MountPoint = filepath.Join(dir, "nonexistent-mount")
	srv.HandoffSock = sockPath
	srv.Version = "0.2.0"
	srv.workers = 8
	srv.fuseFD = dummyFDs[0]
	srv.stopPipeR = pipeFDs[0]
	srv.stopPipeW = pipeFDs[1]
	srv.totalRequests.Store(7)
	srv.totalErrors.Store(2)
	srv.eaccesErrors.Store(1)
	srv.emfileErrors.Store(1)
	srv.nodeCounters[nodeMeminfo].Store(5)

	go srv.serveLoop()
	ln, err := listenHandoff(sockPath)
	if err != nil {
		srv.stopLoop()
		t.Fatalf("listenHandoff: %v", err)
	}

	done := make(chan handoffAction, 1)
	go func() {
		defer func() { _ = ln.Close() }()
		for {
			conn, err := ln.Accept()
			if err != nil {
				done <- handoffContinue
				return
			}
			act := srv.handleHandoffConn(conn)
			if act != handoffContinue {
				done <- act
				return
			}
		}
	}()

	if ver, ok := PingHandoff(sockPath); !ok || ver != "0.2.0" {
		t.Fatalf("PingHandoff = (%q, %v)", ver, ok)
	}
	st, err := QueryStatus(sockPath)
	if err != nil {
		t.Fatalf("QueryStatus: %v", err)
	}
	if st.Version != "0.2.0" || st.Workers != 8 || st.DefaultScope != ViewScopeContainer || st.TotalRequests != 7 || st.EACCESErrors != 1 || st.EMFILEErrors != 1 || st.NodeRequests["meminfo"] != 5 {
		t.Fatalf("unexpected QueryStatus: %+v", st)
	}

	if err := RequestShutdown(sockPath); err != nil {
		t.Fatalf("RequestShutdown: %v", err)
	}
	if act := <-done; act != handoffShutdown {
		t.Fatalf("expected handoffShutdown, got %v", act)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected handoff.sock removed on SHUTDOWN, err=%v", err)
	}
	// Verify listener does not accept any longer.
	if _, err := net.DialTimeout("unix", sockPath, 100*time.Millisecond); err == nil {
		t.Fatalf("expected dial after shutdown to fail")
	}
}

func TestHandoffEscrowAndUnexpectedLoopExitTearsDownZombie(t *testing.T) {
	dir := t.TempDir()
	handoffSock := filepath.Join(dir, "handoff.sock")
	holderSock := filepath.Join(dir, holderSockName)

	holderLn, err := listenHandoff(holderSock)
	if err != nil {
		t.Fatal(err)
	}
	holderDone := make(chan error, 1)
	go func() { holderDone <- serveHolderLoop(holderLn, holderSock) }()
	t.Cleanup(func() {
		_ = ShutdownHolder(holderSock)
		_ = holderLn.Close()
		<-holderDone
	})

	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	var fusePipe [2]int
	if err := unix.Pipe2(fusePipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = unix.Close(pipeFDs[0])
		_ = unix.Close(fusePipe[0])
		_ = unix.Close(fusePipe[1])
	})

	srv := newTestServer(t, dir, filepath.Join(dir, "cgroup"), filepath.Join(dir, "proc"), ViewScopeContainer)
	srv.HandoffSock = handoffSock
	srv.Version = "0.3.1"
	srv.workers = 2
	srv.fuseFD = fusePipe[0]
	srv.stopPipeR = pipeFDs[0]
	srv.stopPipeW = pipeFDs[1]

	go srv.serveLoop()
	ln, err := listenHandoff(handoffSock)
	if err != nil {
		srv.stopLoop()
		t.Fatal(err)
	}
	loopErr := make(chan error, 1)
	go func() {
		loopErr <- srv.serveHandoffLoop(ln, holderSock)
	}()

	// Re-escrow live fuseFD into the fresh holder via ESCROW on handoff.sock.
	if HolderHasFD(holderSock) {
		t.Fatal("holder should not have FD before RequestEscrow")
	}
	if err := RequestEscrow(handoffSock); err != nil {
		t.Fatalf("RequestEscrow: %v", err)
	}
	if !HolderHasFD(holderSock) {
		t.Fatal("expected HolderHasFD true after RequestEscrow")
	}

	// Simulate /dev/fuse dying unexpectedly (peer close -> POLLHUP in serveWorker).
	_ = unix.Close(fusePipe[1])

	select {
	case err := <-loopErr:
		if err == nil {
			t.Fatal("expected non-nil error from serveHandoffLoop when serveLoop exits unexpectedly")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for zombie --serve-fuse teardown after unexpected serveLoop exit")
	}

	if _, err := os.Lstat(handoffSock); !os.IsNotExist(err) {
		t.Fatalf("expected handoff.sock removed on unexpected loop exit, err=%v", err)
	}
	if _, alive := PingHandoff(handoffSock); alive {
		t.Fatal("zombie handoff.sock still answered PING after unexpected loop exit")
	}
	if HolderHasFD(holderSock) {
		t.Fatal("expected dead FD cleared from holder on unexpected loop exit")
	}
}

func TestIsMountPointSymlinkAndOctalUnescape(t *testing.T) {
	dir := t.TempDir()
	realRun := filepath.Join(dir, "run", "resview-nri")
	fuseDir := filepath.Join(realRun, "fuse")
	if err := os.MkdirAll(fuseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	varDir := filepath.Join(dir, "var")
	if err := os.MkdirAll(varDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "run"), filepath.Join(varDir, "run")); err != nil {
		t.Fatal(err)
	}

	symlinkTarget := filepath.Join(varDir, "run", "resview-nri", "fuse")
	mountinfo := fmt.Sprintf("99 25 0:55 / %s ro,nosuid,nodev,noexec shared:44 - fuse.resview resview-nri ro\n", fuseDir)
	if !isMountPointInMountinfo(symlinkTarget, []byte(mountinfo)) {
		t.Fatalf("expected symlinked target %s to match canonical mount %s", symlinkTarget, fuseDir)
	}

	// Nonexistent child under symlinked parent still canonicalizes via parent EvalSymlinks.
	unmountedChild := filepath.Join(varDir, "run", "resview-nri", "pending")
	mountinfoPending := fmt.Sprintf("100 25 0:56 / %s rw - tmpfs tmpfs rw\n", filepath.Join(realRun, "pending"))
	if !isMountPointInMountinfo(unmountedChild, []byte(mountinfoPending)) {
		t.Fatalf("expected parent-resolved symlink path %s to match mountinfo", unmountedChild)
	}

	// Kernel octal escapes (\040 space, \011 tab, \012 newline, \134 backslash).
	escapedLine := "101 25 0:57 / /mnt/with\\040space\\011tab\\134slash\\012nl rw - tmpfs tmpfs rw\n"
	wantPath := "/mnt/with space\ttab\\slash\nnl"
	if !isMountPointInMountinfo(wantPath, []byte(escapedLine)) {
		t.Fatalf("expected octal-escaped mountinfo entry to match %q", wantPath)
	}
}

func TestRotatingLogWriterAndNoFollow(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "fused.log")
	rw, err := newRotatingLogWriter(logPath, 64, false)
	if err != nil {
		t.Fatalf("newRotatingLogWriter: %v", err)
	}
	defer func() { _ = rw.Close() }()

	if _, err := rw.Write([]byte(strings.Repeat("a", 40) + "\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Write([]byte(strings.Repeat("b", 40) + "\n")); err != nil {
		t.Fatal(err)
	}

	fi1, err := os.Stat(logPath + ".1")
	if err != nil || fi1.Size() != 41 {
		t.Fatalf("expected rotated fused.log.1 size 41, got fi=%v err=%v", fi1, err)
	}
	fi0, err := os.Stat(logPath)
	if err != nil || fi0.Mode().Perm() != 0o600 || fi0.Size() != 41 {
		t.Fatalf("expected new fused.log mode 0600 size 41, got fi=%v err=%v", fi0, err)
	}

	// O_NOFOLLOW rejects symlink log target.
	symPath := filepath.Join(dir, "sym.log")
	if err := os.Symlink(logPath, symPath); err != nil {
		t.Fatal(err)
	}
	if f, _, err := openSecureAppendFile(symPath); err == nil {
		_ = f.Close()
		t.Fatalf("expected O_NOFOLLOW to reject symlink log path")
	}
}

func TestReadCgroupCPUSetEffectiveFallback(t *testing.T) {
	tmp := t.TempDir()
	cgRoot := filepath.Join(tmp, "cgroup")
	procRoot := filepath.Join(tmp, "proc")

	podUID := "22345678-1234-1234-1234-123456789abc"
	podRel := "/kubepods.slice/kubepods-pod22345678_1234_1234_1234_123456789abc.slice"
	ctrRel := podRel + "/cri-containerd-ctrFallback.scope"

	podDir := filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"))
	ctrDir := filepath.Join(cgRoot, strings.TrimPrefix(ctrRel, "/"))
	pidDir := filepath.Join(procRoot, "3001")
	for _, d := range []string{podDir, ctrDir, pidDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(procRoot, "cpuinfo"), []byte("processor\t: 0\nBogoMIPS\t: 100.00\nCPU architecture: 8\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::"+ctrRel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hostCPUs := min(runtime.NumCPU(), MaxVirtualCPUs)
	allCPUs := "0\n"
	if hostCPUs > 1 {
		allCPUs = fmt.Sprintf("0-%d\n", hostCPUs-1)
	}
	wantLimit := 2
	if hostCPUs == 2 {
		wantLimit = 3
	}

	for _, kv := range [][2]string{
		{filepath.Join(podDir, "cpu.max"), "max 100000\n"},
		{filepath.Join(podDir, "cpuset.cpus.effective"), allCPUs},
		{filepath.Join(ctrDir, "cpu.max"), "max 100000\n"},
		{filepath.Join(ctrDir, "cpuset.cpus"), "\n"},
		{filepath.Join(ctrDir, "cpuset.cpus.effective"), allCPUs},
	} {
		if err := os.WriteFile(kv[0], []byte(kv[1]), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	srv := newTestServer(t, tmp, cgRoot, procRoot, ViewScopePod, ContainerRecord{
		ContainerID: "ctrFallback",
		PodUID:      podUID,
		CPULimit:    wantLimit,
		Scope:       ViewScopeContainer,
	})
	srv.hostCPUs = hostCPUs

	var scratch [8192]byte
	if got := srv.readCgroupCPUSet(podDir, &scratch); got != 0 {
		t.Fatalf("readCgroupCPUSet(pod absent cpuset.cpus, effective=%q) = %d, want 0", strings.TrimSpace(allCPUs), got)
	}
	if got := srv.readCgroupCPUSet(ctrDir, &scratch); got != 0 {
		t.Fatalf("readCgroupCPUSet(ctr empty cpuset.cpus, effective=%q) = %d, want 0", strings.TrimSpace(allCPUs), got)
	}

	sr, ok := srv.slab.LookupContainer("ctrFallback")
	if !ok {
		t.Fatal("ctrFallback not registered")
	}
	if got := srv.effectiveCPUs(ctrDir, podDir, &sr.Rec, &scratch); got != wantLimit {
		t.Fatalf("effectiveCPUs = %d, want fallback st.CPULimit=%d (hostCPUs=%d)", got, wantLimit, hostCPUs)
	}
	cpuOut, errno := srv.renderNodeForPIDScratch(nodeCPUInfo, 3001, &scratch)
	if errno != 0 || strings.Count(string(cpuOut), "processor\t:") != wantLimit {
		t.Fatalf("cpuinfo expected %d CPUs from st.CPULimit fallback, errno=%d:\n%s", wantLimit, errno, string(cpuOut))
	}

	if hostCPUs > 1 {
		if err := os.WriteFile(filepath.Join(ctrDir, "cpuset.cpus.effective"), []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := srv.readCgroupCPUSet(ctrDir, &scratch); got != 1 {
			t.Fatalf("readCgroupCPUSet(restricted effective=0) = %d, want 1", got)
		}
		if got := srv.effectiveCPUs(ctrDir, podDir, &sr.Rec, &scratch); got != 1 {
			t.Fatalf("effectiveCPUs(restricted effective=0) = %d, want 1", got)
		}
	}

	if err := os.WriteFile(filepath.Join(ctrDir, "cpuset.cpus.effective"), []byte(allCPUs), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "cpuset.cpus"), []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := srv.readCgroupCPUSet(ctrDir, &scratch); got != 1 {
		t.Fatalf("readCgroupCPUSet(explicit cpuset.cpus=0) = %d, want 1", got)
	}
	if got := srv.effectiveCPUs(ctrDir, podDir, &sr.Rec, &scratch); got != 1 {
		t.Fatalf("effectiveCPUs(explicit cpuset.cpus=0) = %d, want 1", got)
	}
}

func TestSwapMaxZeroOverridesPodLimit(t *testing.T) {
	tmp := t.TempDir()
	cgRoot := filepath.Join(tmp, "cgroup")
	procRoot := filepath.Join(tmp, "proc")

	podUID := "32345678-1234-1234-1234-123456789abc"
	podRel := "/kubepods.slice/kubepods-pod32345678_1234_1234_1234_123456789abc.slice"
	ctrZeroRel := podRel + "/cri-containerd-ctrZero.scope"
	ctrMaxRel := podRel + "/cri-containerd-ctrMax.scope"

	podDir := filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"))
	ctrZeroDir := filepath.Join(cgRoot, strings.TrimPrefix(ctrZeroRel, "/"))
	ctrMaxDir := filepath.Join(cgRoot, strings.TrimPrefix(ctrMaxRel, "/"))
	pidZeroDir := filepath.Join(procRoot, "4001")
	pidMaxDir := filepath.Join(procRoot, "4002")
	for _, d := range []string{podDir, ctrZeroDir, ctrMaxDir, pidZeroDir, pidMaxDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(procRoot, "meminfo"), []byte("MemTotal:       104857600 kB\nMemFree:         80000000 kB\nMemAvailable:    90000000 kB\nBuffers:                0 kB\nCached:                 0 kB\nShmem:                  0 kB\nSwapTotal:        4194304 kB\nSwapFree:         4194304 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidZeroDir, "cgroup"), []byte("0::"+ctrZeroRel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidMaxDir, "cgroup"), []byte("0::"+ctrMaxRel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	gi := int64(1024 * 1024 * 1024)
	for _, kv := range [][2]string{
		{filepath.Join(podDir, "memory.max"), fmt.Sprintf("%d\n", 8*gi)},
		{filepath.Join(podDir, "memory.current"), fmt.Sprintf("%d\n", 1*gi)},
		{filepath.Join(podDir, "memory.swap.max"), fmt.Sprintf("%d\n", 1*gi)},
		{filepath.Join(podDir, "memory.swap.current"), fmt.Sprintf("%d\n", 256*1024*1024)},
		{filepath.Join(ctrZeroDir, "memory.max"), fmt.Sprintf("%d\n", 4*gi)},
		{filepath.Join(ctrZeroDir, "memory.current"), fmt.Sprintf("%d\n", 512*1024*1024)},
		{filepath.Join(ctrZeroDir, "memory.swap.max"), "0\n"},
		{filepath.Join(ctrZeroDir, "memory.swap.current"), "0\n"},
		{filepath.Join(ctrMaxDir, "memory.max"), fmt.Sprintf("%d\n", 4*gi)},
		{filepath.Join(ctrMaxDir, "memory.current"), fmt.Sprintf("%d\n", 512*1024*1024)},
		{filepath.Join(ctrMaxDir, "memory.swap.max"), "max\n"},
		{filepath.Join(ctrMaxDir, "memory.swap.current"), fmt.Sprintf("%d\n", 256*1024*1024)},
	} {
		if err := os.WriteFile(kv[0], []byte(kv[1]), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	srv := newTestServer(t, tmp, cgRoot, procRoot, ViewScopePod,
		ContainerRecord{ContainerID: "ctrZero", PodUID: podUID, CPULimit: 2, Scope: ViewScopeContainer},
		ContainerRecord{ContainerID: "ctrMax", PodUID: podUID, CPULimit: 2, Scope: ViewScopeContainer},
	)

	var scratch [8192]byte
	memZero, errno := srv.renderNodeForPIDScratch(nodeMeminfo, 4001, &scratch)
	if errno != 0 {
		t.Fatalf("ctrZero meminfo errno = %d", errno)
	}
	if got := parseMeminfoKB(memZero, "SwapTotal"); got != 0 {
		t.Fatalf("ctrZero SwapTotal = %d, want 0 when container memory.swap.max=0", got)
	}
	if got := parseMeminfoKB(memZero, "SwapFree"); got != 0 {
		t.Fatalf("ctrZero SwapFree = %d, want 0", got)
	}

	swapsZero, errno := srv.renderNodeForPIDScratch(nodeSwaps, 4001, &scratch)
	if errno != 0 {
		t.Fatalf("ctrZero swaps errno = %d", errno)
	}
	if strings.Contains(string(swapsZero), "/dev/swap") {
		t.Fatalf("expected no /dev/swap when container memory.swap.max=0, got:\n%s", string(swapsZero))
	}

	// Container with memory.swap.max="max" inherits pod memory.swap.max=1Gi.
	memMax, errno := srv.renderNodeForPIDScratch(nodeMeminfo, 4002, &scratch)
	if errno != 0 || parseMeminfoKB(memMax, "SwapTotal") != 1048576 {
		t.Fatalf("ctrMax SwapTotal = %d errno=%d, want 1048576", parseMeminfoKB(memMax, "SwapTotal"), errno)
	}
	swapsMax, errno := srv.renderNodeForPIDScratch(nodeSwaps, 4002, &scratch)
	if errno != 0 || !strings.Contains(string(swapsMax), "/dev/swap\t\t\t\tpartition\t1048576\t\t262144\t\t-2\n") {
		t.Fatalf("ctrMax swaps mismatch errno=%d:\n%s", errno, string(swapsMax))
	}
}

func TestNestedDockerDynamicSysCPUOnline(t *testing.T) {
	tmp := t.TempDir()
	cgRoot := filepath.Join(tmp, "cgroup")
	procRoot := filepath.Join(tmp, "proc")
	podUID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	podRel := "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podaaaaaaaa_bbbb_cccc_dddd_eeeeeeeeeeee.slice"
	outerRel := podRel + "/cri-containerd-outerdevbox0001.scope"
	innerDefaultRel := podRel + "/docker/innerdefault0001"
	innerLimitedRel := podRel + "/docker/innerlimited0002"

	for _, rel := range []string{podRel, outerRel, innerDefaultRel, innerLimitedRel} {
		if err := os.MkdirAll(filepath.Join(cgRoot, strings.TrimPrefix(rel, "/")), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"), "cpu.max"), "400000 100000\n")
	mustWrite(filepath.Join(cgRoot, strings.TrimPrefix(outerRel, "/"), "cpu.max"), "400000 100000\n")
	mustWrite(filepath.Join(cgRoot, strings.TrimPrefix(innerDefaultRel, "/"), "cpu.max"), "400000 100000\n")
	mustWrite(filepath.Join(cgRoot, strings.TrimPrefix(innerLimitedRel, "/"), "cpu.max"), "200000 100000\n")
	mustWrite(filepath.Join(procRoot, "5001", "cgroup"), "0::"+outerRel+"\n")
	mustWrite(filepath.Join(procRoot, "5002", "cgroup"), "0::"+innerDefaultRel+"\n")
	mustWrite(filepath.Join(procRoot, "5003", "cgroup"), "0::"+innerLimitedRel+"\n")
	mustWrite(filepath.Join(procRoot, "5004", "cgroup"), "0::/system.slice/sshd.service\n")

	srv := newTestServer(t, tmp, cgRoot, procRoot, ViewScopeContainer, ContainerRecord{
		ContainerID: "outerdevbox0001",
		PodUID:      podUID,
		CPULimit:    4,
		CPURounding: CPURoundingCeil,
		Modules:     ModAll,
	})
	key, ok := ParseContainerKey(ContainerKey("outerdevbox0001"))
	if !ok {
		t.Fatal("ParseContainerKey failed")
	}
	sr, ok := srv.slab.LookupKey(key)
	if !ok {
		t.Fatal("LookupKey failed")
	}

	onlineID := encodeDyn(sr.Slot, sr.Gen, 0, tCPUOnline, 0)
	offlineID := encodeDyn(sr.Slot, sr.Gen, 0, tCPUOnline+3, 0)
	cpu1OnlineID := encodeDyn(sr.Slot, sr.Gen, 1, tCPUOnlineN, 0)
	cpu2OnlineID := encodeDyn(sr.Slot, sr.Gen, 2, tCPUOnlineN, 0)
	var scratch [8192]byte

	// Host caller fails closed with EACCES.
	if _, errno := srv.renderNodeForPIDScratch(onlineID, 5004, &scratch); errno != -int32(unix.EACCES) {
		t.Fatalf("host caller online errno = %d, want -EACCES", errno)
	}
	// Outer DevBox container sees all 4 CPUs online.
	if got, errno := srv.renderNodeForPIDScratch(onlineID, 5001, &scratch); errno != 0 || string(got) != "0-3\n" {
		t.Fatalf("outer online = (%q, %d), want (\"0-3\\n\", 0)", string(got), errno)
	}
	// Inner docker run without --cpus sees all 4 Pod CPUs online.
	if got, errno := srv.renderNodeForPIDScratch(onlineID, 5002, &scratch); errno != 0 || string(got) != "0-3\n" {
		t.Fatalf("inner default online = (%q, %d), want (\"0-3\\n\", 0)", string(got), errno)
	}
	if got, errno := srv.renderNodeForPIDScratch(offlineID, 5002, &scratch); errno != 0 || string(got) != "\n" {
		t.Fatalf("inner default offline = (%q, %d), want (\"\\n\", 0)", string(got), errno)
	}
	// Inner docker run --cpus 2 sees 0-1 online, 2-3 offline, cpu1/online=1, cpu2/online=0.
	if got, errno := srv.renderNodeForPIDScratch(onlineID, 5003, &scratch); errno != 0 || string(got) != "0-1\n" {
		t.Fatalf("inner limited online = (%q, %d), want (\"0-1\\n\", 0)", string(got), errno)
	}
	if got, errno := srv.renderNodeForPIDScratch(offlineID, 5003, &scratch); errno != 0 || string(got) != "2-3\n" {
		t.Fatalf("inner limited offline = (%q, %d), want (\"2-3\\n\", 0)", string(got), errno)
	}
	if got, errno := srv.renderNodeForPIDScratch(cpu1OnlineID, 5003, &scratch); errno != 0 || string(got) != "1\n" {
		t.Fatalf("inner limited cpu1/online = (%q, %d), want (\"1\\n\", 0)", string(got), errno)
	}
	if got, errno := srv.renderNodeForPIDScratch(cpu2OnlineID, 5003, &scratch); errno != 0 || string(got) != "0\n" {
		t.Fatalf("inner limited cpu2/online = (%q, %d), want (\"0\\n\", 0)", string(got), errno)
	}
}

func TestNestedDockerUptimeAndCPUOverrideClamp(t *testing.T) {
	tmp := t.TempDir()
	cgRoot := filepath.Join(tmp, "cgroup")
	procRoot := filepath.Join(tmp, "proc")
	podUID := "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
	podRel := "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podbbbbbbbb_cccc_dddd_eeee_ffffffffffff.slice"
	outerRel := podRel + "/cri-containerd-outerdevbox0099.scope"
	innerDefaultRel := podRel + "/docker/innerfresh0001"
	innerSmallRel := podRel + "/docker/innersmall0002"

	for _, rel := range []string{podRel, outerRel, innerDefaultRel, innerSmallRel} {
		if err := os.MkdirAll(filepath.Join(cgRoot, strings.TrimPrefix(rel, "/")), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(filepath.Join(procRoot, "cpuinfo"), "processor\t: 0\nBogoMIPS\t: 100.00\n\n")
	// Pod limit is 8 CPUs, while outer Pod record sets CPUOverride = 4 (smaller than Pod limit).
	mustWrite(filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"), "cpu.max"), "800000 100000\n")
	mustWrite(filepath.Join(cgRoot, strings.TrimPrefix(outerRel, "/"), "cpu.max"), "800000 100000\n")
	mustWrite(filepath.Join(cgRoot, strings.TrimPrefix(innerDefaultRel, "/"), "cpu.max"), "max 100000\n")
	mustWrite(filepath.Join(cgRoot, strings.TrimPrefix(innerSmallRel, "/"), "cpu.max"), "200000 100000\n")
	mustWrite(filepath.Join(procRoot, "6001", "cgroup"), "0::"+outerRel+"\n")
	mustWrite(filepath.Join(procRoot, "6002", "cgroup"), "0::"+innerDefaultRel+"\n")
	mustWrite(filepath.Join(procRoot, "6003", "cgroup"), "0::"+innerSmallRel+"\n")

	// Outer container started 10 hours ago; inner Docker container cgroup was just created.
	outerStart := time.Now().Add(-10 * time.Hour).UnixNano()
	srv := newTestServer(t, tmp, cgRoot, procRoot, ViewScopeContainer, ContainerRecord{
		ContainerID: "outerdevbox0099",
		PodUID:      podUID,
		StartTimeNS: outerStart,
		CPULimit:    8,
		CPUOverride: 4,
		CPURounding: CPURoundingCeil,
		Modules:     ModAll,
	})
	srv.hostCPUs = 16

	var scratch [8192]byte
	// Outer container uptime reflects outerStart (~36000s).
	upOuterRaw, errno := srv.renderNodeForPIDScratch(nodeUptime, 6001, &scratch)
	if errno != 0 {
		t.Fatalf("outer uptime errno = %d", errno)
	}
	upOuter, err := strconv.ParseFloat(strings.Fields(string(upOuterRaw))[0], 64)
	if err != nil || upOuter < 35000 {
		t.Fatalf("outer uptime = %v (%q), want >= 35000s", upOuter, string(upOuterRaw))
	}

	// Nested Docker container must derive uptime from its own cgroup Ctim (freshly created, < 60s),
	// NOT from the outer Pod's 10-hour-old StartTimeNS!
	upInnerRaw, errno := srv.renderNodeForPIDScratch(nodeUptime, 6002, &scratch)
	if errno != 0 {
		t.Fatalf("inner uptime errno = %d", errno)
	}
	upInner, err := strconv.ParseFloat(strings.Fields(string(upInnerRaw))[0], 64)
	if err != nil || upInner >= 60 {
		t.Fatalf("inner uptime leaked outer Pod start time: got %.2fs (%q), want < 60s", upInner, string(upInnerRaw))
	}

	// Inner container without --cpus must clamp /proc/cpuinfo to <= rec.VirtualCPUs() (4),
	// never exposing 8 processors when shared sys-cpu only renders cpu0..cpu3.
	cpuInnerDefault, errno := srv.renderNodeForPIDScratch(nodeCPUInfo, 6002, &scratch)
	if errno != 0 || strings.Count(string(cpuInnerDefault), "processor\t:") != 4 {
		t.Fatalf("inner default cpuinfo expected 4 clamped CPUs, errno=%d:\n%s", errno, string(cpuInnerDefault))
	}
	// Inner container with --cpus 2 (< 4) still sees 2 processors.
	cpuInnerSmall, errno := srv.renderNodeForPIDScratch(nodeCPUInfo, 6003, &scratch)
	if errno != 0 || strings.Count(string(cpuInnerSmall), "processor\t:") != 2 {
		t.Fatalf("inner --cpus 2 cpuinfo expected 2 CPUs, errno=%d:\n%s", errno, string(cpuInnerSmall))
	}
}

// newTestServer builds a Server backed by a fresh slab holding recs.
func newTestServer(t testing.TB, tmp, cgRoot, procRoot string, scope ViewScope, recs ...ContainerRecord) *Server {
	t.Helper()
	slabPath := filepath.Join(tmp, SlabFileName)
	w, err := OpenSlabWriter(slabPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for i := range recs {
		if _, err := w.Upsert(&recs[i]); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	srv := NewServer(ServerConfig{
		CgroupRoot: cgRoot,
		ProcRoot:   procRoot,
		SysRoot:    filepath.Join(tmp, "sys"),
		SlabPath:   slabPath,
		Version:    "test",
		Options:    FuseOptions{Workers: 2, DefaultScope: scope, DisableLoadAvg: true},
	})
	t.Cleanup(func() {
		srv.slab.Close()
		srv.dirfds.closeAll()
	})
	return srv
}

func (s *Server) renderNodeForPIDScratch(nodeID uint64, pid uint32, scratch *[8192]byte) ([]byte, int32) {
	id := s.resolveCaller(pid, scratch)
	if isRootFile(nodeID) && id.ctrCg == "" {
		return nil, -int32(unix.EACCES)
	}
	return s.renderNode(nodeID, &id, pid, scratch)
}
