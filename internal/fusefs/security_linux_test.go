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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestSecurityFuseFailClosedAndHandleCaps(t *testing.T) {
	dir := t.TempDir()
	srv := newTestServer(t, dir, filepath.Join(dir, "cgroup"), filepath.Join(dir, "proc"), ViewScopeContainer)

	// PID 0 and nonexistent PID must fail closed with EACCES, never host /proc/*.
	for _, node := range []uint64{nodeMeminfo, nodeCPUInfo, nodeStat, nodeUptime, nodeDiskstats} {
		if data, errno := srv.renderNodeForPID(node, 0); errno != -int32(unix.EACCES) || data != nil {
			t.Fatalf("node=%d pid=0 got (%d, %v), want (-EACCES, nil)", node, errno, data)
		}
		if data, errno := srv.renderNodeForPID(node, 999999999); errno != -int32(unix.EACCES) || data != nil {
			t.Fatalf("node=%d nonexistent pid got (%d, %v), want (-EACCES, nil)", node, errno, data)
		}
	}

	// Host processes and non-Kubernetes containers (no Pod UID in the cgroup
	// path) must fail closed even though their cgroup exists.
	for pid, rel := range map[string]string{
		"2001": "/system.slice/run-u42.service",
		"2002": "/user.slice/user-0.slice/session-1.scope",
		"2003": "/system.slice/docker-0123456789abcdef.scope",
	} {
		if err := os.MkdirAll(filepath.Join(dir, "cgroup", rel), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "proc", pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "proc", pid, "cgroup"), []byte("0::"+rel+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		n, _ := strconv.ParseUint(pid, 10, 32)
		if data, errno := srv.renderNodeForPID(nodeMeminfo, uint32(n)); errno != -int32(unix.EACCES) || data != nil {
			t.Fatalf("non-pod cgroup %s got (%d, %q), want -EACCES", rel, errno, data)
		}
	}

	// Per-cgroup open handle quota prevents FD exhaustion by one container.
	ctrRel := "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-quota.scope"
	if err := os.MkdirAll(filepath.Join(dir, "cgroup", ctrRel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "proc", "1234"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proc", "1234", "cgroup"), []byte("0::"+ctrRel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = unix.Close(sv[0])
		_ = unix.Close(sv[1])
	}()
	srv.fuseFD = sv[0]

	buf := make([]byte, 128)
	var outHdr fuseOutHeader
	var scratch [8192]byte
	for i := 0; i < maxHandlesPerCgroup; i++ {
		srv.handleOpen(fuseInHeader{Unique: uint64(i + 1), NodeID: nodeMeminfo, Pid: 1234}, &scratch)
		if _, err := unix.Read(sv[1], buf); err != nil {
			t.Fatalf("read reply %d: %v", i, err)
		}
	}
	if got := srv.openHandles(); got != maxHandlesPerCgroup {
		t.Fatalf("open handles = %d, want %d", got, maxHandlesPerCgroup)
	}
	// Next open from the same cgroup must return -EMFILE.
	srv.handleOpen(fuseInHeader{Unique: 9999, NodeID: nodeMeminfo, Pid: 1234}, &scratch)
	n, err := unix.Read(sv[1], buf)
	if err != nil || n < int(unsafe.Sizeof(outHdr)) {
		t.Fatalf("read EMFILE reply: n=%d err=%v", n, err)
	}
	outHdr = *(*fuseOutHeader)(unsafe.Pointer(&buf[0]))
	if outHdr.Unique != 9999 || outHdr.Error != -int32(unix.EMFILE) {
		t.Fatalf("expected -EMFILE on handle cap breach, got unique=%d err=%d", outHdr.Unique, outHdr.Error)
	}
}

func TestSecurityPerPodHandleAndByteCaps(t *testing.T) {
	dir := t.TempDir()
	srv := newTestServer(t, dir, filepath.Join(dir, "cgroup"), filepath.Join(dir, "proc"), ViewScopeContainer)
	podKey := "12345678-1234-1234-1234-123456789abc"

	// Nested containers under the same Pod share maxHandlesPerPod (1024),
	// even though each individual cgroup stays within maxHandlesPerCgroup (512).
	for c := range 2 {
		cg := "/kubepods/pod" + podKey + "/ctr-" + strconv.Itoa(c)
		for range maxHandlesPerCgroup {
			if !srv.acquireQuota(cg, podKey) {
				t.Fatalf("unexpected quota rejection for ctr=%d", c)
			}
		}
	}
	if srv.acquireQuota("/kubepods/pod"+podKey+"/ctr-2", podKey) {
		t.Fatal("third nested container in same pod exceeded maxHandlesPerPod without rejection")
	}
	// Another pod is unaffected.
	if !srv.acquireQuota("/kubepods/pod-other/ctr-0", "other-pod-uid") {
		t.Fatal("independent pod was blocked by sibling pod's handle cap")
	}

	// Per-Pod pinned data byte cap enforces maxBytesPerPod and releases cleanly.
	if !srv.adjustPodBytes(podKey, maxBytesPerPod) {
		t.Fatal("expected exact maxBytesPerPod allocation to succeed")
	}
	if srv.adjustPodBytes(podKey, 1) {
		t.Fatal("expected allocation exceeding maxBytesPerPod to fail")
	}
	srv.releaseQuota("/kubepods/pod"+podKey+"/ctr-0", podKey, maxBytesPerPod)
	if !srv.adjustPodBytes(podKey, 4096) {
		t.Fatal("expected byte quota to be reclaimed after releaseQuota")
	}
}

func TestSecurityDispatchSafePanicRecovery(t *testing.T) {
	dir := t.TempDir()
	srv := newTestServer(t, dir, filepath.Join(dir, "cgroup"), filepath.Join(dir, "proc"), ViewScopeContainer)
	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = unix.Close(sv[0])
		_ = unix.Close(sv[1])
	}()
	srv.fuseFD = sv[0]
	// Force a nil-pointer panic inside dispatch (handleLookup on nodeCtrRoot
	// dereferences s.slab for a valid c-<16hex> container key), and restore
	// srv.slab before t.Cleanup runs.
	savedSlab := srv.slab
	srv.slab = nil
	defer func() { srv.slab = savedSlab }()

	const key = "c-0123456789abcdef\x00"
	hdr := fuseInHeader{
		Len:    uint32(unsafe.Sizeof(fuseInHeader{})) + uint32(len(key)),
		Opcode: fuseOpLookup,
		Unique: 777,
		NodeID: nodeCtrRoot,
	}
	pkt := make([]byte, unsafe.Sizeof(hdr)+uintptr(len(key)))
	copy(pkt, unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), unsafe.Sizeof(hdr)))
	copy(pkt[unsafe.Sizeof(hdr):], key)

	var scratch [8192]byte
	srv.dispatchSafe(pkt, &scratch)

	if srv.panicRecovered.Load() != 1 {
		t.Fatalf("panicRecovered = %d, want 1", srv.panicRecovered.Load())
	}
	buf := make([]byte, 64)
	n, err := unix.Read(sv[1], buf)
	if err != nil || n < int(unsafe.Sizeof(fuseOutHeader{})) {
		t.Fatalf("read EIO reply: n=%d err=%v", n, err)
	}
	out := *(*fuseOutHeader)(unsafe.Pointer(&buf[0]))
	if out.Unique != 777 || out.Error != -int32(unix.EIO) {
		t.Fatalf("expected -EIO reply on panic recovery, got unique=%d err=%d", out.Unique, out.Error)
	}
}

func TestSecurityHolderFDEscrow(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), holderSockName)
	ln, err := listenHandoff(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- serveHolderLoop(ln, sockPath)
	}()

	if !PingHolder(sockPath) {
		t.Fatal("PingHolder returned false")
	}
	if HolderHasFD(sockPath) {
		t.Fatal("HolderHasFD returned true before STORE")
	}
	if _, err := RequestFDFromHolder(sockPath); err == nil {
		t.Fatal("expected error when no FD stored yet")
	}

	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pipeFDs[1]) }()

	if err := StoreFDInHolder(sockPath, pipeFDs[0]); err != nil {
		t.Fatalf("StoreFDInHolder: %v", err)
	}
	if !HolderHasFD(sockPath) {
		t.Fatal("HolderHasFD returned false after STORE")
	}
	// Simulate --serve-fuse crashing and closing its own FD.
	_ = unix.Close(pipeFDs[0])

	// Reclaim the escrowed FD from the holder and verify it still receives bytes.
	reclaimed, err := RequestFDFromHolder(sockPath)
	if err != nil {
		t.Fatalf("RequestFDFromHolder: %v", err)
	}
	defer func() { _ = unix.Close(reclaimed) }()

	if _, err := unix.Write(pipeFDs[1], []byte("alive")); err != nil {
		t.Fatalf("write to pipe after server close: %v", err)
	}
	buf := make([]byte, 16)
	n, err := unix.Read(reclaimed, buf)
	if err != nil || string(buf[:n]) != "alive" {
		t.Fatalf("read from reclaimed fd = (%q, %v), want (\"alive\", nil)", string(buf[:n]), err)
	}

	// Closing the write peer induces POLLHUP; validateFuseFD and HAS_FD/GET must reject it.
	_ = unix.Close(pipeFDs[1])
	if HolderHasFD(sockPath) {
		t.Fatal("HolderHasFD returned true for POLLHUP fd")
	}
	if _, err := RequestFDFromHolder(sockPath); err == nil {
		t.Fatal("RequestFDFromHolder succeeded for POLLHUP fd")
	}

	if err := ClearFDInHolder(sockPath); err != nil {
		t.Fatalf("ClearFDInHolder: %v", err)
	}
	if _, err := RequestFDFromHolder(sockPath); err == nil {
		t.Fatal("expected error after ClearFDInHolder")
	}
	if err := ShutdownHolder(sockPath); err != nil {
		t.Fatalf("ShutdownHolder: %v", err)
	}
	_ = ln.Close()
	if err := <-done; err != nil {
		t.Fatalf("serveHolderLoop: %v", err)
	}

	// Verify dedicated cgroup memory limits for resview-fused (256 MiB) and
	// resview-fuse-holder (32 MiB).
	fakeCg := t.TempDir()
	moveToHostCgroup(fakeCg, "resview-fused")
	moveToHostCgroupWithLimit(fakeCg, holderCgroupName, defaultHolderCgroupMemLowBytes, defaultHolderCgroupMemMaxBytes)
	fusedMax, err := os.ReadFile(filepath.Join(fakeCg, "resview-fused", "memory.max"))
	if err != nil || strings.TrimSpace(string(fusedMax)) != strconv.FormatInt(256*1024*1024, 10) {
		t.Fatalf("resview-fused memory.max = %q err=%v, want 268435456", string(fusedMax), err)
	}
	holderMax, err := os.ReadFile(filepath.Join(fakeCg, "resview-fuse-holder", "memory.max"))
	if err != nil || strings.TrimSpace(string(holderMax)) != strconv.FormatInt(32*1024*1024, 10) {
		t.Fatalf("resview-fuse-holder memory.max = %q err=%v, want 33554432", string(holderMax), err)
	}
}

func TestSecurityLoadavgNSpidTranslation(t *testing.T) {
	dir := t.TempDir()
	procRoot := filepath.Join(dir, "proc")
	cgRoot := filepath.Join(dir, "cgroup")
	ctrRel := "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-nspid.scope"
	if err := os.MkdirAll(filepath.Join(cgRoot, ctrRel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgRoot, ctrRel, "pids.current"), []byte("3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Host PID 41234 has container-local NSpid 17.
	if err := os.MkdirAll(filepath.Join(procRoot, "41234"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "41234", "cgroup"), []byte("0::"+ctrRel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "41234", "status"), []byte("Name:\tapp\nNSpid:\t41234\t17\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Host PID 41235 has no inner NSpid (host PID ns) -> must fall back to 1.
	if err := os.MkdirAll(filepath.Join(procRoot, "41235"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "41235", "cgroup"), []byte("0::"+ctrRel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "41235", "status"), []byte("Name:\thost\nNSpid:\t41235\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t, dir, cgRoot, procRoot, ViewScopeContainer)
	srv.loadTracker = nil

	out, errno := srv.renderNodeForPID(nodeLoadavg, 41234)
	if errno != 0 {
		t.Fatalf("nodeLoadavg errno = %d", errno)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 5 || fields[4] != "17" {
		t.Fatalf("loadavg = %q, want last_pid=17 (never host pid 41234)", string(out))
	}

	outFallback, errno := srv.renderNodeForPID(nodeLoadavg, 41235)
	if errno != 0 {
		t.Fatalf("nodeLoadavg fallback errno = %d", errno)
	}
	fields = strings.Fields(string(outFallback))
	if len(fields) != 5 || fields[4] != "1" {
		t.Fatalf("loadavg fallback = %q, want last_pid=1", string(outFallback))
	}
}

func TestHolderFDStatusDetectsLegacyHolder(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "legacy-holder.sock")
	ln, err := listenHandoff(sockPath)
	if err != nil {
		t.Fatalf("listenHandoff: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			buf := make([]byte, 32)
			n, _ := c.Read(buf)
			if strings.TrimSpace(string(buf[:n])) == "PING" {
				_, _ = c.Write([]byte("PONG\n"))
			}
			// Simulate pre-v0.3.1 holder closing connection on unknown HAS_FD.
			_ = c.Close()
		}
	}()

	if !PingHolder(sockPath) {
		t.Fatal("PingHolder returned false for legacy holder")
	}
	hasFD, supported, peerPID := HolderFDStatus(sockPath)
	if hasFD || supported || peerPID != os.Getpid() {
		t.Fatalf("HolderFDStatus(legacy) = (hasFD=%v, supported=%v, peerPID=%d), want (false, false, %d)",
			hasFD, supported, peerPID, os.Getpid())
	}
}
