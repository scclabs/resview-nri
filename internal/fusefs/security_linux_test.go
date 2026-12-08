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
