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
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestSecurityFuseFailClosedAndHandleCaps(t *testing.T) {
	dir := t.TempDir()
	srv := &Server{
		StateDir:     dir,
		CgroupRoot:   filepath.Join(dir, "cgroup"),
		store:        NewStateStore(dir),
		handles:      make(map[uint64]*openHandle),
		pidHandles:   make(map[uint32]int),
		cpuInfoByNum: make(map[int][]byte),
		fuseFD:       -1,
	}

	// PID 0 and nonexistent PID must fail closed with EACCES, never host /proc/*.
	for _, node := range []uint64{nodeMeminfo, nodeCPUInfo, nodeStat, nodeUptime, nodeDiskstats} {
		if data, errno := srv.renderNodeForPID(node, 0); errno != -int32(unix.EACCES) || data != nil {
			t.Fatalf("node=%d pid=0 got (%d, %v), want (-EACCES, nil)", node, errno, data)
		}
		if data, errno := srv.renderNodeForPID(node, 999999999); errno != -int32(unix.EACCES) || data != nil {
			t.Fatalf("node=%d nonexistent pid got (%d, %v), want (-EACCES, nil)", node, errno, data)
		}
	}

	// Open handle cap per PID prevents FD exhaustion OOM.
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
	for i := 0; i < maxHandlesPerPID; i++ {
		srv.handleOpen(fuseInHeader{Unique: uint64(i + 1), NodeID: nodeMeminfo, Pid: 1234})
		if _, err := unix.Read(sv[1], buf); err != nil {
			t.Fatalf("read reply %d: %v", i, err)
		}
	}
	if got := srv.pidHandles[1234]; got != maxHandlesPerPID {
		t.Fatalf("pidHandles[1234] = %d, want %d", got, maxHandlesPerPID)
	}
	// Next open for same PID must return -EMFILE.
	srv.handleOpen(fuseInHeader{Unique: 9999, NodeID: nodeMeminfo, Pid: 1234})
	n, err := unix.Read(sv[1], buf)
	if err != nil || n < int(unsafe.Sizeof(outHdr)) {
		t.Fatalf("read EMFILE reply: n=%d err=%v", n, err)
	}
	outHdr = *(*fuseOutHeader)(unsafe.Pointer(&buf[0]))
	if outHdr.Unique != 9999 || outHdr.Error != -int32(unix.EMFILE) {
		t.Fatalf("expected -EMFILE on handle cap breach, got unique=%d err=%d", outHdr.Unique, outHdr.Error)
	}
}
