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
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux FUSE v7 wire protocol constants (kernel <linux/fuse.h>).
const (
	fuseKernelVersion      = 7
	fuseKernelMinorVersion = 23

	fuseOpLookup      = 1
	fuseOpForget      = 2
	fuseOpGetattr     = 3
	fuseOpOpen        = 14
	fuseOpRead        = 15
	fuseOpStatfs      = 17
	fuseOpRelease     = 18
	fuseOpFlush       = 25
	fuseOpInit        = 26
	fuseOpOpendir     = 27
	fuseOpReaddir     = 28
	fuseOpReleasedir  = 29
	fuseOpAccess      = 34
	fuseOpDestroy     = 38
	fuseOpBatchForget = 42
	fuseOpReaddirplus = 44
	fuseOpLseek       = 46

	fuseOpenDirectIO = 1 << 0

	nodeRoot          uint64 = 1
	nodeMeminfo       uint64 = 2
	nodeCPUInfo       uint64 = 3
	nodeStat          uint64 = 4
	nodeUptime        uint64 = 5
	nodeDiskstats     uint64 = 6
	nodeBlockStatBase uint64 = 100 // 100..125 -> blockstat-vda .. blockstat-vdz
	maxVirtualDisks          = 26
)

type virtualFile struct {
	nodeID uint64
	name   string
}

var virtualFiles = func() []virtualFile {
	files := []virtualFile{
		{nodeID: nodeMeminfo, name: "meminfo"},
		{nodeID: nodeCPUInfo, name: "cpuinfo"},
		{nodeID: nodeStat, name: "stat"},
		{nodeID: nodeUptime, name: "uptime"},
		{nodeID: nodeDiskstats, name: "diskstats"},
	}
	for i := range maxVirtualDisks {
		files = append(files, virtualFile{
			nodeID: nodeBlockStatBase + uint64(i),
			name:   fmt.Sprintf("blockstat-vd%c", 'a'+i),
		})
	}
	return files
}()

type fuseInHeader struct {
	Len     uint32
	Opcode  uint32
	Unique  uint64
	NodeID  uint64
	Uid     uint32
	Gid     uint32
	Pid     uint32
	Padding uint32
}

type fuseOutHeader struct {
	Len    uint32
	Error  int32
	Unique uint64
}

type fuseInitIn struct {
	Major        uint32
	Minor        uint32
	MaxReadahead uint32
	Flags        uint32
}

type fuseInitOut struct {
	Major               uint32
	Minor               uint32
	MaxReadahead        uint32
	Flags               uint32
	MaxBackground       uint16
	CongestionThreshold uint16
	MaxWrite            uint32
	TimeGran            uint32
	MaxPages            uint16
	MapAlignment        uint16
	Unused              [8]uint32
}

type fuseAttr struct {
	Ino       uint64
	Size      uint64
	Blocks    uint64
	Atime     uint64
	Mtime     uint64
	Ctime     uint64
	Atimensec uint32
	Mtimensec uint32
	Ctimensec uint32
	Mode      uint32
	Nlink     uint32
	Uid       uint32
	Gid       uint32
	Rdev      uint32
	Blksize   uint32
	Flags     uint32
}

type fuseAttrOut struct {
	AttrValid     uint64
	AttrValidNsec uint32
	Dummy         uint32
	Attr          fuseAttr
}

type fuseEntryOut struct {
	NodeID         uint64
	Generation     uint64
	EntryValid     uint64
	AttrValid      uint64
	EntryValidNsec uint32
	AttrValidNsec  uint32
	Attr           fuseAttr
}

type fuseOpenOut struct {
	Fh        uint64
	OpenFlags uint32
	Padding   uint32
}

type fuseReadIn struct {
	Fh        uint64
	Offset    uint64
	Size      uint32
	ReadFlags uint32
	LockOwner uint64
	Flags     uint32
	Padding   uint32
}

type fuseReleaseIn struct {
	Fh           uint64
	Flags        uint32
	ReleaseFlags uint32
	LockOwner    uint64
}

type fuseStatfsOut struct {
	Blocks  uint64
	Bfree   uint64
	Bavail  uint64
	Files   uint64
	Ffree   uint64
	Bsize   uint32
	Namelen uint32
	Frsize  uint32
	Padding uint32
	Spare   [6]uint32
}

type openHandle struct {
	nodeID uint64
	data   []byte
}

// Server serves the read-only 5-file /proc virtualization FUSE mount and
// supports zero-downtime SCM_RIGHTS /dev/fuse handoff across DaemonSet upgrades.
type Server struct {
	MountPoint  string
	StateDir    string
	HandoffSock string
	CgroupRoot  string
	Version     string
	Logf        func(string, ...any)

	store *StateStore

	fuseFD    int
	stopPipeR int
	stopPipeW int
	loopDone  chan struct{}
	stopOnce  sync.Once

	fhSeq   atomic.Uint64
	mu      sync.Mutex
	handles map[uint64]*openHandle
}

// EnsureFuseDaemon makes sure a host-detached --serve-fuse process is serving
// <runtimeRoot>/fuse at version. If an older version is running, it triggers
// a live SCM_RIGHTS /dev/fuse takeover so existing containers never see ENOTCONN.
func EnsureFuseDaemon(selfBin, runtimeRoot, version string, logf func(string, ...any)) error {
	fuseDir := filepath.Join(runtimeRoot, "fuse")
	handoffSock := filepath.Join(runtimeRoot, "handoff.sock")

	runningVer, alive := pingHandoff(handoffSock)
	if alive && runningVer == version {
		if _, err := os.Stat(filepath.Join(fuseDir, "meminfo")); err == nil {
			logf("Detached FUSE server already healthy mount=%s version=%s", fuseDir, runningVer)
			return nil
		}
	}

	takeover := alive && runningVer != version
	if takeover {
		logf("Upgrading detached FUSE server via live fd takeover from=%s to=%s", runningVer, version)
	} else {
		logf("Spawning detached FUSE server mount=%s version=%s", fuseDir, version)
	}

	logPath := filepath.Join(runtimeRoot, "fused.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open fused log %s: %w", logPath, err)
	}
	defer func() { _ = logFile.Close() }()

	args := []string{
		"--serve-fuse",
		"--runtime-root=" + runtimeRoot,
	}
	if takeover {
		args = append(args, "--takeover")
	}
	cmd := exec.Command(selfBin, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start --serve-fuse: %w", err)
	}
	_ = cmd.Process.Release()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if ver, ok := pingHandoff(handoffSock); ok && ver == version {
			if _, statErr := os.Stat(filepath.Join(fuseDir, "meminfo")); statErr == nil {
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for detached FUSE server at %s (check %s)", fuseDir, logPath)
}

func pingHandoff(sockPath string) (string, bool) {
	conn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		return "", false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("PING\n")); err != nil {
		return "", false
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "", false
	}
	line := strings.TrimSpace(string(buf[:n]))
	if ver, ok := strings.CutPrefix(line, "PONG "); ok {
		return strings.TrimSpace(ver), true
	}
	return "", false
}

// RunDetachedFuse runs inside the detached --serve-fuse process: enters host
// /proc/1/ns/mnt and /proc/1/ns/cgroup, moves itself into a host-level cgroup
// outside the DaemonSet Pod so kubelet never kills it on rollout, mounts or
// takes over /dev/fuse, and serves requests until handed off.
func RunDetachedFuse(runtimeRoot, version string, takeover bool, logf func(string, ...any)) error {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return fmt.Errorf("unshare CLONE_FS: %w", err)
	}
	// Detach from DaemonSet Pod cgroup into a root-level host slice so pod
	// termination never sends SIGKILL to the active FUSE server.
	moveToHostCgroup("/sys/fs/cgroup", "resview-fused")

	if err := setnsByPath("/proc/1/ns/cgroup", unix.CLONE_NEWCGROUP); err != nil {
		logf("warning: setns host cgroupns failed: %v", err)
	}
	if err := setnsByPath("/proc/1/ns/mnt", unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("setns host mntns: %w", err)
	}
	// Ensure runtimeRoot is a shared mount in host mntns so mounts underneath
	// propagate cleanly to containerd/runc and DaemonSet probes.
	if err := EnsureSharedDir(runtimeRoot); err != nil {
		return err
	}

	fuseDir := filepath.Join(runtimeRoot, "fuse")
	stateDir := filepath.Join(runtimeRoot, "state")
	handoffSock := filepath.Join(runtimeRoot, "handoff.sock")
	if err := os.MkdirAll(fuseDir, 0o755); err != nil {
		return fmt.Errorf("mkdir fuse dir %s: %w", fuseDir, err)
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("mkdir state dir %s: %w", stateDir, err)
	}

	srv := &Server{
		MountPoint:  fuseDir,
		StateDir:    stateDir,
		HandoffSock: handoffSock,
		CgroupRoot:  "/sys/fs/cgroup",
		Version:     version,
		Logf:        logf,
		store:       NewStateStore(stateDir),
		fuseFD:      -1,
		stopPipeR:   -1,
		stopPipeW:   -1,
		loopDone:    make(chan struct{}),
		handles:     make(map[uint64]*openHandle),
	}

	var (
		fd  int
		err error
	)
	if takeover {
		fd, err = requestFDFromOldServer(handoffSock)
		if err != nil {
			logf("Takeover failed (%v); falling back to fresh FUSE mount", err)
			takeover = false
		}
	}
	if !takeover {
		// Clear any dead FUSE mount left by an unclean host crash before remounting.
		_ = unix.Unmount(fuseDir, unix.MNT_DETACH)
		fd, err = mountFreshFuse(fuseDir)
		if err != nil {
			return err
		}
	}
	srv.fuseFD = fd

	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return fmt.Errorf("create wakeup pipe: %w", err)
	}
	srv.stopPipeR = pipeFDs[0]
	srv.stopPipeW = pipeFDs[1]

	// Start FUSE request loop before opening handoff socket so takeover callers
	// can verify meminfo immediately.
	go srv.serveLoop()

	ln, err := listenHandoff(handoffSock)
	if err != nil {
		srv.stopLoop()
		return err
	}
	defer func() { _ = ln.Close() }()

	logf("FUSE server ready mount=%s version=%s takeover=%v pid=%d", fuseDir, version, takeover, os.Getpid())

	// Accept PING and TAKEOVER commands on handoff.sock until handed off.
	for {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			if errors.Is(acceptErr, net.ErrClosed) {
				return nil
			}
			continue
		}
		if srv.handleHandoffConn(conn) {
			// Handed off to newer binary; exit without unmounting fuseDir!
			logf("FUSE fd handed off cleanly; exiting old server pid=%d", os.Getpid())
			return nil
		}
	}
}

func mountFreshFuse(mountPoint string) (int, error) {
	fd, err := unix.Open("/dev/fuse", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open /dev/fuse: %w", err)
	}
	opts := fmt.Sprintf("fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other,default_permissions", fd)
	flags := uintptr(unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	if err := unix.Mount("resview-nri", mountPoint, "fuse.resview", flags, opts); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("mount fuse at %s: %w", mountPoint, err)
	}
	_ = unix.Mount("", mountPoint, "", unix.MS_SHARED, "")
	return fd, nil
}

func listenHandoff(sockPath string) (*net.UnixListener, error) {
	_ = os.Remove(sockPath)
	addr := &net.UnixAddr{Name: sockPath, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", sockPath, err)
	}
	// Prevent an exiting old server's ln.Close() from unlinking the new
	// server's freshly bound handoff.sock after a live fd takeover.
	ln.SetUnlinkOnClose(false)
	_ = os.Chmod(sockPath, 0o600)
	return ln, nil
}

func requestFDFromOldServer(sockPath string) (int, error) {
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return -1, err
	}
	defer func() { _ = conn.Close() }()
	uconn, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, errors.New("not a unix connection")
	}
	_ = uconn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := uconn.Write([]byte("TAKEOVER\n")); err != nil {
		return -1, err
	}
	buf := make([]byte, 32)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := uconn.ReadMsgUnix(buf, oob)
	if err != nil {
		return -1, fmt.Errorf("recvmsg fuse fd: %w", err)
	}
	if n == 0 || !strings.HasPrefix(string(buf[:n]), "OK") {
		return -1, fmt.Errorf("unexpected handoff reply %q", string(buf[:n]))
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, fmt.Errorf("parse scm: %w", err)
	}
	for _, m := range msgs {
		fds, err := unix.ParseUnixRights(&m)
		if err == nil && len(fds) > 0 {
			unix.CloseOnExec(fds[0])
			_, _ = uconn.Write([]byte("ACK\n"))
			return fds[0], nil
		}
	}
	return -1, errors.New("no fuse fd received in SCM_RIGHTS")
}

func (s *Server) handleHandoffConn(conn net.Conn) bool {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return false
	}
	cmd := strings.TrimSpace(string(buf[:n]))
	switch cmd {
	case "PING":
		_, _ = fmt.Fprintf(conn, "PONG %s\n", s.Version)
		return false
	case "TAKEOVER":
		uconn, ok := conn.(*net.UnixConn)
		if !ok {
			return false
		}
		// Pause our poll/read loop cleanly BEFORE sending fuseFD so no request
		// is ever raced between old and new processes.
		s.stopLoop()
		rights := unix.UnixRights(s.fuseFD)
		if _, _, err := uconn.WriteMsgUnix([]byte("OK\n"), rights, nil); err != nil {
			s.Logf("failed to send fuse fd during takeover: %v", err)
			return false
		}
		ack := make([]byte, 16)
		_, _ = uconn.Read(ack)
		return true
	default:
		return false
	}
}

func (s *Server) stopLoop() {
	s.stopOnce.Do(func() {
		if s.stopPipeW >= 0 {
			_ = unix.Close(s.stopPipeW)
			s.stopPipeW = -1
		}
	})
	<-s.loopDone
}

func (s *Server) serveLoop() {
	defer close(s.loopDone)
	// FUSE buffer: header + 128 KiB payload is ample for read-only proc files.
	buf := make([]byte, 131072+4096)
	pfds := []unix.PollFd{
		{Fd: int32(s.fuseFD), Events: unix.POLLIN},
		{Fd: int32(s.stopPipeR), Events: unix.POLLIN},
	}
	for {
		n, err := unix.Poll(pfds, -1)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			s.Logf("fuse poll error: %v", err)
			return
		}
		if n == 0 {
			continue
		}
		if pfds[1].Revents != 0 {
			return
		}
		if pfds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			s.Logf("fuse fd closed/errored revents=0x%x", pfds[0].Revents)
			return
		}
		if pfds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		rn, rerr := unix.Read(s.fuseFD, buf)
		if rerr != nil {
			if errors.Is(rerr, unix.EINTR) || errors.Is(rerr, unix.ENOENT) || errors.Is(rerr, unix.EAGAIN) {
				continue
			}
			if errors.Is(rerr, unix.ENODEV) {
				return
			}
			s.Logf("fuse read error: %v", rerr)
			continue
		}
		if rn < int(unsafe.Sizeof(fuseInHeader{})) {
			continue
		}
		s.dispatch(buf[:rn])
	}
}

func (s *Server) dispatch(pkt []byte) {
	hdr := *(*fuseInHeader)(unsafe.Pointer(&pkt[0]))
	body := pkt[unsafe.Sizeof(fuseInHeader{}):]

	switch hdr.Opcode {
	case fuseOpInit:
		s.handleInit(hdr, body)
	case fuseOpLookup:
		s.handleLookup(hdr, body)
	case fuseOpGetattr:
		s.handleGetattr(hdr)
	case fuseOpOpendir:
		s.replyStruct(hdr.Unique, fuseOpenOut{Fh: 0})
	case fuseOpReaddir:
		s.handleReaddir(hdr, body)
	case fuseOpReleasedir, fuseOpFlush, fuseOpAccess, fuseOpDestroy:
		s.replyStatus(hdr.Unique, 0)
	case fuseOpOpen:
		fh := s.fhSeq.Add(1)
		s.mu.Lock()
		s.handles[fh] = &openHandle{nodeID: hdr.NodeID}
		s.mu.Unlock()
		s.replyStruct(hdr.Unique, fuseOpenOut{Fh: fh, OpenFlags: fuseOpenDirectIO})
	case fuseOpRead:
		s.handleRead(hdr, body)
	case fuseOpRelease:
		if len(body) >= int(unsafe.Sizeof(fuseReleaseIn{})) {
			in := *(*fuseReleaseIn)(unsafe.Pointer(&body[0]))
			s.mu.Lock()
			delete(s.handles, in.Fh)
			s.mu.Unlock()
		}
		s.replyStatus(hdr.Unique, 0)
	case fuseOpStatfs:
		s.replyStruct(hdr.Unique, fuseStatfsOut{
			Bsize:   4096,
			Frsize:  4096,
			Namelen: 255,
		})
	case fuseOpForget, fuseOpBatchForget:
		// Forget opcodes take no reply.
	case fuseOpReaddirplus, fuseOpLseek:
		s.replyStatus(hdr.Unique, -int32(unix.ENOSYS))
	default:
		s.replyStatus(hdr.Unique, -int32(unix.ENOSYS))
	}
}

func (s *Server) handleInit(hdr fuseInHeader, body []byte) {
	minor := uint32(fuseKernelMinorVersion)
	maxReadahead := uint32(131072)
	if len(body) >= int(unsafe.Sizeof(fuseInitIn{})) {
		in := *(*fuseInitIn)(unsafe.Pointer(&body[0]))
		if in.Minor < minor {
			minor = in.Minor
		}
		if in.MaxReadahead < maxReadahead {
			maxReadahead = in.MaxReadahead
		}
	}
	out := fuseInitOut{
		Major:               fuseKernelVersion,
		Minor:               minor,
		MaxReadahead:        maxReadahead,
		Flags:               0,
		MaxBackground:       64,
		CongestionThreshold: 48,
		MaxWrite:            131072,
		TimeGran:            1,
	}
	s.replyStruct(hdr.Unique, out)
}

func (s *Server) handleLookup(hdr fuseInHeader, body []byte) {
	if hdr.NodeID != nodeRoot {
		s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
		return
	}
	name := strings.TrimRight(string(body), "\x00")
	for _, vf := range virtualFiles {
		if vf.name == name {
			s.replyStruct(hdr.Unique, fuseEntryOut{
				NodeID:     vf.nodeID,
				Generation: 1,
				EntryValid: 60,
				AttrValid:  0,
				Attr:       fileAttr(vf.nodeID),
			})
			return
		}
	}
	s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
}

func (s *Server) handleGetattr(hdr fuseInHeader) {
	if hdr.NodeID == nodeRoot {
		s.replyStruct(hdr.Unique, fuseAttrOut{AttrValid: 60, Attr: rootAttr()})
		return
	}
	for _, vf := range virtualFiles {
		if vf.nodeID == hdr.NodeID {
			s.replyStruct(hdr.Unique, fuseAttrOut{AttrValid: 0, Attr: fileAttr(vf.nodeID)})
			return
		}
	}
	s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
}

func (s *Server) handleReaddir(hdr fuseInHeader, body []byte) {
	if len(body) < int(unsafe.Sizeof(fuseReadIn{})) {
		s.replyStatus(hdr.Unique, -int32(unix.EINVAL))
		return
	}
	in := *(*fuseReadIn)(unsafe.Pointer(&body[0]))
	type dirItem struct {
		ino  uint64
		name string
		typ  uint32
	}
	items := make([]dirItem, 0, 2+len(virtualFiles))
	items = append(items,
		dirItem{ino: nodeRoot, name: ".", typ: unix.DT_DIR},
		dirItem{ino: nodeRoot, name: "..", typ: unix.DT_DIR},
	)
	for _, vf := range virtualFiles {
		items = append(items, dirItem{ino: vf.nodeID, name: vf.name, typ: unix.DT_REG})
	}
	var out []byte
	for idx, it := range items {
		nextOff := uint64(idx + 1)
		if in.Offset >= nextOff {
			continue
		}
		entry := encodeDirent(it.ino, nextOff, it.name, it.typ)
		if uint32(len(out)+len(entry)) > in.Size {
			break
		}
		out = append(out, entry...)
	}
	s.replyBytes(hdr.Unique, out)
}

func (s *Server) handleRead(hdr fuseInHeader, body []byte) {
	if len(body) < int(unsafe.Sizeof(fuseReadIn{})) {
		s.replyStatus(hdr.Unique, -int32(unix.EINVAL))
		return
	}
	in := *(*fuseReadIn)(unsafe.Pointer(&body[0]))

	s.mu.Lock()
	h := s.handles[in.Fh]
	var data []byte
	if h != nil && in.Offset > 0 && h.data != nil {
		data = h.data
	}
	s.mu.Unlock()

	if data == nil {
		// Regenerate fresh snapshot on offset == 0 (matches Linux procfs seq_file
		// so long-running `top` / `iostat 1` / `free -s 1` see live deltas).
		data = s.renderNodeForPID(hdr.NodeID, hdr.Pid)
		s.mu.Lock()
		if cur, ok := s.handles[in.Fh]; ok {
			cur.data = data
		}
		s.mu.Unlock()
	}

	if in.Offset >= uint64(len(data)) {
		s.replyBytes(hdr.Unique, nil)
		return
	}
	end := min(in.Offset+uint64(in.Size), uint64(len(data)))
	s.replyBytes(hdr.Unique, data[in.Offset:end])
}

func (s *Server) renderNodeForPID(nodeID uint64, pid uint32) []byte {
	ctrCg, podCg, podUID := s.resolveCallerCgroups(pid)
	podState, hasState := s.store.Lookup(podUID)

	// Prefer pod-level usage/io cgroup when inside a Kubernetes Pod slice so
	// docker-nri sibling containers share the Pod's unified view, while taking
	// the tightest finite limit between container and pod cgroups.
	statsCg := ctrCg
	if podCg != "" && podUID != "" {
		statsCg = podCg
	}

	switch nodeID {
	case nodeMeminfo:
		hostMem, _ := os.ReadFile("/proc/meminfo")
		if ctrCg == "" {
			return hostMem
		}
		memMax := minPositive64(readCgroupLimit(ctrCg, "memory.max"), readCgroupLimit(podCg, "memory.max"))
		memCur := readCgroupLimit(statsCg, "memory.current")
		memStat := readCgroupKV(statsCg, "memory.stat")
		swapMax := minPositive64(readCgroupLimit(ctrCg, "memory.swap.max"), readCgroupLimit(podCg, "memory.swap.max"))
		swapCur := readCgroupLimit(statsCg, "memory.swap.current")
		return RenderMeminfo(hostMem, memMax, memCur, memStat, swapMax, swapCur)

	case nodeCPUInfo:
		hostCPU, _ := os.ReadFile("/proc/cpuinfo")
		numCPUs := s.effectiveCPUs(ctrCg, podCg, podState, hasState)
		return RenderCPUInfo(hostCPU, numCPUs)

	case nodeStat:
		numCPUs := s.effectiveCPUs(ctrCg, podCg, podState, hasState)
		cpuStat := readCgroupKV(statsCg, "cpu.stat")
		startNS := cgroupStartTimeNS(ctrCg, podState, hasState)
		uptimeSec := time.Since(time.Unix(0, startNS)).Seconds()
		return RenderStat(numCPUs, cpuStat, uptimeSec, startNS/1e9)

	case nodeUptime:
		numCPUs := s.effectiveCPUs(ctrCg, podCg, podState, hasState)
		cpuStat := readCgroupKV(statsCg, "cpu.stat")
		startNS := cgroupStartTimeNS(ctrCg, podState, hasState)
		uptimeSec := time.Since(time.Unix(0, startNS)).Seconds()
		return RenderUptime(uptimeSec, numCPUs, cpuStat["usage_usec"])

	case nodeDiskstats:
		if !hasState {
			// Fallback: if a Pod didn't register block devices, return empty
			// diskstats rather than leaking host physical disks.
			if podUID != "" {
				return nil
			}
			raw, _ := os.ReadFile("/proc/diskstats")
			return raw
		}
		ioRaw, _ := os.ReadFile(filepath.Join(statsCg, "io.stat"))
		if len(ioRaw) == 0 && ctrCg != "" && ctrCg != statsCg {
			ioRaw, _ = os.ReadFile(filepath.Join(ctrCg, "io.stat"))
		}
		hostRaw, _ := os.ReadFile("/proc/diskstats")
		return RenderDiskstats(podState.BlockDevices, ParseIOStat(ioRaw), ParseHostDiskstats(hostRaw))

	default:
		if nodeID >= nodeBlockStatBase && nodeID < nodeBlockStatBase+maxVirtualDisks {
			idx := int(nodeID - nodeBlockStatBase)
			if !hasState || idx >= len(podState.BlockDevices) {
				return []byte("0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")
			}
			ioRaw, _ := os.ReadFile(filepath.Join(statsCg, "io.stat"))
			if len(ioRaw) == 0 && ctrCg != "" && ctrCg != statsCg {
				ioRaw, _ = os.ReadFile(filepath.Join(ctrCg, "io.stat"))
			}
			hostRaw, _ := os.ReadFile("/proc/diskstats")
			return RenderBlockStatLine(podState.BlockDevices[idx], ParseIOStat(ioRaw), ParseHostDiskstats(hostRaw))
		}
		return nil
	}
}

func (s *Server) resolveCallerCgroups(pid uint32) (ctrDir, podDir, podUID string) {
	if pid == 0 {
		return "", "", ""
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", "", ""
	}
	var rel string
	for line := range strings.SplitSeq(string(raw), "\n") {
		if after, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			rel = after
			break
		}
	}
	if rel == "" || rel == "/" {
		return "", "", ""
	}
	relClean := path.Clean("/" + rel)
	ctrDir = filepath.Join(s.CgroupRoot, strings.TrimPrefix(relClean, "/"))
	podUID = ExtractPodUIDFromCgroup(relClean)
	if podUID != "" {
		// Walk upward until the segment carrying the pod UID is reached so nested
		// sub-cgroups (e.g. <podCgroup>/docker/<cid>) still map cleanly to podDir.
		cur := relClean
		for cur != "/" && cur != "." {
			base := path.Base(cur)
			if ExtractPodUIDFromCgroup("/"+base) == podUID {
				podDir = filepath.Join(s.CgroupRoot, strings.TrimPrefix(cur, "/"))
				break
			}
			cur = path.Dir(cur)
		}
	}
	return ctrDir, podDir, podUID
}

func (s *Server) effectiveCPUs(ctrCg, podCg string, st PodState, hasState bool) int {
	n := minPositiveInt(
		readCgroupCPUMax(ctrCg),
		readCgroupCPUMax(podCg),
		readCgroupCPUSet(ctrCg),
		readCgroupCPUSet(podCg),
	)
	if n > 0 {
		return n
	}
	if hasState && st.CPULimit > 0 {
		return st.CPULimit
	}
	return runtime.NumCPU()
}

func cgroupStartTimeNS(ctrCg string, st PodState, hasState bool) int64 {
	if hasState && st.StartTimeNS > 0 {
		return st.StartTimeNS
	}
	if ctrCg != "" {
		var stBuf unix.Stat_t
		if err := unix.Stat(ctrCg, &stBuf); err == nil && stBuf.Ctim.Sec > 0 {
			return stBuf.Ctim.Sec*1e9 + stBuf.Ctim.Nsec
		}
	}
	return time.Now().UnixNano()
}

func readCgroupLimit(dir, name string) int64 {
	if dir == "" {
		return 0
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return 0
	}
	return ParseLimitInt64(raw)
}

func readCgroupKV(dir, name string) map[string]int64 {
	if dir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil
	}
	return ParseKeyValueInt64(raw)
}

func readCgroupCPUMax(dir string) int {
	if dir == "" {
		return 0
	}
	raw, err := os.ReadFile(filepath.Join(dir, "cpu.max"))
	if err != nil {
		return 0
	}
	return ParseCPUMax(raw)
}

func readCgroupCPUSet(dir string) int {
	if dir == "" {
		return 0
	}
	raw, err := os.ReadFile(filepath.Join(dir, "cpuset.cpus.effective"))
	if err != nil {
		return 0
	}
	return ParseCPUSetCount(raw)
}

func minPositive64(vals ...int64) int64 {
	var best int64
	for _, v := range vals {
		if v > 0 && (best == 0 || v < best) {
			best = v
		}
	}
	return best
}

func minPositiveInt(vals ...int) int {
	best := 0
	for _, v := range vals {
		if v > 0 && (best == 0 || v < best) {
			best = v
		}
	}
	return best
}

func rootAttr() fuseAttr {
	now := uint64(time.Now().Unix())
	return fuseAttr{
		Ino:     nodeRoot,
		Mode:    unix.S_IFDIR | 0o555,
		Nlink:   2,
		Atime:   now,
		Mtime:   now,
		Ctime:   now,
		Blksize: 4096,
	}
}

func fileAttr(nodeID uint64) fuseAttr {
	now := uint64(time.Now().Unix())
	return fuseAttr{
		Ino:     nodeID,
		Size:    0, // Match real Linux /proc files; FOPEN_DIRECT_IO ensures read() runs.
		Mode:    unix.S_IFREG | 0o444,
		Nlink:   1,
		Atime:   now,
		Mtime:   now,
		Ctime:   now,
		Blksize: 4096,
	}
}

func encodeDirent(ino, off uint64, name string, typ uint32) []byte {
	nameLen := len(name)
	total := (24 + nameLen + 7) &^ 7
	b := make([]byte, total)
	binary.LittleEndian.PutUint64(b[0:8], ino)
	binary.LittleEndian.PutUint64(b[8:16], off)
	binary.LittleEndian.PutUint32(b[16:20], uint32(nameLen))
	binary.LittleEndian.PutUint32(b[20:24], typ)
	copy(b[24:], name)
	return b
}

func (s *Server) replyStatus(unique uint64, errno int32) {
	hdr := fuseOutHeader{
		Len:    uint32(unsafe.Sizeof(fuseOutHeader{})),
		Error:  errno,
		Unique: unique,
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), unsafe.Sizeof(hdr))
	_, _ = unix.Write(s.fuseFD, raw)
}

func (s *Server) replyBytes(unique uint64, payload []byte) {
	hdrSize := int(unsafe.Sizeof(fuseOutHeader{}))
	pkt := make([]byte, hdrSize+len(payload))
	hdr := (*fuseOutHeader)(unsafe.Pointer(&pkt[0]))
	hdr.Len = uint32(len(pkt))
	hdr.Error = 0
	hdr.Unique = unique
	copy(pkt[hdrSize:], payload)
	_, _ = unix.Write(s.fuseFD, pkt)
}

func (s *Server) replyStruct(unique uint64, v any) {
	var payload []byte
	switch x := v.(type) {
	case fuseInitOut:
		payload = unsafe.Slice((*byte)(unsafe.Pointer(&x)), unsafe.Sizeof(x))
	case fuseAttrOut:
		payload = unsafe.Slice((*byte)(unsafe.Pointer(&x)), unsafe.Sizeof(x))
	case fuseEntryOut:
		payload = unsafe.Slice((*byte)(unsafe.Pointer(&x)), unsafe.Sizeof(x))
	case fuseOpenOut:
		payload = unsafe.Slice((*byte)(unsafe.Pointer(&x)), unsafe.Sizeof(x))
	case fuseStatfsOut:
		payload = unsafe.Slice((*byte)(unsafe.Pointer(&x)), unsafe.Sizeof(x))
	}
	s.replyBytes(unique, payload)
}

func setnsByPath(nsPath string, nsType int) error {
	fd, err := unix.Open(nsPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.Setns(fd, nsType)
}

func moveToHostCgroup(cgroupRoot, name string) {
	dir := filepath.Join(cgroupRoot, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644)
}

// EnsureSharedDir turns dir into an MS_SHARED mount point so child mounts
// (such as FUSE and per-Pod tmpfs views) propagate across mount namespaces.
func EnsureSharedDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	if !isMountPoint(dir) {
		if err := unix.Mount(dir, dir, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind mount %s: %w", dir, err)
		}
	}
	if err := unix.Mount("", dir, "", unix.MS_SHARED, ""); err != nil {
		return fmt.Errorf("make %s shared: %w", dir, err)
	}
	return nil
}

func isMountPoint(target string) bool {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	clean := filepath.Clean(target)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[4] == clean {
			return true
		}
	}
	return false
}
