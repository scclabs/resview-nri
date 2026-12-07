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
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	nodeRoot           uint64 = 1
	nodeMeminfo        uint64 = 2
	nodeCPUInfo        uint64 = 3
	nodeStat           uint64 = 4
	nodeUptime         uint64 = 5
	nodeDiskstats      uint64 = 6
	nodeLoadavg        uint64 = 7
	nodePressureCPU    uint64 = 8
	nodePressureMemory uint64 = 9
	nodePressureIO     uint64 = 10
	nodeSwaps          uint64 = 11
	nodeBlockStatBase  uint64 = 100 // 100..125 -> blockstat-vda .. blockstat-vdz
	maxVirtualDisks           = 26

	maxFuseIOSize    = 131072
	maxOpenHandles   = 8192
	maxHandlesPerPID = 512

	defaultFuseWorkers = 4
	maxFuseWorkers     = 32
	maxFuseLogBytes    = 10 * 1024 * 1024 // 10 MiB

	hostMeminfoTTL = 5 * time.Second
	hostCPUInfoTTL = 10 * time.Second
)

type virtualFile struct {
	nodeID uint64
	name   string
	dirent []byte
}

var (
	virtualFiles        []virtualFile
	virtualFileByName   map[string]uint64
	virtualFileNameByID map[uint64]string
	readdirItems        []virtualFile
)

func init() {
	virtualFiles = make([]virtualFile, 0, 10+maxVirtualDisks)
	virtualFiles = append(virtualFiles,
		virtualFile{nodeID: nodeMeminfo, name: "meminfo"},
		virtualFile{nodeID: nodeCPUInfo, name: "cpuinfo"},
		virtualFile{nodeID: nodeStat, name: "stat"},
		virtualFile{nodeID: nodeUptime, name: "uptime"},
		virtualFile{nodeID: nodeDiskstats, name: "diskstats"},
		virtualFile{nodeID: nodeLoadavg, name: "loadavg"},
		virtualFile{nodeID: nodePressureCPU, name: "pressure-cpu"},
		virtualFile{nodeID: nodePressureMemory, name: "pressure-memory"},
		virtualFile{nodeID: nodePressureIO, name: "pressure-io"},
		virtualFile{nodeID: nodeSwaps, name: "swaps"},
	)
	for i := range maxVirtualDisks {
		virtualFiles = append(virtualFiles, virtualFile{
			nodeID: nodeBlockStatBase + uint64(i),
			name:   fmt.Sprintf("blockstat-vd%c", 'a'+i),
		})
	}
	virtualFileByName = make(map[string]uint64, len(virtualFiles))
	virtualFileNameByID = make(map[uint64]string, len(virtualFiles))
	for _, vf := range virtualFiles {
		virtualFileByName[vf.name] = vf.nodeID
		virtualFileNameByID[vf.nodeID] = vf.name
	}

	readdirItems = make([]virtualFile, 0, 2+len(virtualFiles))
	readdirItems = append(readdirItems,
		virtualFile{nodeID: nodeRoot, name: ".", dirent: encodeDirent(nodeRoot, 1, ".", unix.DT_DIR)},
		virtualFile{nodeID: nodeRoot, name: "..", dirent: encodeDirent(nodeRoot, 2, "..", unix.DT_DIR)},
	)
	for idx, vf := range virtualFiles {
		readdirItems = append(readdirItems, virtualFile{
			nodeID: vf.nodeID,
			name:   vf.name,
			dirent: encodeDirent(vf.nodeID, uint64(idx+3), vf.name, unix.DT_REG),
		})
	}
}

func isValidVirtualFileNode(nodeID uint64) bool {
	if nodeID >= nodeMeminfo && nodeID <= nodeSwaps {
		return true
	}
	return nodeID >= nodeBlockStatBase && nodeID < nodeBlockStatBase+maxVirtualDisks
}

func normalizeFuseWorkers(w int) int {
	if w <= 0 {
		return defaultFuseWorkers
	}
	if w > maxFuseWorkers {
		return maxFuseWorkers
	}
	return w
}

func normalizeFuseOptions(opts FuseOptions) FuseOptions {
	opts.Workers = normalizeFuseWorkers(opts.Workers)
	opts.DefaultScope = ParseViewScope(string(opts.DefaultScope))
	return opts
}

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
	nodeID   uint64
	pid      uint32
	size     uint64
	eofKnown bool
	data     []byte
}

type handoffAction int

const (
	handoffContinue handoffAction = iota
	handoffTakeover
	handoffShutdown
)

// Server serves the read-only /proc and /sys/block/<dev>/stat virtualization
// FUSE mount and supports zero-downtime SCM_RIGHTS /dev/fuse handoff across
// DaemonSet upgrades.
type Server struct {
	MountPoint  string
	StateDir    string
	HandoffSock string
	CgroupRoot  string
	Version     string
	Logf        func(string, ...any)

	store        *StateStore
	workers      int
	defaultScope ViewScope
	loadTracker  *LoadAvgTracker
	startedAt    time.Time
	procRoot     string // defaults to "/proc" when empty; overridden in unit tests

	fuseFD    int
	stopPipeR int
	stopPipeW int
	loopDone  chan struct{}
	stopOnce  sync.Once
	workerWG  sync.WaitGroup

	fhSeq      atomic.Uint64
	mu         sync.Mutex
	handles    map[uint64]*openHandle
	pidHandles map[uint32]int

	totalRequests atomic.Uint64
	totalErrors   atomic.Uint64
	eaccesErrors  atomic.Uint64
	emfileErrors  atomic.Uint64
	nodeCounters  [nodeSwaps + 1]atomic.Uint64
	blockCounters [maxVirtualDisks]atomic.Uint64

	// Host template caches (guarded strictly by cacheMu; never held across file I/O).
	cacheMu      sync.Mutex
	memTmpl      *MeminfoTemplate
	memTmplAt    time.Time
	rawCPUInfo   []byte
	cpuInfoAt    time.Time
	cpuInfoByNum map[int][]byte
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// EnsureFuseDaemon makes sure a host-detached --serve-fuse process is serving
// <runtimeRoot>/fuse at version. If an older version is running, it triggers
// a live SCM_RIGHTS /dev/fuse takeover so existing containers never see ENOTCONN.
func EnsureFuseDaemon(selfBin, runtimeRoot, version string, logf func(string, ...any)) error {
	return EnsureFuseDaemonWithOptions(selfBin, runtimeRoot, version, FuseOptions{}, logf)
}

// EnsureFuseDaemonWithOptions starts or upgrades the detached --serve-fuse server
// with explicit worker, load-average, and default-scope options.
func EnsureFuseDaemonWithOptions(selfBin, runtimeRoot, version string, opts FuseOptions, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	opts = normalizeFuseOptions(opts)
	fuseDir := filepath.Join(runtimeRoot, "fuse")
	handoffSock := filepath.Join(runtimeRoot, "handoff.sock")

	runningVer, alive := PingHandoff(handoffSock)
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
		logf("Spawning detached FUSE server mount=%s version=%s workers=%d defaultScope=%s loadAvg=%v",
			fuseDir, version, opts.Workers, opts.DefaultScope, !opts.DisableLoadAvg)
	}

	logPath := filepath.Join(runtimeRoot, "fused.log")
	rotateLogIfNeeded(logPath, maxFuseLogBytes)
	logFile, _, err := openSecureAppendFile(logPath)
	if err != nil {
		return fmt.Errorf("open fused log %s: %w", logPath, err)
	}
	defer func() { _ = logFile.Close() }()

	args := []string{
		"--serve-fuse",
		"--runtime-root=" + runtimeRoot,
		"--fuse-workers=" + strconv.Itoa(opts.Workers),
		"--default-scope=" + string(opts.DefaultScope),
	}
	if opts.DisableLoadAvg {
		args = append(args, "--disable-loadavg=true")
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
		if ver, ok := PingHandoff(handoffSock); ok && ver == version {
			if _, statErr := os.Stat(filepath.Join(fuseDir, "meminfo")); statErr == nil {
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for detached FUSE server at %s (check %s)", fuseDir, logPath)
}

// PingHandoff probes sockPath with PING and returns the running server version.
func PingHandoff(sockPath string) (string, bool) {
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

// QueryStatus queries live server counters and configuration from sockPath.
func QueryStatus(sockPath string) (*ServerStatus, error) {
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("STATUS\n")); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 1<<20))
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("empty status response")
	}
	var st ServerStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("decode status: %w", err)
	}
	return &st, nil
}

// RequestShutdown asks the running FUSE server at sockPath to stop workers,
// unmount its FUSE mountpoint, remove the handoff socket, and exit.
func RequestShutdown(sockPath string) error {
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("SHUTDOWN\n")); err != nil {
		return err
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(string(buf[:n])), "OK") {
		return fmt.Errorf("unexpected shutdown reply %q", string(buf[:n]))
	}
	return nil
}

// CleanupRuntime shuts down the detached FUSE server, unmounts FUSE/runtime mounts,
// removes runtime state directories, and optionally removes the installed host binary.
func CleanupRuntime(runtimeRoot, hostBin string, removeBinary bool, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if runtimeRoot == "" {
		return errors.New("runtime root is required")
	}
	cleanRoot := filepath.Clean(runtimeRoot)
	if cleanRoot == "/" || cleanRoot == "." {
		return fmt.Errorf("refusing unsafe runtime root %q", runtimeRoot)
	}

	handoffSock := filepath.Join(cleanRoot, "handoff.sock")
	if _, statErr := os.Lstat(handoffSock); statErr == nil {
		if err := RequestShutdown(handoffSock); err != nil {
			logf("warning: shutdown request on %s failed: %v", handoffSock, err)
		} else {
			logf("FUSE server shut down cleanly via %s", handoffSock)
		}
	}

	fuseDir := filepath.Join(cleanRoot, "fuse")
	if isMountPoint(fuseDir) {
		if err := unix.Unmount(fuseDir, unix.MNT_DETACH); err != nil {
			return fmt.Errorf("unmount %s: %w", fuseDir, err)
		}
	}
	if isMountPoint(cleanRoot) {
		_ = unix.Unmount(cleanRoot, unix.MNT_DETACH)
	}

	for _, sub := range []string{"fuse", "pods", "state"} {
		_ = os.RemoveAll(filepath.Join(cleanRoot, sub))
	}
	for _, file := range []string{"handoff.sock", "fused.log", "fused.log.1"} {
		_ = os.Remove(filepath.Join(cleanRoot, file))
	}
	_ = os.Remove(cleanRoot)

	if removeBinary && hostBin != "" {
		if err := os.Remove(hostBin); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove binary %s: %w", hostBin, err)
		}
		logf("Removed binary %s", hostBin)
	}
	return nil
}

// RunDetachedFuse runs inside the detached --serve-fuse process using default FuseOptions.
func RunDetachedFuse(runtimeRoot, version string, takeover bool, logf func(string, ...any)) error {
	return RunDetachedFuseWithOptions(runtimeRoot, version, takeover, FuseOptions{}, logf)
}

// RunDetachedFuseWithOptions runs inside the detached --serve-fuse process: enters
// host /proc/1/ns/mnt and /proc/1/ns/cgroup, protects itself from OOM kills and
// kubelet pod teardown, mounts or takes over /dev/fuse, and serves requests across
// multiple workers until handed off or shut down.
func RunDetachedFuseWithOptions(runtimeRoot, version string, takeover bool, opts FuseOptions, logf func(string, ...any)) error {
	opts = normalizeFuseOptions(opts)

	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return fmt.Errorf("unshare CLONE_FS: %w", err)
	}
	// Best-effort OOM protection and host cgroup detachment so kubelet pod
	// termination or memory pressure never kills the active FUSE daemon.
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("-998\n"), 0o644)
	moveToHostCgroup("/sys/fs/cgroup", "resview-fused")

	if err := setnsByPath("/proc/1/ns/cgroup", unix.CLONE_NEWCGROUP); err != nil && logf != nil {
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

	logPath := filepath.Join(runtimeRoot, "fused.log")
	dupStd := isSamePathFD(os.Stderr, logPath)
	rw, rwErr := newRotatingLogWriter(logPath, maxFuseLogBytes, dupStd)
	if rwErr == nil {
		defer func() { _ = rw.Close() }()
	}
	rawLogf := logf
	wrappedLogf := func(format string, args ...any) {
		if rw != nil {
			rw.rotateIfNeeded()
		}
		if rawLogf != nil {
			rawLogf(format, args...)
		} else if rw != nil {
			msg := fmt.Sprintf(format, args...)
			if !strings.HasSuffix(msg, "\n") {
				msg += "\n"
			}
			_, _ = rw.Write([]byte(msg))
		}
	}

	fuseDir := filepath.Join(runtimeRoot, "fuse")
	stateDir := filepath.Join(runtimeRoot, "state")
	handoffSock := filepath.Join(runtimeRoot, "handoff.sock")
	if err := os.MkdirAll(fuseDir, 0o755); err != nil {
		return fmt.Errorf("mkdir fuse dir %s: %w", fuseDir, err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("mkdir state dir %s: %w", stateDir, err)
	}

	var loadTracker *LoadAvgTracker
	if !opts.DisableLoadAvg {
		loadTracker = NewLoadAvgTracker()
		loadTracker.Start(defaultLoadAvgInterval)
	}

	srv := &Server{
		MountPoint:   fuseDir,
		StateDir:     stateDir,
		HandoffSock:  handoffSock,
		CgroupRoot:   "/sys/fs/cgroup",
		Version:      version,
		Logf:         wrappedLogf,
		store:        NewStateStore(stateDir),
		workers:      opts.Workers,
		defaultScope: opts.DefaultScope,
		loadTracker:  loadTracker,
		startedAt:    time.Now(),
		fuseFD:       -1,
		stopPipeR:    -1,
		stopPipeW:    -1,
		loopDone:     make(chan struct{}),
		handles:      make(map[uint64]*openHandle),
		pidHandles:   make(map[uint32]int),
		cpuInfoByNum: make(map[int][]byte),
	}

	var (
		fd  int
		err error
	)
	if takeover {
		fd, err = requestFDFromOldServer(handoffSock)
		if err != nil {
			wrappedLogf("Takeover failed (%v); falling back to fresh FUSE mount", err)
			takeover = false
		}
	}
	if !takeover {
		// Clear any dead FUSE mount left by an unclean host crash before remounting.
		_ = unix.Unmount(fuseDir, unix.MNT_DETACH)
		fd, err = mountFreshFuse(fuseDir)
		if err != nil {
			if loadTracker != nil {
				loadTracker.Stop()
			}
			return err
		}
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		if loadTracker != nil {
			loadTracker.Stop()
		}
		return fmt.Errorf("set O_NONBLOCK on fuse fd: %w", err)
	}
	srv.fuseFD = fd

	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		_ = unix.Close(fd)
		if loadTracker != nil {
			loadTracker.Stop()
		}
		return fmt.Errorf("create wakeup pipe: %w", err)
	}
	srv.stopPipeR = pipeFDs[0]
	srv.stopPipeW = pipeFDs[1]
	defer func() {
		if srv.stopPipeR >= 0 {
			_ = unix.Close(srv.stopPipeR)
			srv.stopPipeR = -1
		}
	}()

	// Start FUSE request workers before opening handoff socket so takeover callers
	// can verify meminfo immediately.
	go srv.serveLoop()

	ln, err := listenHandoff(handoffSock)
	if err != nil {
		srv.stopLoop()
		_ = unix.Close(fd)
		return err
	}
	defer func() { _ = ln.Close() }()

	wrappedLogf("FUSE server ready mount=%s version=%s takeover=%v workers=%d scope=%s loadAvg=%v pid=%d",
		fuseDir, version, takeover, opts.Workers, opts.DefaultScope, !opts.DisableLoadAvg, os.Getpid())

	// Accept PING, STATUS, TAKEOVER, and SHUTDOWN commands on handoff.sock.
	for {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			if errors.Is(acceptErr, net.ErrClosed) {
				srv.stopLoop()
				return nil
			}
			continue
		}
		switch srv.handleHandoffConn(conn) {
		case handoffTakeover:
			// Handed off to newer binary; exit without unmounting fuseDir!
			wrappedLogf("FUSE fd handed off cleanly; exiting old server pid=%d", os.Getpid())
			return nil
		case handoffShutdown:
			wrappedLogf("FUSE server shut down cleanly pid=%d", os.Getpid())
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
	oldMask := syscall.Umask(0o177)
	addr := &net.UnixAddr{Name: sockPath, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	syscall.Umask(oldMask)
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

func verifyPeerUID(uconn *net.UnixConn, expectedUID uint32) bool {
	raw, err := uconn.SyscallConn()
	if err != nil {
		return false
	}
	var allowed bool
	_ = raw.Control(func(fd uintptr) {
		ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err == nil && (ucred.Uid == 0 || ucred.Uid == expectedUID) {
			allowed = true
		}
	})
	return allowed
}

func (s *Server) handleHandoffConn(conn net.Conn) handoffAction {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	uconn, ok := conn.(*net.UnixConn)
	if !ok || !verifyPeerUID(uconn, uint32(os.Getuid())) {
		return handoffContinue
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return handoffContinue
	}
	cmd := strings.TrimSpace(string(buf[:n]))
	switch cmd {
	case "PING":
		_, _ = fmt.Fprintf(conn, "PONG %s\n", s.Version)
		return handoffContinue
	case "STATUS":
		st := s.buildStatus()
		if raw, err := json.Marshal(st); err == nil {
			_, _ = conn.Write(append(raw, '\n'))
		}
		return handoffContinue
	case "TAKEOVER":
		// Stop all worker goroutines and the loadavg tracker cleanly BEFORE sending
		// fuseFD so no request is ever raced between old and new processes.
		s.stopLoop()
		rights := unix.UnixRights(s.fuseFD)
		if _, _, err := uconn.WriteMsgUnix([]byte("OK\n"), rights, nil); err != nil {
			s.logf("failed to send fuse fd during takeover: %v", err)
			// Loop is already stopped; exit so DaemonSet can spawn a fresh server
			// rather than leaving a zombie that still answers PING.
			return handoffTakeover
		}
		ack := make([]byte, 16)
		_, _ = uconn.Read(ack)
		if s.fuseFD >= 0 {
			_ = unix.Close(s.fuseFD)
			s.fuseFD = -1
		}
		return handoffTakeover
	case "SHUTDOWN":
		s.stopLoop()
		if s.fuseFD >= 0 {
			_ = unix.Close(s.fuseFD)
			s.fuseFD = -1
		}
		if s.MountPoint != "" {
			_ = unix.Unmount(s.MountPoint, unix.MNT_DETACH)
		}
		if s.HandoffSock != "" {
			_ = os.Remove(s.HandoffSock)
		}
		_, _ = conn.Write([]byte("OK\n"))
		return handoffShutdown
	default:
		return handoffContinue
	}
}

func (s *Server) buildStatus() ServerStatus {
	s.mu.Lock()
	openHandles := len(s.handles)
	s.mu.Unlock()

	tracked := 0
	loadAvgEnabled := false
	if s.loadTracker != nil {
		loadAvgEnabled = true
		tracked = s.loadTracker.TrackedCount()
	}

	nodeReqs := make(map[string]uint64, 16)
	for id := nodeMeminfo; id <= nodeSwaps; id++ {
		if name, ok := virtualFileNameByID[id]; ok {
			nodeReqs[name] = s.nodeCounters[id].Load()
		}
	}
	for i := range maxVirtualDisks {
		if cnt := s.blockCounters[i].Load(); cnt > 0 {
			if name, ok := virtualFileNameByID[nodeBlockStatBase+uint64(i)]; ok {
				nodeReqs[name] = cnt
			}
		}
	}

	var uptime float64
	if !s.startedAt.IsZero() {
		uptime = time.Since(s.startedAt).Seconds()
	}

	return ServerStatus{
		Version:               s.Version,
		PID:                   os.Getpid(),
		UptimeSeconds:         uptime,
		Workers:               normalizeFuseWorkers(s.workers),
		OpenHandles:           openHandles,
		TotalRequests:         s.totalRequests.Load(),
		TotalErrors:           s.totalErrors.Load(),
		EACCESErrors:          s.eaccesErrors.Load(),
		EMFILEErrors:          s.emfileErrors.Load(),
		TrackedLoadAvgCgroups: tracked,
		RegisteredStates:      s.store.Count(),
		LoadAvgEnabled:        loadAvgEnabled,
		NodeRequests:          nodeReqs,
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
	if s.loadTracker != nil {
		s.loadTracker.Stop()
	}
}

func (s *Server) serveLoop() {
	defer close(s.loopDone)
	workers := normalizeFuseWorkers(s.workers)
	s.workerWG.Add(workers)
	for range workers {
		go s.serveWorker()
	}
	s.workerWG.Wait()
}

func (s *Server) serveWorker() {
	defer s.workerWG.Done()
	// Per-worker FUSE packet buffer and small-file scratch buffer so workers never
	// contend on a global lock during cgroup/proc reads.
	pktBuf := make([]byte, maxFuseIOSize+4096)
	var scratch [8192]byte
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
			s.logf("fuse poll error: %v", err)
			return
		}
		if n == 0 {
			continue
		}
		if pfds[1].Revents != 0 {
			return
		}
		if pfds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			s.logf("fuse fd closed/errored revents=0x%x", pfds[0].Revents)
			return
		}
		if pfds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		rn, rerr := unix.Read(s.fuseFD, pktBuf)
		if rerr != nil {
			if errors.Is(rerr, unix.EINTR) || errors.Is(rerr, unix.ENOENT) || errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EWOULDBLOCK) {
				continue
			}
			if errors.Is(rerr, unix.ENODEV) {
				return
			}
			s.logf("fuse read error: %v", rerr)
			continue
		}
		if rn < int(unsafe.Sizeof(fuseInHeader{})) {
			continue
		}
		s.dispatch(pktBuf[:rn], &scratch)
	}
}

func (s *Server) dispatch(pkt []byte, scratch *[8192]byte) {
	s.totalRequests.Add(1)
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
		if hdr.NodeID != nodeRoot {
			s.replyStatus(hdr.Unique, -int32(unix.ENOTDIR))
			return
		}
		s.replyStruct(hdr.Unique, fuseOpenOut{Fh: 0})
	case fuseOpReaddir:
		s.handleReaddir(hdr, body)
	case fuseOpReleasedir, fuseOpFlush, fuseOpAccess, fuseOpDestroy:
		s.replyStatus(hdr.Unique, 0)
	case fuseOpOpen:
		s.handleOpen(hdr)
	case fuseOpRead:
		s.handleRead(hdr, body, scratch)
	case fuseOpRelease:
		s.handleRelease(hdr, body)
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
	maxReadahead := uint32(maxFuseIOSize)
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
		MaxWrite:            maxFuseIOSize,
		TimeGran:            1,
	}
	s.replyStruct(hdr.Unique, out)
}

func (s *Server) handleLookup(hdr fuseInHeader, body []byte) {
	if hdr.NodeID != nodeRoot {
		s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
		return
	}
	if nul := bytes.IndexByte(body, 0); nul >= 0 {
		body = body[:nul]
	}
	nodeID, ok := virtualFileByName[string(body)]
	if !ok {
		s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
		return
	}
	s.replyStruct(hdr.Unique, fuseEntryOut{
		NodeID:     nodeID,
		Generation: 1,
		EntryValid: 60,
		AttrValid:  0,
		Attr:       fileAttr(nodeID),
	})
}

func (s *Server) handleGetattr(hdr fuseInHeader) {
	if hdr.NodeID == nodeRoot {
		s.replyStruct(hdr.Unique, fuseAttrOut{AttrValid: 60, Attr: rootAttr()})
		return
	}
	if isValidVirtualFileNode(hdr.NodeID) {
		s.replyStruct(hdr.Unique, fuseAttrOut{AttrValid: 0, Attr: fileAttr(hdr.NodeID)})
		return
	}
	s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
}

func (s *Server) handleReaddir(hdr fuseInHeader, body []byte) {
	if hdr.NodeID != nodeRoot {
		s.replyStatus(hdr.Unique, -int32(unix.ENOTDIR))
		return
	}
	if len(body) < int(unsafe.Sizeof(fuseReadIn{})) {
		s.replyStatus(hdr.Unique, -int32(unix.EINVAL))
		return
	}
	in := *(*fuseReadIn)(unsafe.Pointer(&body[0]))
	limit := min(in.Size, uint32(maxFuseIOSize))
	out := make([]byte, 0, min(int(limit), 2048))
	for idx := range readdirItems {
		nextOff := uint64(idx + 1)
		if in.Offset >= nextOff {
			continue
		}
		dirent := readdirItems[idx].dirent
		if uint32(len(out)+len(dirent)) > limit {
			break
		}
		out = append(out, dirent...)
	}
	s.replyBytes(hdr.Unique, out)
}

func (s *Server) handleOpen(hdr fuseInHeader) {
	if !isValidVirtualFileNode(hdr.NodeID) {
		s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
		return
	}
	s.mu.Lock()
	if len(s.handles) >= maxOpenHandles || s.pidHandles[hdr.Pid] >= maxHandlesPerPID {
		s.mu.Unlock()
		s.replyStatus(hdr.Unique, -int32(unix.EMFILE))
		return
	}
	fh := s.fhSeq.Add(1)
	s.handles[fh] = &openHandle{nodeID: hdr.NodeID, pid: hdr.Pid}
	s.pidHandles[hdr.Pid]++
	s.mu.Unlock()
	s.replyStruct(hdr.Unique, fuseOpenOut{Fh: fh, OpenFlags: fuseOpenDirectIO})
}

func (s *Server) handleRelease(hdr fuseInHeader, body []byte) {
	if len(body) >= int(unsafe.Sizeof(fuseReleaseIn{})) {
		in := *(*fuseReleaseIn)(unsafe.Pointer(&body[0]))
		s.mu.Lock()
		if h, ok := s.handles[in.Fh]; ok {
			delete(s.handles, in.Fh)
			if cnt := s.pidHandles[h.pid] - 1; cnt <= 0 {
				delete(s.pidHandles, h.pid)
			} else {
				s.pidHandles[h.pid] = cnt
			}
		}
		s.mu.Unlock()
	}
	s.replyStatus(hdr.Unique, 0)
}

func (s *Server) handleRead(hdr fuseInHeader, body []byte, scratch *[8192]byte) {
	if len(body) < int(unsafe.Sizeof(fuseReadIn{})) {
		s.replyStatus(hdr.Unique, -int32(unix.EINVAL))
		return
	}
	in := *(*fuseReadIn)(unsafe.Pointer(&body[0]))

	s.mu.Lock()
	h := s.handles[in.Fh]
	if h == nil || h.nodeID != hdr.NodeID {
		s.mu.Unlock()
		s.replyStatus(hdr.Unique, -int32(unix.EBADF))
		return
	}
	if in.Offset > 0 && h.eofKnown && in.Offset >= h.size {
		s.mu.Unlock()
		s.replyBytes(hdr.Unique, nil)
		return
	}
	var data []byte
	if in.Offset > 0 && h.data != nil {
		data = h.data
	}
	s.mu.Unlock()

	if data == nil {
		// Regenerate fresh snapshot on offset == 0 (matches Linux procfs seq_file
		// so long-running `top` / `iostat 1` / `free -s 1` see live deltas).
		var errno int32
		data, errno = s.renderNodeForPIDWithScratch(hdr.NodeID, hdr.Pid, scratch)
		if errno != 0 {
			s.replyStatus(hdr.Unique, errno)
			return
		}
	}

	dataLen := uint64(len(data))
	reqSize := uint64(min(in.Size, uint32(maxFuseIOSize)))
	end := min(in.Offset+reqSize, dataLen)

	s.mu.Lock()
	if cur, ok := s.handles[in.Fh]; ok {
		cur.size = dataLen
		cur.eofKnown = true
		if end >= dataLen {
			// Release buffered payload immediately once the final chunk is read.
			cur.data = nil
		} else {
			cur.data = data
		}
	}
	s.mu.Unlock()

	if in.Offset >= dataLen {
		s.replyBytes(hdr.Unique, nil)
		return
	}
	s.replyBytes(hdr.Unique, data[in.Offset:end])
}

func (s *Server) recordNodeRequest(nodeID uint64) {
	if nodeID >= nodeMeminfo && nodeID <= nodeSwaps {
		s.nodeCounters[nodeID].Add(1)
		return
	}
	if nodeID >= nodeBlockStatBase && nodeID < nodeBlockStatBase+maxVirtualDisks {
		s.blockCounters[nodeID-nodeBlockStatBase].Add(1)
	}
}

func (s *Server) renderNodeForPID(nodeID uint64, pid uint32) ([]byte, int32) {
	var scratch [8192]byte
	return s.renderNodeForPIDWithScratch(nodeID, pid, &scratch)
}

func (s *Server) renderNodeForPIDWithScratch(nodeID uint64, pid uint32, scratch *[8192]byte) ([]byte, int32) {
	s.recordNodeRequest(nodeID)

	ctrCg, podCg, podUID, ctrID := s.resolveCallerCgroups(pid, scratch)
	if ctrCg == "" {
		// Fail closed: never expose host /proc/{meminfo,cpuinfo,diskstats,pressure,loadavg,swaps}
		// if caller cgroup cannot be resolved.
		return nil, -int32(unix.EACCES)
	}
	ctrState, hasState := s.store.LookupContainer(podUID, ctrID)

	// Effective scope: per-container override when present, else server defaultScope
	// (defaulting to ViewScopePod so DinD sibling containers share Pod view).
	scope := s.defaultScope
	if scope == "" {
		scope = ViewScopePod
	}
	if hasState && ctrState.Scope != "" {
		scope = ParseViewScope(string(ctrState.Scope))
	}
	statsCg := ctrCg
	if scope != ViewScopeContainer && podCg != "" && podUID != "" {
		statsCg = podCg
	}

	switch nodeID {
	case nodeMeminfo:
		tmpl := s.getMeminfoTemplate()
		if tmpl == nil {
			return nil, -int32(unix.EIO)
		}
		memMax := minPositive64(s.readCgroupLimitFast(ctrCg, "memory.max", scratch), s.readCgroupLimitFast(podCg, "memory.max", scratch))
		if hasState && ctrState.MemOverrideBytes > 0 {
			memMax = ctrState.MemOverrideBytes
		}
		memCur := s.readCgroupLimitFast(statsCg, "memory.current", scratch)
		memStat := s.readCgroupMemStat(statsCg, scratch)
		swapMax := s.effectiveSwapMax(ctrCg, podCg, scratch)
		swapCur := s.readCgroupLimitFast(statsCg, "memory.swap.current", scratch)
		out := RenderMeminfoFromTemplate(tmpl, memMax, memCur, memStat, swapMax, swapCur)
		if out == nil {
			return nil, -int32(unix.EACCES)
		}
		return out, 0

	case nodeCPUInfo:
		numCPUs := s.effectiveCPUs(ctrCg, podCg, ctrState, hasState, scratch)
		out := s.getRenderedCPUInfo(numCPUs)
		if out == nil {
			return nil, -int32(unix.EIO)
		}
		return out, 0

	case nodeStat, nodeUptime:
		numCPUs := s.effectiveCPUs(ctrCg, podCg, ctrState, hasState, scratch)
		cpuStat := s.readCgroupCPUStat(statsCg, scratch)
		startNS := cgroupStartTimeNS(ctrCg, ctrState, hasState)
		uptimeSec := time.Since(time.Unix(0, startNS)).Seconds()
		if nodeID == nodeStat {
			procs := s.sampleProcCounts(statsCg, scratch)
			return RenderStatCountersWithProcs(numCPUs, cpuStat, uptimeSec, startNS/1e9, procs), 0
		}
		return RenderUptime(uptimeSec, numCPUs, cpuStat.UsageUsec), 0

	case nodeLoadavg:
		if s.loadTracker != nil {
			if snap, ok := s.loadTracker.Read(statsCg); ok {
				running := max(snap.Running, uint64(1))
				total := snap.Total
				if total == 0 {
					total = uint64(max(s.readCgroupLimitFast(statsCg, "pids.current", scratch), 0))
				}
				total = max(total, running)
				lastPID := snap.LastPID
				if lastPID == 0 {
					lastPID = pid
				}
				return RenderLoadAvg(snap.Load1, snap.Load5, snap.Load15, running, total, lastPID), 0
			}
		}
		pidsCur := uint64(max(s.readCgroupLimitFast(statsCg, "pids.current", scratch), 0))
		total := max(pidsCur, uint64(1))
		return RenderLoadAvg(0, 0, 0, 1, total, pid), 0

	case nodePressureCPU:
		raw, _ := s.readCgroupPressure(statsCg, ctrCg, "cpu.pressure", scratch)
		return RenderPressure(raw, true), 0

	case nodePressureMemory:
		raw, _ := s.readCgroupPressure(statsCg, ctrCg, "memory.pressure", scratch)
		return RenderPressure(raw, false), 0

	case nodePressureIO:
		raw, _ := s.readCgroupPressure(statsCg, ctrCg, "io.pressure", scratch)
		return RenderPressure(raw, false), 0

	case nodeSwaps:
		swapMax := s.effectiveSwapMax(ctrCg, podCg, scratch)
		swapCur := s.readCgroupLimitFast(statsCg, "memory.swap.current", scratch)
		return RenderSwaps(swapMax, swapCur), 0

	case nodeDiskstats:
		if !hasState || len(ctrState.BlockDevices) == 0 {
			// Never leak host physical disks if Pod/container didn't register block devices.
			return nil, 0
		}
		ioRaw, hostRaw := s.readIOAndHostDiskstats(statsCg, ctrCg, ctrState.BlockDevices)
		return RenderDiskstatsDirect(ctrState.BlockDevices, ioRaw, hostRaw), 0

	default:
		if nodeID >= nodeBlockStatBase && nodeID < nodeBlockStatBase+maxVirtualDisks {
			idx := int(nodeID - nodeBlockStatBase)
			if !hasState || idx >= len(ctrState.BlockDevices) {
				return []byte("0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"), 0
			}
			dev := ctrState.BlockDevices[idx]
			ioRaw, hostRaw := s.readIOAndHostDiskstats(statsCg, ctrCg, ctrState.BlockDevices[idx:idx+1])
			return RenderBlockStatLineDirect(dev, ioRaw, hostRaw), 0
		}
		return nil, -int32(unix.ENOENT)
	}
}

func (s *Server) procDir() string {
	if s.procRoot != "" {
		return s.procRoot
	}
	return "/proc"
}

func (s *Server) sampleProcCounts(statsCg string, scratch *[8192]byte) ProcCounts {
	var procs ProcCounts
	if s.loadTracker != nil {
		if snap, ok := s.loadTracker.Read(statsCg); ok {
			procs.ProcsRunning = snap.Running
			procs.ProcsBlocked = snap.Blocked
			procs.Processes = snap.Total
		}
	} else if running, blocked, total, _, ok := sampleCgroupProcessesWithProc(statsCg, s.procDir()); ok {
		procs.ProcsRunning = running
		procs.ProcsBlocked = blocked
		procs.Processes = total
	}
	if procs.Processes == 0 {
		if pidsCur := s.readCgroupLimitFast(statsCg, "pids.current", scratch); pidsCur > 0 {
			procs.Processes = uint64(pidsCur)
		}
	}
	if procs.ProcsRunning < 1 {
		procs.ProcsRunning = 1
	}
	if procs.Processes < procs.ProcsRunning {
		procs.Processes = procs.ProcsRunning
	}
	return procs
}

func (s *Server) getMeminfoTemplate() *MeminfoTemplate {
	now := time.Now()
	s.cacheMu.Lock()
	if s.memTmpl != nil && now.Sub(s.memTmplAt) < hostMeminfoTTL {
		t := s.memTmpl
		s.cacheMu.Unlock()
		return t
	}
	s.cacheMu.Unlock()

	raw, err := os.ReadFile(filepath.Join(s.procDir(), "meminfo"))
	if err != nil {
		return nil
	}
	t := ParseMeminfoTemplate(raw)
	s.cacheMu.Lock()
	s.memTmpl = t
	s.memTmplAt = now
	s.cacheMu.Unlock()
	return t
}

func (s *Server) getRenderedCPUInfo(numCPUs int) []byte {
	if numCPUs < 1 {
		numCPUs = 1
	} else if numCPUs > MaxVirtualCPUs {
		numCPUs = MaxVirtualCPUs
	}
	now := time.Now()
	s.cacheMu.Lock()
	if s.rawCPUInfo != nil && now.Sub(s.cpuInfoAt) < hostCPUInfoTTL {
		if cached, ok := s.cpuInfoByNum[numCPUs]; ok {
			s.cacheMu.Unlock()
			return cached
		}
		raw := s.rawCPUInfo
		s.cacheMu.Unlock()

		rendered := RenderCPUInfo(raw, numCPUs)
		if rendered != nil {
			s.cacheMu.Lock()
			if s.cpuInfoByNum == nil {
				s.cpuInfoByNum = make(map[int][]byte)
			}
			s.cpuInfoByNum[numCPUs] = rendered
			s.cacheMu.Unlock()
		}
		return rendered
	}
	s.cacheMu.Unlock()

	raw, err := os.ReadFile(filepath.Join(s.procDir(), "cpuinfo"))
	if err != nil {
		return nil
	}
	rendered := RenderCPUInfo(raw, numCPUs)
	s.cacheMu.Lock()
	s.rawCPUInfo = raw
	s.cpuInfoAt = now
	if s.cpuInfoByNum == nil {
		s.cpuInfoByNum = make(map[int][]byte)
	} else {
		clear(s.cpuInfoByNum)
	}
	if rendered != nil {
		s.cpuInfoByNum[numCPUs] = rendered
	}
	s.cacheMu.Unlock()
	return rendered
}

func (s *Server) readIOAndHostDiskstats(statsCg, ctrCg string, devs []BlockDevice) (ioRaw, hostRaw []byte) {
	ioRaw = s.readCgroupBytes(statsCg, "io.stat")
	if len(ioRaw) == 0 && ctrCg != "" && ctrCg != statsCg {
		ioRaw = s.readCgroupBytes(ctrCg, "io.stat")
	}
	for i := range devs {
		if devs[i].Exclusive {
			hostRaw, _ = os.ReadFile(filepath.Join(s.procDir(), "diskstats"))
			break
		}
	}
	return ioRaw, hostRaw
}

func (s *Server) readCgroupPressure(statsCg, ctrCg, name string, scratch *[8192]byte) ([]byte, bool) {
	if statsCg != "" {
		if raw, ok := readSmallFileBuf(filepath.Join(statsCg, name), scratch[:]); ok && len(raw) > 0 {
			return raw, true
		}
	}
	if ctrCg != "" && ctrCg != statsCg {
		if raw, ok := readSmallFileBuf(filepath.Join(ctrCg, name), scratch[:]); ok && len(raw) > 0 {
			return raw, true
		}
	}
	return nil, false
}

func (s *Server) readCgroupBytes(dir, name string) []byte {
	if dir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil
	}
	return raw
}

func (s *Server) readCgroupLimitFast(dir, name string, scratch *[8192]byte) int64 {
	if dir == "" {
		return 0
	}
	raw, ok := readSmallFileBuf(filepath.Join(dir, name), scratch[:])
	if !ok {
		return 0
	}
	return ParseLimitInt64(raw)
}

func (s *Server) readCgroupSwapMaxFast(dir string, scratch *[8192]byte) (val int64, limited bool) {
	if dir == "" {
		return 0, false
	}
	raw, ok := readSmallFileBuf(filepath.Join(dir, "memory.swap.max"), scratch[:])
	if !ok {
		return 0, false
	}
	tok := trimSpaceBytes(raw)
	if len(tok) == 0 || bytes.Equal(tok, []byte("max")) {
		return 0, false
	}
	v, ok := parseInt64Bytes(tok)
	if !ok || v < 0 {
		return 0, false
	}
	return v, true
}

func (s *Server) effectiveSwapMax(ctrCg, podCg string, scratch *[8192]byte) int64 {
	ctrVal, ctrLim := s.readCgroupSwapMaxFast(ctrCg, scratch)
	podVal, podLim := s.readCgroupSwapMaxFast(podCg, scratch)
	switch {
	case ctrLim && podLim:
		return min(ctrVal, podVal)
	case ctrLim:
		return ctrVal
	case podLim:
		return podVal
	default:
		return 0
	}
}

func (s *Server) readCgroupMemStat(dir string, scratch *[8192]byte) MemStatCounters {
	if dir == "" {
		return MemStatCounters{}
	}
	raw, ok := readSmallFileBuf(filepath.Join(dir, "memory.stat"), scratch[:])
	if !ok {
		return MemStatCounters{}
	}
	return ParseMemStatCounters(raw)
}

func (s *Server) readCgroupCPUStat(dir string, scratch *[8192]byte) CPUStatCounters {
	if dir == "" {
		return CPUStatCounters{}
	}
	raw, ok := readSmallFileBuf(filepath.Join(dir, "cpu.stat"), scratch[:])
	if !ok {
		return CPUStatCounters{}
	}
	return ParseCPUStatCounters(raw)
}

func (s *Server) resolveCallerCgroups(pid uint32, scratch *[8192]byte) (ctrDir, podDir, podUID, ctrID string) {
	if pid == 0 {
		return "", "", "", ""
	}
	var cgPath string
	if s.procRoot == "" {
		var pbuf [32]byte
		pb := append(pbuf[:0], "/proc/"...)
		pb = strconv.AppendUint(pb, uint64(pid), 10)
		pb = append(pb, "/cgroup"...)
		cgPath = string(pb)
	} else {
		cgPath = filepath.Join(s.procRoot, strconv.FormatUint(uint64(pid), 10), "cgroup")
	}

	raw, ok := readSmallFileBuf(cgPath, scratch[:])
	if !ok {
		return "", "", "", ""
	}
	var relBytes []byte
	rem := raw
	for len(rem) > 0 {
		var line []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
			rem = nil
		}
		line = trimSpaceBytes(line)
		if bytes.HasPrefix(line, []byte("0::")) {
			relBytes = line[3:]
			break
		}
	}
	rel := string(relBytes)

	if rel == "" || rel == "/" {
		return "", "", "", ""
	}
	relClean := path.Clean("/" + rel)
	if relClean == "/" || relClean == "." {
		return "", "", "", ""
	}
	cleanRoot := filepath.Clean(s.CgroupRoot)
	ctrDir = filepath.Join(cleanRoot, strings.TrimPrefix(relClean, "/"))
	if !strings.HasPrefix(ctrDir, cleanRoot+"/") {
		return "", "", "", ""
	}
	podUID = ExtractPodUIDFromCgroup(relClean)
	ctrID = ExtractContainerIDFromCgroup(relClean)
	if podUID != "" {
		// Walk top-down so a container with delegated cgroupns cannot spoof a
		// deeper sub-cgroup carrying a pod UID segment.
		for i := 1; i < len(relClean); i++ {
			if relClean[i] == '/' || i == len(relClean)-1 {
				end := i
				if i == len(relClean)-1 && relClean[i] != '/' {
					end = len(relClean)
				}
				prefix := relClean[:end]
				if ExtractPodUIDFromCgroup(prefix) == podUID {
					cand := filepath.Join(cleanRoot, strings.TrimPrefix(prefix, "/"))
					if strings.HasPrefix(cand, cleanRoot+"/") {
						podDir = cand
					}
					break
				}
			}
		}
	}
	return ctrDir, podDir, podUID, ctrID
}

func (s *Server) effectiveCPUs(ctrCg, podCg string, st ContainerState, hasState bool, scratch *[8192]byte) int {
	if hasState && st.CPUOverride > 0 {
		return min(st.CPUOverride, MaxVirtualCPUs)
	}
	rounding := CPURoundingCeil
	if hasState && st.CPURounding != "" {
		rounding = ParseCPURounding(string(st.CPURounding))
	}
	n := minPositiveInt(
		s.readCgroupCPUMaxFast(ctrCg, rounding, scratch),
		s.readCgroupCPUMaxFast(podCg, rounding, scratch),
		s.readCgroupCPUSetFast(ctrCg, scratch),
		s.readCgroupCPUSetFast(podCg, scratch),
	)
	if n > 0 {
		return n
	}
	if hasState && st.CPULimit > 0 {
		return min(st.CPULimit, MaxVirtualCPUs)
	}
	return min(runtime.NumCPU(), MaxVirtualCPUs)
}

func cgroupStartTimeNS(ctrCg string, st ContainerState, hasState bool) int64 {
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

func (s *Server) readCgroupCPUMaxFast(dir string, rounding CPURounding, scratch *[8192]byte) int {
	if dir == "" {
		return 0
	}
	raw, ok := readSmallFileBuf(filepath.Join(dir, "cpu.max"), scratch[:])
	if !ok {
		return 0
	}
	return ParseCPUMaxWithRounding(raw, rounding)
}

func (s *Server) readCgroupCPUSetFast(dir string, scratch *[8192]byte) int {
	if dir == "" {
		return 0
	}
	if raw, ok := readSmallFileBuf(filepath.Join(dir, "cpuset.cpus"), scratch[:]); ok {
		if n := ParseCPUSetCount(raw); n > 0 {
			return n
		}
	}
	raw, ok := readSmallFileBuf(filepath.Join(dir, "cpuset.cpus.effective"), scratch[:])
	if !ok {
		return 0
	}
	n := ParseCPUSetCount(raw)
	if n > 0 && n < min(runtime.NumCPU(), MaxVirtualCPUs) {
		return n
	}
	return 0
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
	if errno < 0 {
		s.totalErrors.Add(1)
		switch errno {
		case -int32(unix.EACCES):
			s.eaccesErrors.Add(1)
		case -int32(unix.EMFILE):
			s.emfileErrors.Add(1)
		}
	}
	hdr := fuseOutHeader{
		Len:    uint32(unsafe.Sizeof(fuseOutHeader{})),
		Error:  errno,
		Unique: unique,
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), unsafe.Sizeof(hdr))
	_, _ = unix.Write(s.fuseFD, raw)
}

func (s *Server) replyBytes(unique uint64, payload []byte) {
	hdr := fuseOutHeader{
		Len:    uint32(int(unsafe.Sizeof(fuseOutHeader{})) + len(payload)),
		Error:  0,
		Unique: unique,
	}
	hdrSlice := unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), unsafe.Sizeof(hdr))
	if len(payload) == 0 {
		_, _ = unix.Write(s.fuseFD, hdrSlice)
		return
	}
	_, _ = unix.Writev(s.fuseFD, [][]byte{hdrSlice, payload})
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
	_ = os.WriteFile(filepath.Join(dir, "memory.low"), []byte("16777216\n"), 0o644)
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

func rotateLogIfNeeded(logPath string, maxBytes int64) {
	if maxBytes <= 0 {
		return
	}
	fi, err := os.Lstat(logPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < maxBytes {
		return
	}
	_ = os.Rename(logPath, logPath+".1")
}

func openSecureAppendFile(logPath string) (*os.File, int64, error) {
	fd, err := unix.Open(logPath, unix.O_CREAT|unix.O_WRONLY|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), logPath)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = f.Close()
		return nil, 0, fmt.Errorf("log path %s is not a regular file", logPath)
	}
	return f, st.Size, nil
}

func isSamePathFD(f *os.File, path string) bool {
	if f == nil || path == "" {
		return false
	}
	fi1, err1 := f.Stat()
	fi2, err2 := os.Lstat(path)
	if err1 != nil || err2 != nil {
		return false
	}
	return os.SameFile(fi1, fi2)
}

type rotatingLogWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	dupStd   bool
	file     *os.File
	size     int64
}

func newRotatingLogWriter(logPath string, maxBytes int64, dupStd bool) (*rotatingLogWriter, error) {
	rotateLogIfNeeded(logPath, maxBytes)
	f, sz, err := openSecureAppendFile(logPath)
	if err != nil {
		return nil, err
	}
	return &rotatingLogWriter{
		path:     logPath,
		maxBytes: maxBytes,
		dupStd:   dupStd,
		file:     f,
		size:     sz,
	}, nil
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		f, sz, err := openSecureAppendFile(w.path)
		if err != nil {
			return 0, err
		}
		w.file = f
		w.size = sz
	}
	if w.maxBytes > 0 && w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLogWriter) rotateIfNeeded() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil || w.maxBytes <= 0 {
		return
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(w.file.Fd()), &st); err == nil {
		w.size = st.Size
	}
	if w.size >= w.maxBytes {
		_ = w.rotateLocked()
	}
}

func (w *rotatingLogWriter) rotateLocked() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	_ = os.Rename(w.path, w.path+".1")
	f, sz, err := openSecureAppendFile(w.path)
	if err != nil {
		return err
	}
	w.file = f
	w.size = sz
	if w.dupStd {
		if int(f.Fd()) != int(os.Stdout.Fd()) {
			_ = unix.Dup3(int(f.Fd()), int(os.Stdout.Fd()), 0)
		}
		if int(f.Fd()) != int(os.Stderr.Fd()) {
			_ = unix.Dup3(int(f.Fd()), int(os.Stderr.Fd()), 0)
		}
	}
	return nil
}

func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
