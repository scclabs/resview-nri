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
	"path/filepath"
	"runtime"
	"runtime/debug"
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

	maxFuseIOSize = 131072

	maxFuseLogBytes = 10 * 1024 * 1024 // 10 MiB

	defaultFuseMemLimitBytes = 96 << 20          // 96 MiB Go soft memory limit for --serve-fuse
	defaultCgroupMemLowBytes = 16 << 20          // 16 MiB cgroup memory.low protection for resview-fused
	defaultCgroupMemMaxBytes = 256 * 1024 * 1024 // 256 MiB hard cgroup memory.max (headroom for two 96 MiB processes during takeover)

	hostMeminfoTTL = 5 * time.Second
	hostCPUInfoTTL = 10 * time.Second
)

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

type handoffAction int

const (
	handoffContinue handoffAction = iota
	handoffTakeover
	handoffShutdown
)

// Server serves the read-only /proc and per-container /sys virtualization
// FUSE mount and supports zero-downtime SCM_RIGHTS /dev/fuse handoff across
// DaemonSet upgrades.
type Server struct {
	MountPoint  string
	HandoffSock string
	CgroupRoot  string
	Version     string
	Logf        func(string, ...any)

	slab         *SlabReader
	host         *HostSysfs
	hostCPUs     int
	workers      int
	defaultScope ViewScope
	loadTracker  *LoadAvgTracker
	startedAt    time.Time
	procRoot     string // defaults to "/proc" when empty; overridden in unit tests
	capsDropped  bool

	fuseFD       int
	stopPipeR    int
	stopPipeW    int
	loopDone     chan struct{}
	expectedStop atomic.Bool
	stopOnce     sync.Once
	workerWG     sync.WaitGroup

	fhSeq      atomic.Uint64
	handles    [handleShards]handleShard
	openCount  atomic.Int64
	quotaMu    sync.Mutex
	cgHandles  map[string]int
	podHandles map[string]int
	podBytes   map[string]int64

	renders [renderCacheShards]renderShard
	dirfds  dirfdCache

	viewMu sync.Mutex
	views  map[uint32]*slotView

	dsMu  sync.Mutex
	dsRaw []byte
	dsAt  int64

	totalRequests   atomic.Uint64
	totalErrors     atomic.Uint64
	eaccesErrors    atomic.Uint64
	emfileErrors    atomic.Uint64
	panicRecovered  atomic.Uint64
	renderHits      atomic.Uint64
	nodeCounters    [nodeLastFixed + 1]atomic.Uint64
	legacyBlockReqs atomic.Uint64
	dynReqs         atomic.Uint64

	// Host template caches (guarded strictly by cacheMu; never held across file I/O).
	cacheMu      sync.Mutex
	memTmpl      *MeminfoTemplate
	memTmplAt    time.Time
	rawCPUInfo   []byte
	cpuInfoAt    time.Time
	cpuInfoByNum map[int][]byte
}

// ServerConfig configures a Server (used by the detached daemon and tests).
type ServerConfig struct {
	MountPoint  string
	HandoffSock string
	CgroupRoot  string
	SysRoot     string
	ProcRoot    string
	SlabPath    string
	Version     string
	Options     FuseOptions
	Logf        func(string, ...any)
}

// NewServer constructs a Server without mounting or starting workers.
func NewServer(cfg ServerConfig) *Server {
	opts := normalizeFuseOptions(cfg.Options)
	if cfg.CgroupRoot == "" {
		cfg.CgroupRoot = "/sys/fs/cgroup"
	}
	if cfg.SysRoot == "" {
		cfg.SysRoot = "/sys"
	}
	s := &Server{
		MountPoint:   cfg.MountPoint,
		HandoffSock:  cfg.HandoffSock,
		CgroupRoot:   cfg.CgroupRoot,
		Version:      cfg.Version,
		Logf:         cfg.Logf,
		slab:         NewSlabReader(cfg.SlabPath),
		host:         NewHostSysfs(cfg.SysRoot),
		hostCPUs:     detectHostCPUs(cfg.SysRoot),
		workers:      opts.Workers,
		defaultScope: opts.DefaultScope,
		startedAt:    time.Now(),
		procRoot:     cfg.ProcRoot,
		fuseFD:       -1,
		stopPipeR:    -1,
		stopPipeW:    -1,
		loopDone:     make(chan struct{}),
		cgHandles:    make(map[string]int),
		podHandles:   make(map[string]int),
		podBytes:     make(map[string]int64),
		views:        make(map[uint32]*slotView),
		cpuInfoByNum: make(map[int][]byte),
	}
	s.initHandleShards()
	if !opts.DisableLoadAvg {
		s.loadTracker = NewLoadAvgTracker()
	}
	return s
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// EnsureFuseDaemon makes sure a host-detached --serve-fuse process is serving
// <runtimeRoot>/fuse at version. If an older version is running, it triggers
// a live SCM_RIGHTS /dev/fuse takeover so existing containers never see ENOTCONN.
func EnsureFuseDaemon(selfBin, runtimeRoot, version string, opts FuseOptions, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	opts = normalizeFuseOptions(opts)
	fuseDir := filepath.Join(runtimeRoot, "fuse")
	handoffSock := filepath.Join(runtimeRoot, "handoff.sock")
	holderSock := filepath.Join(runtimeRoot, holderSockName)

	runningVer, alive := PingHandoff(handoffSock)
	mountHealthy := false
	var oldPID int
	if alive {
		mountHealthy = IsFuseMountHealthy(fuseDir)
		if mountHealthy {
			st, err := QueryStatus(handoffSock)
			if err == nil && st != nil {
				oldPID = st.PID
				if StatusMatchesConfig(st, version, opts) {
					ensureHolderEscrowed(selfBin, runtimeRoot, handoffSock, holderSock, logf)
					logf("Detached FUSE server already healthy mount=%s version=%s workers=%d scope=%s loadAvg=%v",
						fuseDir, runningVer, st.Workers, st.DefaultScope, st.LoadAvgEnabled)
					return nil
				}
			}
		} else {
			logf("Detached FUSE server alive at %s but mount %s is unhealthy; shutting down stale server for fresh mount",
				handoffSock, fuseDir)
			if err := RequestShutdown(handoffSock); err != nil {
				logf("warning: shutdown stale FUSE server on %s: %v", handoffSock, err)
				_ = os.Remove(handoffSock)
			}
			_ = ClearFDInHolder(holderSock)
			if isMountPoint(fuseDir) {
				_ = unix.Unmount(fuseDir, unix.MNT_DETACH)
			}
		}
	}

	// Ensure the FD-escrow holder is running so an unexpected crash of
	// --serve-fuse does not abort the /dev/fuse superblock for running pods.
	if err := EnsureFuseHolder(selfBin, runtimeRoot, logf); err != nil {
		logf("warning: FUSE FD holder unavailable (%v); continuing without crash escrow", err)
	}

	// Only perform live SCM_RIGHTS takeover when the running server's mount and
	// FUSE meminfo probe are both healthy; otherwise spawn fresh for mountFreshFuse.
	takeover := alive && mountHealthy
	if takeover {
		if runningVer == version {
			logf("Reconfiguring detached FUSE server via live fd takeover version=%s workers=%d scope=%s loadAvg=%v",
				version, opts.Workers, opts.DefaultScope, !opts.DisableLoadAvg)
		} else {
			logf("Upgrading detached FUSE server via live fd takeover from=%s to=%s", runningVer, version)
		}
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
		if st, err := QueryStatus(handoffSock); err == nil && StatusMatchesConfig(st, version, opts) && (!takeover || oldPID == 0 || st.PID != oldPID) {
			if IsFuseMountHealthy(fuseDir) {
				ensureHolderEscrowed(selfBin, runtimeRoot, handoffSock, holderSock, logf)
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for detached FUSE server at %s (check %s)", fuseDir, logPath)
}

func ensureHolderEscrowed(selfBin, runtimeRoot, handoffSock, holderSock string, logf func(string, ...any)) {
	hasFD, supported, peerPID := HolderFDStatus(holderSock)
	if hasFD {
		return
	}
	if !supported && peerPID > 1 && PingHolder(holderSock) {
		// Pre-v0.3.1 holder does not understand HAS_FD and runs inside the shared
		// resview-fused cgroup; replace it cleanly while live --serve-fuse holds
		// /dev/fuse open, then immediately re-escrow the live FD.
		if err := UpgradeLegacyHolder(selfBin, runtimeRoot, peerPID, logf); err != nil {
			logf("warning: failed to upgrade legacy FUSE FD holder (%v); continuing with existing holder", err)
		}
	} else if err := EnsureFuseHolder(selfBin, runtimeRoot, logf); err != nil {
		logf("warning: FUSE FD holder unavailable (%v); continuing without crash escrow", err)
		return
	}
	if HolderHasFD(holderSock) {
		return
	}
	if err := RequestEscrow(handoffSock); err != nil {
		logf("warning: failed to re-escrow /dev/fuse fd in holder: %v", err)
		return
	}
	logf("Escrowed live /dev/fuse fd into FUSE FD holder sock=%s", holderSock)
}

// IsFuseMountHealthy verifies that fuseDir is an active mountpoint in
// /proc/self/mountinfo AND that stat(fuseDir+"/meminfo") succeeds without
// ENOENT or ENOTCONN.
func IsFuseMountHealthy(fuseDir string) bool {
	if !isMountPoint(fuseDir) {
		return false
	}
	var st unix.Stat_t
	return unix.Stat(filepath.Join(fuseDir, "meminfo"), &st) == nil
}

// RequestEscrow asks a live --serve-fuse server at sockPath to duplicate its
// active /dev/fuse file descriptor into the detached --hold-fuse-fd holder.
func RequestEscrow(sockPath string) error {
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ESCROW\n")); err != nil {
		return err
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(string(buf[:n])), "OK") {
		return fmt.Errorf("unexpected escrow reply %q", string(buf[:n]))
	}
	return nil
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
	holderSock := filepath.Join(cleanRoot, holderSockName)
	if _, statErr := os.Lstat(holderSock); statErr == nil {
		if err := ShutdownHolder(holderSock); err != nil {
			logf("warning: holder shutdown on %s failed: %v", holderSock, err)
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
	for _, file := range []string{"handoff.sock", holderSockName, "fused.log", "fused.log.1", SlabFileName, "hook.json"} {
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

// RunDetachedFuse runs inside the detached --serve-fuse process: enters
// host /proc/1/ns/mnt and /proc/1/ns/cgroup, protects itself from OOM kills and
// kubelet pod teardown, mounts or takes over /dev/fuse, and serves requests across
// multiple workers until handed off or shut down.
func RunDetachedFuse(runtimeRoot, version string, takeover bool, opts FuseOptions, logf func(string, ...any)) error {
	opts = normalizeFuseOptions(opts)
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(defaultFuseMemLimitBytes)
	}

	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return fmt.Errorf("unshare CLONE_FS: %w", err)
	}
	// Best-effort OOM protection so memory pressure never kills the active
	// FUSE daemon (requires CAP_SYS_RESOURCE, so before dropping privileges).
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("-998\n"), 0o644)

	if err := setnsByPath("/proc/1/ns/cgroup", unix.CLONE_NEWCGROUP); err != nil && logf != nil {
		logf("warning: setns host cgroupns failed: %v", err)
	}
	if err := setnsByPath("/proc/1/ns/mnt", unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("setns host mntns: %w", err)
	}
	// Detach from the DaemonSet Pod cgroup so kubelet Pod teardown never kills
	// the daemon. Done after entering the host mntns: the container's own
	// /sys/fs/cgroup mount is read-only.
	moveToHostCgroup("/sys/fs/cgroup", "resview-fused")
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
	handoffSock := filepath.Join(runtimeRoot, "handoff.sock")
	if err := os.MkdirAll(fuseDir, 0o755); err != nil {
		return fmt.Errorf("mkdir fuse dir %s: %w", fuseDir, err)
	}

	srv := NewServer(ServerConfig{
		MountPoint:  fuseDir,
		HandoffSock: handoffSock,
		SlabPath:    filepath.Join(runtimeRoot, SlabFileName),
		Version:     version,
		Options:     opts,
		Logf:        wrappedLogf,
	})
	defer srv.slab.Close()
	defer srv.dirfds.closeAll()

	var (
		fd         int
		err        error
		holderSock = filepath.Join(runtimeRoot, holderSockName)
	)
	if takeover {
		fd, err = requestFDFromOldServer(handoffSock)
		if err != nil {
			wrappedLogf("Takeover failed (%v); checking FD holder before fresh FUSE mount", err)
			takeover = false
		}
	}
	if !takeover && isMountPoint(fuseDir) {
		if heldFD, hErr := RequestFDFromHolder(holderSock); hErr == nil {
			fd = heldFD
			takeover = true
			wrappedLogf("Recovered live /dev/fuse fd from holder sock=%s (zero ENOTCONN)", holderSock)
		}
	}
	if !takeover {
		// Clear any dead FUSE mount left by an unclean host crash before remounting.
		_ = ClearFDInHolder(holderSock)
		_ = unix.Unmount(fuseDir, unix.MNT_DETACH)
		fd, err = mountFreshFuse(fuseDir)
		if err != nil {
			return err
		}
	}
	if err := StoreFDInHolder(holderSock, fd); err != nil {
		wrappedLogf("warning: failed to escrow /dev/fuse fd in holder: %v", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("set O_NONBLOCK on fuse fd: %w", err)
	}
	srv.fuseFD = fd
	defer func() {
		if srv.fuseFD >= 0 {
			_ = unix.Close(srv.fuseFD)
			srv.fuseFD = -1
		}
	}()

	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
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

	if srv.loadTracker != nil {
		srv.loadTracker.Start(defaultLoadAvgInterval)
	}
	// Start FUSE request workers before opening handoff socket so takeover callers
	// can verify meminfo immediately.
	go srv.serveLoop()

	ln, err := listenHandoff(handoffSock)
	if err != nil {
		srv.stopLoop()
		return err
	}
	defer func() { _ = ln.Close() }()

	// Everything privileged (setns, mount, takeover, socket bind) is done:
	// keep only CAP_DAC_READ_SEARCH (read any cgroup/proc file) from here on.
	if err := dropCapabilities(); err != nil {
		wrappedLogf("warning: capability drop unavailable: %v", err)
	} else {
		srv.capsDropped = true
	}

	wrappedLogf("FUSE server ready mount=%s version=%s takeover=%v workers=%d scope=%s loadAvg=%v capsDropped=%v hostCPUs=%d pid=%d",
		fuseDir, version, takeover, opts.Workers, opts.DefaultScope, !opts.DisableLoadAvg, srv.capsDropped, srv.hostCPUs, os.Getpid())

	return srv.serveHandoffLoop(ln, holderSock)
}

func (s *Server) serveHandoffLoop(ln *net.UnixListener, holderSock string) error {
	var unexpectedExit atomic.Bool
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-s.loopDone:
			if !s.expectedStop.Load() {
				unexpectedExit.Store(true)
				s.logf("FUSE worker loop exited unexpectedly; removing handoff socket and terminating pid=%d", os.Getpid())
				if s.HandoffSock != "" {
					_ = os.Remove(s.HandoffSock)
				}
				if holderSock != "" {
					_ = ClearFDInHolder(holderSock)
				}
				_ = ln.Close()
			}
		case <-watchDone:
		}
	}()

	// Accept PING, STATUS, ESCROW, TAKEOVER, and SHUTDOWN commands on handoff.sock.
	for {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			if errors.Is(acceptErr, net.ErrClosed) {
				s.stopLoop()
				if unexpectedExit.Load() {
					return errors.New("FUSE worker loop exited unexpectedly")
				}
				return nil
			}
			continue
		}
		switch s.handleHandoffConn(conn) {
		case handoffTakeover:
			// Handed off to newer binary; exit without unmounting fuseDir!
			s.logf("FUSE fd handed off cleanly; exiting old server pid=%d", os.Getpid())
			return nil
		case handoffShutdown:
			s.logf("FUSE server shut down cleanly pid=%d", os.Getpid())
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
			for _, extra := range fds[1:] {
				_ = unix.Close(extra)
			}
			unix.CloseOnExec(fds[0])
			_, _ = uconn.Write([]byte("ACK\n"))
			if err := validateFuseFD(fds[0]); err != nil {
				_ = unix.Close(fds[0])
				return -1, err
			}
			return fds[0], nil
		}
	}
	return -1, errors.New("no fuse fd received in SCM_RIGHTS")
}

func validateFuseFD(fd int) error {
	if fd < 0 {
		return unix.EBADF
	}
	pfds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		_, err := unix.Poll(pfds, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		break
	}
	if pfds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
		return fmt.Errorf("fuse fd unhealthy (poll revents=0x%x)", pfds[0].Revents)
	}
	return nil
}

func (s *Server) hasExitedUnexpectedly() bool {
	if s.expectedStop.Load() {
		return false
	}
	select {
	case <-s.loopDone:
		return true
	default:
		return false
	}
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
		if s.hasExitedUnexpectedly() {
			return handoffContinue
		}
		_, _ = fmt.Fprintf(conn, "PONG %s\n", s.Version)
		return handoffContinue
	case "STATUS":
		if s.hasExitedUnexpectedly() {
			return handoffContinue
		}
		st := s.buildStatus()
		if raw, err := json.Marshal(st); err == nil {
			_, _ = conn.Write(append(raw, '\n'))
		}
		return handoffContinue
	case "ESCROW":
		if s.hasExitedUnexpectedly() || s.fuseFD < 0 || s.HandoffSock == "" {
			_, _ = conn.Write([]byte("ERR unavailable\n"))
			return handoffContinue
		}
		if err := validateFuseFD(s.fuseFD); err != nil {
			_, _ = fmt.Fprintf(conn, "ERR %v\n", err)
			return handoffContinue
		}
		holderSock := filepath.Join(filepath.Dir(s.HandoffSock), holderSockName)
		if err := StoreFDInHolder(holderSock, s.fuseFD); err != nil {
			s.logf("failed to re-escrow fuse fd in holder: %v", err)
			_, _ = fmt.Fprintf(conn, "ERR %v\n", err)
			return handoffContinue
		}
		_, _ = conn.Write([]byte("OK\n"))
		return handoffContinue
	case "TAKEOVER":
		if s.hasExitedUnexpectedly() || validateFuseFD(s.fuseFD) != nil {
			_, _ = conn.Write([]byte("ERR dead fuse fd\n"))
			return handoffContinue
		}
		// Stop all worker goroutines and the loadavg tracker cleanly BEFORE sending
		// fuseFD so no request is ever raced between old and new processes.
		s.stopLoop()
		if s.HandoffSock != "" {
			_ = os.Remove(s.HandoffSock)
		}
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
		if s.HandoffSock != "" {
			_ = ClearFDInHolder(filepath.Join(filepath.Dir(s.HandoffSock), holderSockName))
		}
		if s.fuseFD >= 0 {
			_ = unix.Close(s.fuseFD)
			s.fuseFD = -1
		}
		if s.MountPoint != "" {
			// After the capability drop this fails with EPERM; CleanupRuntime
			// (running with full privileges) detaches the mount instead.
			if err := unix.Unmount(s.MountPoint, unix.MNT_DETACH); err != nil {
				s.logf("unmount %s on shutdown: %v (left to caller)", s.MountPoint, err)
			}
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
	tracked := 0
	loadAvgEnabled := false
	if s.loadTracker != nil {
		loadAvgEnabled = true
		tracked = s.loadTracker.TrackedCount()
	}
	nodeReqs := make(map[string]uint64, 16)
	for _, f := range rootFiles {
		nodeReqs[f.name] = s.nodeCounters[f.id].Load()
	}
	if n := s.legacyBlockReqs.Load(); n > 0 {
		nodeReqs["blockstat-legacy"] = n
	}
	nodeReqs["container-sysfs"] = s.dynReqs.Load()

	var uptime float64
	if !s.startedAt.IsZero() {
		uptime = time.Since(s.startedAt).Seconds()
	}
	return ServerStatus{
		Version:               s.Version,
		PID:                   os.Getpid(),
		UptimeSeconds:         uptime,
		Workers:               normalizeFuseWorkers(s.workers),
		OpenHandles:           s.openHandles(),
		TotalRequests:         s.totalRequests.Load(),
		TotalErrors:           s.totalErrors.Load(),
		EACCESErrors:          s.eaccesErrors.Load(),
		EMFILEErrors:          s.emfileErrors.Load(),
		RenderCacheHits:       s.renderHits.Load(),
		TrackedLoadAvgCgroups: tracked,
		RegisteredContainers:  s.slab.Count(),
		SlabCapacity:          s.slab.Capacity(),
		LoadAvgEnabled:        loadAvgEnabled,
		DefaultScope:          s.defaultScope,
		CapabilitiesDropped:   s.capsDropped,
		NodeRequests:          nodeReqs,
	}
}

func (s *Server) stopLoop() {
	s.expectedStop.Store(true)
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
		s.dispatchSafe(pktBuf[:rn], &scratch)
	}
}

// dispatchSafe wraps dispatch with per-request panic recovery so a bug or
// unexpected input on one request replies -EIO and never crashes --serve-fuse.
func (s *Server) dispatchSafe(pkt []byte, scratch *[8192]byte) {
	hdr := *(*fuseInHeader)(unsafe.Pointer(&pkt[0]))
	defer func() {
		if r := recover(); r != nil {
			s.panicRecovered.Add(1)
			s.logf("recovered panic in FUSE dispatch opcode=%d node=%d pid=%d unique=%d: %v\n%s",
				hdr.Opcode, hdr.NodeID, hdr.Pid, hdr.Unique, r, debug.Stack())
			if hdr.Opcode != fuseOpForget && hdr.Opcode != fuseOpBatchForget {
				s.replyStatus(hdr.Unique, -int32(unix.EIO))
			}
		}
	}()
	s.dispatch(pkt, scratch)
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
		s.handleOpendir(hdr)
	case fuseOpReaddir:
		s.handleReaddir(hdr, body)
	case fuseOpReleasedir, fuseOpFlush, fuseOpAccess, fuseOpDestroy:
		s.replyStatus(hdr.Unique, 0)
	case fuseOpOpen:
		s.handleOpen(hdr, scratch)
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
	moveToHostCgroupWithLimit(cgroupRoot, name, defaultCgroupMemLowBytes, defaultCgroupMemMaxBytes)
}

func moveToHostCgroupWithLimit(cgroupRoot, name string, memLowBytes, memMaxBytes int64) {
	dir := filepath.Join(cgroupRoot, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644)
	if memLowBytes > 0 {
		_ = os.WriteFile(filepath.Join(dir, "memory.low"), []byte(strconv.FormatInt(memLowBytes, 10)+"\n"), 0o644)
	}
	if memMaxBytes > 0 {
		_ = os.WriteFile(filepath.Join(dir, "memory.max"), []byte(strconv.FormatInt(memMaxBytes, 10)+"\n"), 0o644)
	}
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

func canonicalizeMountTarget(target string) string {
	clean := filepath.Clean(target)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved)
	}
	parent := filepath.Dir(clean)
	if parent != clean {
		if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
			return filepath.Join(resolvedParent, filepath.Base(clean))
		}
	}
	return clean
}

func isMountPoint(target string) bool {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	return isMountPointInMountinfo(target, raw)
}

func isMountPointInMountinfo(target string, raw []byte) bool {
	clean := filepath.Clean(target)
	canonical := canonicalizeMountTarget(clean)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		mp := filepath.Clean(UnescapeMountinfoField(fields[4]))
		if mp == canonical || mp == clean {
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
