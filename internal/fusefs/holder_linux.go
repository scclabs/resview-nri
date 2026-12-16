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
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	holderSockName                 = HolderSockName
	holderCgroupName               = "resview-fuse-holder"
	defaultHolderMemLimit          = 16 << 20        // 16 MiB Go soft memory limit
	defaultHolderCgroupMemLowBytes = 8 * 1024 * 1024 // 8 MiB cgroup memory.low protection
	defaultHolderCgroupMemMaxBytes = 32 << 20        // 32 MiB hard cgroup memory.max
)

// RunFuseHolder runs a minimal detached process that holds an escrowed duplicate
// of the /dev/fuse file descriptor over <runtimeRoot>/holder.sock. If the main
// --serve-fuse daemon crashes unexpectedly, the kernel does not abort the FUSE
// superblock because the holder keeps /dev/fuse open, allowing the watchdog's
// replacement --serve-fuse process to reclaim the live FD without causing
// ENOTCONN in existing containers.
func RunFuseHolder(runtimeRoot string, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	// Always override any GOMEMLIMIT inherited from the DaemonSet container so
	// the lightweight FD holder stays well under its dedicated 32 MiB cgroup cap.
	debug.SetMemoryLimit(defaultHolderMemLimit)

	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return fmt.Errorf("unshare CLONE_FS: %w", err)
	}
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("-998\n"), 0o644)

	if err := setnsByPath("/proc/1/ns/cgroup", unix.CLONE_NEWCGROUP); err != nil {
		logf("warning: holder setns host cgroupns failed: %v", err)
	}
	if err := setnsByPath("/proc/1/ns/mnt", unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("holder setns host mntns: %w", err)
	}
	moveToHostCgroupWithLimit("/sys/fs/cgroup", holderCgroupName, defaultHolderCgroupMemLowBytes, defaultHolderCgroupMemMaxBytes)
	if err := EnsureSharedDir(runtimeRoot); err != nil {
		return err
	}

	sockPath := filepath.Join(runtimeRoot, holderSockName)
	ln, err := listenHandoff(sockPath)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()

	if err := dropCapabilities(); err != nil {
		logf("warning: holder capability drop unavailable: %v", err)
	}

	logf("FUSE FD holder ready sock=%s pid=%d", sockPath, os.Getpid())
	return serveHolderLoop(ln, sockPath)
}

func serveHolderLoop(ln *net.UnixListener, sockPath string) error {
	heldFD := -1
	defer func() {
		if heldFD >= 0 {
			_ = unix.Close(heldFD)
			heldFD = -1
		}
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		if handleHolderConn(conn, sockPath, &heldFD) {
			return nil
		}
	}
}

func handleHolderConn(conn net.Conn, sockPath string, heldFD *int) (shutdown bool) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	uconn, ok := conn.(*net.UnixConn)
	if !ok || !verifyPeerUID(uconn, uint32(os.Getuid())) {
		return false
	}

	buf := make([]byte, 64)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := uconn.ReadMsgUnix(buf, oob)
	if err != nil || n == 0 {
		return false
	}

	// Parse any received FDs immediately so we never leak them on unexpected commands.
	var recvFDs []int
	if oobn > 0 {
		if msgs, parseErr := unix.ParseSocketControlMessage(oob[:oobn]); parseErr == nil {
			for _, m := range msgs {
				if fds, rErr := unix.ParseUnixRights(&m); rErr == nil {
					recvFDs = append(recvFDs, fds...)
				}
			}
		}
	}
	closeRecvFDs := func(keepIdx int) {
		for i, fd := range recvFDs {
			if i != keepIdx && fd >= 0 {
				_ = unix.Close(fd)
			}
		}
	}

	cmd := strings.TrimSpace(string(buf[:n]))
	switch cmd {
	case "PING":
		closeRecvFDs(-1)
		_, _ = conn.Write([]byte("PONG\n"))
		return false
	case "HAS_FD":
		closeRecvFDs(-1)
		if *heldFD >= 0 && validateFuseFD(*heldFD) == nil {
			_, _ = conn.Write([]byte("YES\n"))
		} else {
			if *heldFD >= 0 {
				_ = unix.Close(*heldFD)
				*heldFD = -1
			}
			_, _ = conn.Write([]byte("NO\n"))
		}
		return false
	case "STORE":
		if len(recvFDs) == 0 {
			_, _ = conn.Write([]byte("ERR no fd\n"))
			return false
		}
		fd := recvFDs[0]
		unix.CloseOnExec(fd)
		closeRecvFDs(0)
		if err := validateFuseFD(fd); err != nil {
			_ = unix.Close(fd)
			_, _ = fmt.Fprintf(conn, "ERR %v\n", err)
			return false
		}
		if *heldFD >= 0 {
			_ = unix.Close(*heldFD)
		}
		*heldFD = fd
		_, _ = conn.Write([]byte("OK\n"))
		return false
	case "GET":
		closeRecvFDs(-1)
		if *heldFD < 0 {
			_, _ = conn.Write([]byte("NONE\n"))
			return false
		}
		if err := validateFuseFD(*heldFD); err != nil {
			_ = unix.Close(*heldFD)
			*heldFD = -1
			_, _ = conn.Write([]byte("NONE\n"))
			return false
		}
		rights := unix.UnixRights(*heldFD)
		if _, _, err := uconn.WriteMsgUnix([]byte("OK\n"), rights, nil); err != nil {
			return false
		}
		ack := make([]byte, 16)
		_, _ = uconn.Read(ack)
		return false
	case "CLEAR":
		closeRecvFDs(-1)
		if *heldFD >= 0 {
			_ = unix.Close(*heldFD)
			*heldFD = -1
		}
		_, _ = conn.Write([]byte("OK\n"))
		return false
	case "SHUTDOWN":
		closeRecvFDs(-1)
		if *heldFD >= 0 {
			_ = unix.Close(*heldFD)
			*heldFD = -1
		}
		if sockPath != "" {
			_ = os.Remove(sockPath)
		}
		_, _ = conn.Write([]byte("OK\n"))
		return true
	default:
		closeRecvFDs(-1)
		return false
	}
}

// EnsureFuseHolder makes sure the detached --hold-fuse-fd helper is running.
func EnsureFuseHolder(selfBin, runtimeRoot string, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	sockPath := filepath.Join(runtimeRoot, holderSockName)
	if PingHolder(sockPath) {
		return nil
	}
	logPath := filepath.Join(runtimeRoot, "fused.log")
	logFile, _, err := openSecureAppendFile(logPath)
	if err != nil {
		return fmt.Errorf("open fused log for holder %s: %w", logPath, err)
	}
	defer func() { _ = logFile.Close() }()

	cmd := exec.Command(selfBin, "--hold-fuse-fd", "--runtime-root="+runtimeRoot)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start --hold-fuse-fd: %w", err)
	}
	logf("Spawning detached FUSE FD holder sock=%s pid=%d", sockPath, cmd.Process.Pid)
	_ = cmd.Process.Release()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if PingHolder(sockPath) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for FUSE FD holder at %s", sockPath)
}

// PingHolder returns true if the FUSE FD holder responds to PING on sockPath.
func PingHolder(sockPath string) bool {
	conn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("PING\n")); err != nil {
		return false
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	return err == nil && strings.TrimSpace(string(buf[:n])) == "PONG"
}

// HolderHasFD returns true if the FUSE FD holder is reachable on sockPath and
// currently holds a healthy escrowed /dev/fuse file descriptor.
func HolderHasFD(sockPath string) bool {
	hasFD, _, _ := HolderFDStatus(sockPath)
	return hasFD
}

// HolderFDStatus probes sockPath with HAS_FD and returns:
//   - hasFD: true if the holder confirmed it holds a healthy /dev/fuse FD ("YES")
//   - supported: true if the holder understood HAS_FD ("YES" or "NO"); false if
//     the peer is unreachable or is a legacy pre-v0.3.1 holder that closed the
//     connection on unknown commands
//   - peerPID: the kernel-verified peer PID from SO_PEERCRED (0 if unavailable)
func HolderFDStatus(sockPath string) (hasFD, supported bool, peerPID int) {
	conn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		return false, false, 0
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if uconn, ok := conn.(*net.UnixConn); ok {
		if raw, scErr := uconn.SyscallConn(); scErr == nil {
			_ = raw.Control(func(fd uintptr) {
				if cred, credErr := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); credErr == nil && cred != nil {
					peerPID = int(cred.Pid)
				}
			})
		}
	}
	if _, err := conn.Write([]byte("HAS_FD\n")); err != nil {
		return false, false, peerPID
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return false, false, peerPID
	}
	switch strings.TrimSpace(string(buf[:n])) {
	case "YES":
		return true, true, peerPID
	case "NO":
		return false, true, peerPID
	default:
		return false, false, peerPID
	}
}

// UpgradeLegacyHolder terminates a legacy pre-v0.3.1 --hold-fuse-fd process
// (which did not implement HAS_FD or dedicated holder cgroup isolation) and
// spawns a fresh holder binary. Callers must invoke this ONLY while a live
// --serve-fuse process holds the active /dev/fuse FD open, and re-escrow the FD
// immediately afterwards via RequestEscrow.
func UpgradeLegacyHolder(selfBin, runtimeRoot string, peerPID int, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	sockPath := filepath.Join(runtimeRoot, holderSockName)
	if peerPID > 1 && peerPID != os.Getpid() {
		logf("Upgrading legacy FUSE FD holder pid=%d sock=%s", peerPID, sockPath)
		_ = unix.Kill(peerPID, unix.SIGTERM)
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if !PingHolder(sockPath) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if PingHolder(sockPath) {
			_ = unix.Kill(peerPID, unix.SIGKILL)
			time.Sleep(100 * time.Millisecond)
		}
	}
	_ = os.Remove(sockPath)
	return EnsureFuseHolder(selfBin, runtimeRoot, logf)
}

// StoreFDInHolder sends a duplicate of fd to the FUSE FD holder for escrow.
func StoreFDInHolder(sockPath string, fd int) error {
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	uconn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("not a unix connection")
	}
	_ = uconn.SetDeadline(time.Now().Add(3 * time.Second))
	rights := unix.UnixRights(fd)
	if _, _, err := uconn.WriteMsgUnix([]byte("STORE\n"), rights, nil); err != nil {
		return err
	}
	buf := make([]byte, 32)
	n, err := uconn.Read(buf)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(string(buf[:n])), "OK") {
		return fmt.Errorf("unexpected holder store reply %q", string(buf[:n]))
	}
	return nil
}

// RequestFDFromHolder retrieves the escrowed /dev/fuse FD from the holder.
func RequestFDFromHolder(sockPath string) (int, error) {
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return -1, err
	}
	defer func() { _ = conn.Close() }()
	uconn, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, errors.New("not a unix connection")
	}
	_ = uconn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := uconn.Write([]byte("GET\n")); err != nil {
		return -1, err
	}
	buf := make([]byte, 32)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := uconn.ReadMsgUnix(buf, oob)
	if err != nil {
		return -1, err
	}
	reply := strings.TrimSpace(string(buf[:n]))
	if reply == "NONE" {
		return -1, errors.New("holder has no escrowed fuse fd")
	}
	if !strings.HasPrefix(reply, "OK") {
		return -1, fmt.Errorf("unexpected holder get reply %q", reply)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, err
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
	return -1, errors.New("no fuse fd received from holder")
}

// ClearFDInHolder asks the holder to close its escrowed /dev/fuse FD.
func ClearFDInHolder(sockPath string) error {
	return sendSimpleHolderCmd(sockPath, "CLEAR\n")
}

// ShutdownHolder asks the holder to close its escrowed FD, remove its socket, and exit.
func ShutdownHolder(sockPath string) error {
	return sendSimpleHolderCmd(sockPath, "SHUTDOWN\n")
}

func sendSimpleHolderCmd(sockPath, cmd string) error {
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(cmd)); err != nil {
		return err
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(string(buf[:n])), "OK") {
		return fmt.Errorf("unexpected holder reply %q", string(buf[:n]))
	}
	return nil
}
