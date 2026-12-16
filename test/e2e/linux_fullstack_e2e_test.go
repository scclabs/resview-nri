//go:build linux && e2e_linux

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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/adaptation"
	"github.com/containerd/nri/pkg/api"
	"golang.org/x/sys/unix"

	"github.com/scclabs/resview-nri/internal/fusefs"
	"github.com/scclabs/resview-nri/internal/nri"
)

func init() {
	extraHelpers["linux-container-probe"] = helperLinuxContainerProbe
	extraHelpers["linux-pidns-reader"] = helperLinuxPIDNSReader
}

// ---- Container probe subprocess (runs inside real cgroup v2 + unshared mount ns) ----

type probeReq struct {
	Op         string   `json:"op"`
	Path       string   `json:"path,omitempty"`
	Paths      []string `json:"paths,omitempty"`
	Data       string   `json:"data,omitempty"`
	Count      int      `json:"count,omitempty"`
	IntervalMS int      `json:"interval_ms,omitempty"`
}

type probeResp struct {
	Data    string   `json:"data,omitempty"`
	Entries []string `json:"entries,omitempty"`
	Errno   int      `json:"errno,omitempty"`
	Err     string   `json:"err,omitempty"`
	Opened  int      `json:"opened,omitempty"`
	Reads   int64    `json:"reads,omitempty"`
	Errors  []string `json:"errors,omitempty"`
}

func helperLinuxPIDNSReader() int {
	target := os.Getenv("RESVIEW_READ_PATH")
	b, err := os.ReadFile(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read %s: %v\n", target, err)
		return 1
	}
	_, _ = os.Stdout.Write(b)
	return 0
}

func helperLinuxContainerProbe() int {
	rootfs := os.Getenv("RESVIEW_PROBE_ROOTFS")
	bundle := os.Getenv("RESVIEW_PROBE_BUNDLE")
	hookJSON := os.Getenv("RESVIEW_PROBE_HOOK_ARGS")

	// Make all mounts slave in our unshared mount namespace so hook bind mounts
	// never leak back to the parent namespace, while still receiving shared
	// propagation from <runtimeRoot>.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_SLAVE, ""); err != nil {
		fmt.Fprintf(os.Stderr, "make root MS_SLAVE: %v\n", err)
		return 1
	}

	reader := bufio.NewReader(os.Stdin)
	// Wait for parent to place our PID into the target cgroup v2.
	line, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "GO" {
		fmt.Fprintf(os.Stderr, "wait GO failed: line=%q err=%v\n", line, err)
		return 1
	}

	// Execute the exact OCI hook binary & args returned by CreateContainer.
	if hookJSON != "" {
		var hookArgs []string
		if err := json.Unmarshal([]byte(hookJSON), &hookArgs); err != nil || len(hookArgs) == 0 {
			fmt.Fprintf(os.Stderr, "invalid hook args %q: %v\n", hookJSON, err)
			return 1
		}
		hookCmd := exec.Command(hookArgs[0], hookArgs[1:]...)
		hookCmd.Stdin = strings.NewReader(fmt.Sprintf(`{"bundle":%q}`, bundle))
		if out, err := hookCmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "oci-hook failed: %v\n%s\n", err, string(out))
			return 1
		}
	}

	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(probeResp{Data: "READY"}); err != nil {
		return 1
	}

	var heldFiles []*os.File
	closeHeld := func() {
		for _, f := range heldFiles {
			_ = f.Close()
		}
		heldFiles = nil
	}
	defer closeHeld()

	var (
		hammerStop   chan struct{}
		hammerWG     sync.WaitGroup
		hammerReads  atomic.Int64
		hammerErrMu  sync.Mutex
		hammerErrors []string
	)
	stopHammer := func() (int64, []string) {
		if hammerStop != nil {
			close(hammerStop)
			hammerWG.Wait()
			hammerStop = nil
		}
		hammerErrMu.Lock()
		errs := append([]string(nil), hammerErrors...)
		hammerErrors = nil
		hammerErrMu.Unlock()
		return hammerReads.Swap(0), errs
	}
	defer func() { _, _ = stopHammer() }()

	resolvePath := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(rootfs, p)
	}

	for {
		raw, err := reader.ReadBytes('\n')
		if err != nil {
			return 0
		}
		var req probeReq
		if err := json.Unmarshal(raw, &req); err != nil {
			_ = enc.Encode(probeResp{Err: err.Error()})
			continue
		}
		var resp probeResp
		switch req.Op {
		case "read":
			b, err := os.ReadFile(resolvePath(req.Path))
			if err != nil {
				resp.Err = err.Error()
				var errno syscall.Errno
				if errors.As(err, &errno) {
					resp.Errno = int(errno)
				}
			} else {
				resp.Data = string(b)
			}
		case "write":
			err := os.WriteFile(resolvePath(req.Path), []byte(req.Data), 0o644)
			if err != nil {
				resp.Err = err.Error()
				var errno syscall.Errno
				if errors.As(err, &errno) {
					resp.Errno = int(errno)
				}
			}
		case "readdir":
			entries, err := os.ReadDir(resolvePath(req.Path))
			if err != nil {
				resp.Err = err.Error()
				var errno syscall.Errno
				if errors.As(err, &errno) {
					resp.Errno = int(errno)
				}
			} else {
				for _, e := range entries {
					resp.Entries = append(resp.Entries, e.Name())
				}
			}
		case "mountinfo":
			b, err := os.ReadFile("/proc/self/mountinfo")
			if err != nil {
				resp.Err = err.Error()
			} else {
				resp.Data = string(b)
			}
		case "open_hold":
			closeHeld()
			p := resolvePath(req.Path)
			for i := 0; i < req.Count; i++ {
				f, err := os.Open(p)
				if err != nil {
					resp.Err = err.Error()
					var errno syscall.Errno
					if errors.As(err, &errno) {
						resp.Errno = int(errno)
					}
					break
				}
				heldFiles = append(heldFiles, f)
			}
			resp.Opened = len(heldFiles)
		case "close_held":
			closeHeld()
		case "read_in_pidns":
			sub := exec.Command(os.Args[0], "-test.run=^$")
			sub.Env = append(os.Environ(),
				"RESVIEW_E2E_HELPER=linux-pidns-reader",
				"RESVIEW_READ_PATH="+resolvePath(req.Path),
			)
			sub.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID}
			out, err := sub.CombinedOutput()
			if err != nil {
				resp.Err = fmt.Sprintf("%v: %s", err, string(out))
			} else {
				resp.Data = string(out)
			}
		case "hammer_start":
			_, _ = stopHammer()
			hammerStop = make(chan struct{})
			interval := time.Duration(max(req.IntervalMS, 2)) * time.Millisecond
			paths := make([]string, len(req.Paths))
			for i, p := range req.Paths {
				paths[i] = resolvePath(p)
			}
			hammerWG.Add(1)
			go func(stop <-chan struct{}) {
				defer hammerWG.Done()
				t := time.NewTicker(interval)
				defer t.Stop()
				for {
					select {
					case <-stop:
						return
					case <-t.C:
						for _, p := range paths {
							b, err := os.ReadFile(p)
							if err != nil {
								hammerErrMu.Lock()
								if len(hammerErrors) < 20 {
									hammerErrors = append(hammerErrors, fmt.Sprintf("%s: %v", p, err))
								}
								hammerErrMu.Unlock()
							} else if len(b) == 0 {
								hammerErrMu.Lock()
								if len(hammerErrors) < 20 {
									hammerErrors = append(hammerErrors, fmt.Sprintf("%s: empty read", p))
								}
								hammerErrMu.Unlock()
							} else {
								hammerReads.Add(1)
							}
						}
					}
				}
			}(hammerStop)
		case "hammer_stop":
			resp.Reads, resp.Errors = stopHammer()
		case "quit":
			_, _ = stopHammer()
			closeHeld()
			_ = enc.Encode(probeResp{Data: "BYE"})
			return 0
		default:
			resp.Err = "unknown op " + req.Op
		}
		if err := enc.Encode(resp); err != nil {
			return 0
		}
	}
}

type containerProbe struct {
	t      testing.TB
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr *bytes.Buffer
	mu     sync.Mutex
	closed bool
}

func startContainerProbe(t testing.TB, cgDir, bundle, rootfs string, hookArgs []string) *containerProbe {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	env := append(os.Environ(),
		"RESVIEW_E2E_HELPER=linux-container-probe",
		"RESVIEW_PROBE_ROOTFS="+rootfs,
		"RESVIEW_PROBE_BUNDLE="+bundle,
	)
	if len(hookArgs) > 0 {
		raw, err := json.Marshal(hookArgs)
		if err != nil {
			t.Fatal(err)
		}
		env = append(env, "RESVIEW_PROBE_HOOK_ARGS="+string(raw))
	}
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start container probe: %v", err)
	}

	p := &containerProbe{
		t:      t,
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReader(stdout),
		stderr: &errBuf,
	}
	t.Cleanup(p.Close)

	// Place probe PID into the target Kubernetes container cgroup v2 BEFORE running OCI hook.
	if cgDir != "" {
		if err := os.WriteFile(filepath.Join(cgDir, "cgroup.procs"), []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o644); err != nil {
			t.Fatalf("move probe pid %d to %s: %v", cmd.Process.Pid, cgDir, err)
		}
	}
	if _, err := io.WriteString(stdin, "GO\n"); err != nil {
		t.Fatalf("signal probe GO: %v", err)
	}
	line, err := p.stdout.ReadBytes('\n')
	if err != nil {
		_ = cmd.Wait()
		t.Fatalf("probe failed before READY: %v\nstderr:\n%s", err, errBuf.String())
	}
	var resp probeResp
	if err := json.Unmarshal(line, &resp); err != nil || resp.Data != "READY" {
		t.Fatalf("unexpected probe init reply %q (stderr=%s)", string(line), errBuf.String())
	}
	return p
}

func (p *containerProbe) Call(req probeReq) probeResp {
	p.t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	raw, err := json.Marshal(req)
	if err != nil {
		p.t.Fatal(err)
	}
	if _, err := p.stdin.Write(append(raw, '\n')); err != nil {
		p.t.Fatalf("probe write %+v: %v (stderr=%s)", req, err, p.stderr.String())
	}
	line, err := p.stdout.ReadBytes('\n')
	if err != nil {
		p.t.Fatalf("probe read reply for %+v: %v (stderr=%s)", req, err, p.stderr.String())
	}
	var resp probeResp
	if err := json.Unmarshal(line, &resp); err != nil {
		p.t.Fatalf("decode probe reply %q: %v", string(line), err)
	}
	return resp
}

func (p *containerProbe) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()

	_, _ = io.WriteString(p.stdin, `{"op":"quit"}`+"\n")
	_ = p.stdin.Close()
	done := make(chan struct{})
	go func() {
		_ = p.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = p.cmd.Process.Kill()
		<-done
	}
}

// ---- Linux environment & daemon harness ----

const cgroupRoot = "/sys/fs/cgroup"

func requireFullStackLinuxEnv(t testing.TB) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("linux full-stack E2E requires root/privileged container")
	}
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skipf("/dev/fuse unavailable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cgroupRoot, "cgroup.controllers")); err != nil {
		t.Skipf("cgroup v2 unavailable at %s: %v", cgroupRoot, err)
	}
	ensureCgroupV2Delegated(t)
}

var cgroupInitOnce sync.Once
var cgroupInitErr error

func ensureCgroupV2Delegated(t testing.TB) {
	t.Helper()
	cgroupInitOnce.Do(func() {
		initDir := filepath.Join(cgroupRoot, "init")
		if err := os.MkdirAll(initDir, 0o755); err != nil {
			cgroupInitErr = err
			return
		}
		if raw, err := os.ReadFile(filepath.Join(cgroupRoot, "cgroup.procs")); err == nil {
			for pid := range strings.FieldsSeq(string(raw)) {
				_ = os.WriteFile(filepath.Join(initDir, "cgroup.procs"), []byte(pid+"\n"), 0o644)
			}
		}
		for _, ctrl := range []string{"+cpu", "+memory", "+pids", "+io", "+cpuset"} {
			_ = os.WriteFile(filepath.Join(cgroupRoot, "cgroup.subtree_control"), []byte(ctrl+"\n"), 0o644)
		}
		kubeDir := filepath.Join(cgroupRoot, "kubepods.slice")
		if err := os.MkdirAll(kubeDir, 0o755); err != nil {
			cgroupInitErr = err
			return
		}
		for _, ctrl := range []string{"+cpu", "+memory", "+pids", "+io", "+cpuset"} {
			_ = os.WriteFile(filepath.Join(kubeDir, "cgroup.subtree_control"), []byte(ctrl+"\n"), 0o644)
		}
	})
	if cgroupInitErr != nil {
		t.Fatalf("cgroup v2 delegation setup failed: %v", cgroupInitErr)
	}
}

func makeKubeCgroup(t testing.TB, podUID, ctrID string, memBytes int64, cpuQuotaUsec int64) (podDir, ctrDir string) {
	t.Helper()
	podSeg := "kubepods-pod" + strings.ReplaceAll(podUID, "-", "_") + ".slice"
	podDir = filepath.Join(cgroupRoot, "kubepods.slice", podSeg)
	if err := os.MkdirAll(podDir, 0o755); err != nil {
		t.Fatalf("mkdir pod cgroup %s: %v", podDir, err)
	}
	for _, ctrl := range []string{"+cpu", "+memory", "+pids", "+io", "+cpuset"} {
		_ = os.WriteFile(filepath.Join(podDir, "cgroup.subtree_control"), []byte(ctrl+"\n"), 0o644)
	}
	ctrDir = filepath.Join(podDir, "cri-containerd-"+ctrID+".scope")
	if err := os.MkdirAll(ctrDir, 0o755); err != nil {
		t.Fatalf("mkdir ctr cgroup %s: %v", ctrDir, err)
	}
	if memBytes > 0 {
		if err := os.WriteFile(filepath.Join(ctrDir, "memory.max"), []byte(strconv.FormatInt(memBytes, 10)+"\n"), 0o644); err != nil {
			t.Fatalf("write memory.max: %v", err)
		}
	}
	if cpuQuotaUsec > 0 {
		if err := os.WriteFile(filepath.Join(ctrDir, "cpu.max"), []byte(fmt.Sprintf("%d 100000\n", cpuQuotaUsec)), 0o644); err != nil {
			t.Fatalf("write cpu.max: %v", err)
		}
	}
	t.Cleanup(func() {
		removeCgroupTree(ctrDir)
		removeCgroupTree(podDir)
	})
	return podDir, ctrDir
}

func removeCgroupTree(dir string) {
	// Best-effort rmdir children then dir (after probe processes exited).
	entries, err := os.ReadDir(dir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				removeCgroupTree(filepath.Join(dir, e.Name()))
			}
		}
	}
	for range 20 {
		if err := os.Remove(dir); err == nil || os.IsNotExist(err) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func prepareBundleRootfs(t testing.TB) (bundle, rootfs string) {
	t.Helper()
	bundle = filepath.Join(t.TempDir(), "bundle")
	rootfs = filepath.Join(bundle, "rootfs")
	for _, d := range []string{
		filepath.Join(rootfs, "proc", "pressure"),
		filepath.Join(rootfs, "sys", "devices", "system", "cpu"),
		filepath.Join(rootfs, "sys", "devices", "system", "node"),
		filepath.Join(rootfs, "sys", "block"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{
		"proc/meminfo", "proc/cpuinfo", "proc/stat", "proc/uptime",
		"proc/loadavg", "proc/diskstats", "proc/swaps", "proc/partitions",
		"proc/pressure/cpu", "proc/pressure/memory", "proc/pressure/io",
	} {
		if err := os.WriteFile(filepath.Join(rootfs, f), []byte("UNVIRTUALIZED_SENTINEL\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(rootfs, "sys/devices/system/cpu/online"), []byte("UNVIRTUALIZED_CPU\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), []byte(`{"root":{"path":"rootfs"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return bundle, rootfs
}

type daemonProc struct {
	t          testing.TB
	cmd        *exec.Cmd
	out        *bytes.Buffer
	mu         sync.Mutex
	exited     chan struct{}
	exitErr    error
	rtRoot     string
	optDir     string
	readyFile  string
	sockPath   string
	metricsURL string
}

func freeLocalAddr(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startRealDaemon(t testing.TB, sockPath, optDir, rtRoot, readyFile, metricsAddr string, extraArgs ...string) *daemonProc {
	t.Helper()
	args := []string{
		"--socket-path=" + sockPath,
		"--opt-dir=" + optDir,
		"--runtime-root=" + rtRoot,
		"--ready-file=" + readyFile,
		"--log-level=debug",
		"--log-format=json",
	}
	if metricsAddr != "" {
		args = append(args, "--metrics-addr="+metricsAddr)
	}
	args = append(args, extraArgs...)
	cmd := exec.Command(e2eBinaryPath, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start resview-nri daemon: %v", err)
	}
	dp := &daemonProc{
		t:         t,
		cmd:       cmd,
		out:       &out,
		exited:    make(chan struct{}),
		rtRoot:    rtRoot,
		optDir:    optDir,
		readyFile: readyFile,
		sockPath:  sockPath,
	}
	if metricsAddr != "" {
		dp.metricsURL = "http://" + metricsAddr
	}
	go func() {
		dp.exitErr = cmd.Wait()
		close(dp.exited)
	}()
	return dp
}

func (d *daemonProc) StopGraceful() {
	select {
	case <-d.exited:
		return
	default:
	}
	_ = d.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-d.exited:
	case <-time.After(5 * time.Second):
		_ = d.cmd.Process.Kill()
		<-d.exited
	}
}

func (d *daemonProc) KillAbrupt() {
	select {
	case <-d.exited:
		return
	default:
	}
	_ = d.cmd.Process.Signal(syscall.SIGKILL)
	<-d.exited
}

func cleanupRuntimeRootAndAssertZeroOrphans(t testing.TB, rtRoot, optDir string, trackedPIDs ...int) {
	t.Helper()
	_, stderr, code := runBinary(t, "",
		"--cleanup",
		"--cleanup-binary",
		"--runtime-root="+rtRoot,
		"--opt-dir="+optDir,
	)
	if code != 0 {
		t.Fatalf("--cleanup failed: code=%d stderr=%q", code, stderr)
	}

	// Verify tracked FUSE/holder PIDs exited completely (no zombies / orphan daemons).
	for _, pid := range trackedPIDs {
		if pid <= 1 {
			continue
		}
		waitUntil(t, 5*time.Second, fmt.Sprintf("pid %d exit", pid), func() bool {
			return !pidAlive(pid)
		})
	}

	// Verify zero leftover mounts in /proc/self/mountinfo.
	waitUntil(t, 3*time.Second, "mountinfo cleanup for "+rtRoot, func() bool {
		raw, err := os.ReadFile("/proc/self/mountinfo")
		if err != nil {
			return false
		}
		return !strings.Contains(string(raw), rtRoot)
	})

	// Verify runtimeRoot directory and installed host binary are completely removed.
	if _, err := os.Stat(rtRoot); !os.IsNotExist(err) {
		entries, _ := os.ReadDir(rtRoot)
		t.Fatalf("runtimeRoot %s still exists after --cleanup (err=%v entries=%v)", rtRoot, err, entries)
	}
	hostBin := filepath.Join(optDir, "bin", "resview-nri")
	if _, err := os.Stat(hostBin); !os.IsNotExist(err) {
		t.Fatalf("host binary %s still exists after --cleanup --cleanup-binary (err=%v)", hostBin, err)
	}
}

func pidAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	if err := unix.Kill(pid, 0); err != nil {
		return false
	}
	// Zombie processes still respond to kill(pid, 0); treat State: Z as dead.
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if strings.HasPrefix(line, "State:") && strings.Contains(line, "\tZ") {
			return false
		}
	}
	return true
}

func parseMeminfoFieldKB(content, key string) int64 {
	for line := range strings.SplitSeq(content, "\n") {
		if rest, ok := strings.CutPrefix(line, key+":"); ok {
			fields := strings.Fields(rest)
			if len(fields) >= 1 {
				v, _ := strconv.ParseInt(fields[0], 10, 64)
				return v
			}
		}
	}
	return -1
}

func httpGetBody(t testing.TB, url string) (int, string) {
	t.Helper()
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", url, err)
	}
	return resp.StatusCode, string(b)
}

func queryStatusCLI(t testing.TB, sockPath, readyFile, rtRoot string) (cliStatusReport, int) {
	t.Helper()
	stdout, _, code := runBinary(t, "",
		"--status",
		"--socket-path="+sockPath,
		"--ready-file="+readyFile,
		"--runtime-root="+rtRoot,
	)
	var rep cliStatusReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("decode --status JSON (exit=%d): %v\nstdout:\n%s", code, err, stdout)
	}
	return rep, code
}

func findHolderPID(rtRoot string) int {
	_, _, pid := fusefs.HolderFDStatus(filepath.Join(rtRoot, fusefs.HolderSockName))
	return pid
}

// ---- Full-Stack E2E Tests ----

func TestE2ELinuxFullStackPositiveLifecycleAll12ModulesAndHardening(t *testing.T) {
	requireFullStackLinuxEnv(t)

	h := newNRIRuntimeHarness(t)
	h.Start()

	base := shortTempDir(t, "rv-fs-")
	rtRoot := filepath.Join(base, "rt")
	optDir := filepath.Join(base, "opt")
	readyFile := filepath.Join(base, "ready")
	metricsAddr := freeLocalAddr(t)

	daemon := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, metricsAddr,
		"--fuse-workers=4",
		"--default-scope=container",
	)
	var fusePID, holderPID int
	t.Cleanup(func() {
		daemon.StopGraceful()
		_, _, _ = runBinary(t, "", "--cleanup", "--cleanup-binary", "--runtime-root="+rtRoot, "--opt-dir="+optDir)
	})

	waitUntil(t, 15*time.Second, "daemon readyFile", func() bool {
		_, err := os.Stat(readyFile)
		return err == nil
	})
	h.WaitSyncCount(1, 5*time.Second)

	// 1. Verify --health-check, --status, /healthz, /metrics, capability drop, cgroups & oom_score_adj.
	_, stderr, code := runBinary(t, "",
		"--health-check",
		"--socket-path="+h.sockPath,
		"--ready-file="+readyFile,
		"--runtime-root="+rtRoot,
	)
	if code != 0 {
		t.Fatalf("--health-check failed: code=%d stderr=%q\ndaemon log:\n%s", code, stderr, daemon.out.String())
	}

	stRep, stCode := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	if stCode != 0 || !stRep.NRIReady || !stRep.NRISocket || !stRep.FUSEAlive || stRep.FUSEStatus == nil {
		t.Fatalf("unexpected --status: code=%d rep=%+v", stCode, stRep)
	}
	if !stRep.FUSEStatus.CapabilitiesDropped || stRep.FUSEStatus.Workers != 4 || !stRep.FUSEStatus.LoadAvgEnabled {
		t.Fatalf("unexpected fuseStatus hardening/config: %+v", stRep.FUSEStatus)
	}
	fusePID = stRep.FUSEStatus.PID
	holderPID = findHolderPID(rtRoot)
	if holderPID <= 1 || !fusefs.HolderHasFD(filepath.Join(rtRoot, fusefs.HolderSockName)) {
		t.Fatalf("holder not healthy/escrowed: pid=%d", holderPID)
	}

	// Verify real kernel capability drop on --serve-fuse (only CAP_DAC_READ_SEARCH = bit 2 = 0x4).
	procStatus, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", fusePID))
	if err != nil {
		t.Fatalf("read /proc/%d/status: %v", fusePID, err)
	}
	statusStr := string(procStatus)
	for _, wantLine := range []string{
		"NoNewPrivs:\t1",
		"CapPrm:\t0000000000000004",
		"CapEff:\t0000000000000004",
		"CapBnd:\t0000000000000004",
		"CapAmb:\t0000000000000000",
	} {
		if !strings.Contains(statusStr, wantLine) {
			t.Fatalf("--serve-fuse /proc/%d/status missing %q:\n%s", fusePID, wantLine, statusStr)
		}
	}
	if oomAdj, err := os.ReadFile(fmt.Sprintf("/proc/%d/oom_score_adj", fusePID)); err != nil || strings.TrimSpace(string(oomAdj)) != "-998" {
		t.Fatalf("--serve-fuse oom_score_adj = %q err=%v, want -998", strings.TrimSpace(string(oomAdj)), err)
	}
	if cg, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", fusePID)); err != nil || !strings.Contains(string(cg), "resview-fused") {
		t.Fatalf("--serve-fuse cgroup = %q err=%v, want resview-fused", strings.TrimSpace(string(cg)), err)
	}
	if hCg, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", holderPID)); err != nil || !strings.Contains(string(hCg), "resview-fuse-holder") {
		t.Fatalf("--hold-fuse-fd cgroup = %q err=%v, want resview-fuse-holder", strings.TrimSpace(string(hCg)), err)
	}

	// Verify HTTP /healthz and /metrics endpoints.
	if hc, body := httpGetBody(t, daemon.metricsURL+"/healthz"); hc != http.StatusOK || strings.TrimSpace(body) != "ok" {
		t.Fatalf("/healthz = (%d, %q)", hc, body)
	}
	mc, mBody := httpGetBody(t, daemon.metricsURL+"/metrics")
	if mc != http.StatusOK {
		t.Fatalf("/metrics status = %d", mc)
	}
	for _, wantMetric := range []string{
		"resview_nri_fuse_up 1",
		"resview_nri_fuse_capabilities_dropped 1",
		"resview_nri_fuse_workers 4",
	} {
		if !strings.Contains(mBody, wantMetric) {
			t.Fatalf("/metrics missing %q:\n%s", wantMetric, mBody)
		}
	}

	// 2. Create real container cgroup (512 MiB, 2 CPUs) and register via NRI CreateContainer.
	const (
		podUID = "12345678-aaaa-bbbb-cccc-000000000001"
		ctrID  = "e2ectr0000000001"
	)
	const mem512Mi = int64(512 * 1024 * 1024)
	podCg, ctrCg := makeKubeCgroup(t, podUID, ctrID, mem512Mi, 200000)

	pod := makePod(podUID, "default", "fullstack-pod", nil, map[string]string{
		nri.AnnotationEnable:                "true",
		nri.AnnotationSingleProcessOOM:      "true",
		nri.AnnotationModulesPrefix + "min": "meminfo,cpuinfo",
	})
	ctr := makeCtr(pod, ctrID, "app", 200000, 100000, 0, "")
	ctx := context.Background()
	resp, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{
		Pod:       pod,
		Container: ctr,
	})
	if err != nil {
		t.Fatalf("CreateContainer(app): %v", err)
	}
	adj := resp.GetAdjust()
	if adj.GetLinux().GetResources().GetUnified()["memory.oom.group"] != "0" {
		t.Fatalf("expected memory.oom.group=0, got %+v", adj.GetLinux())
	}
	hookArgs := adj.GetHooks().GetCreateContainer()[0].GetArgs()

	bundle, rootfs := prepareBundleRootfs(t)
	probe := startContainerProbe(t, ctrCg, bundle, rootfs, hookArgs)
	defer probe.Close()

	// 3. Verify ALL 12 virtualization modules through real FUSE mount!
	// Module 1: meminfo
	memOut := probe.Call(probeReq{Op: "read", Path: "proc/meminfo"})
	if memOut.Err != "" {
		t.Fatalf("read proc/meminfo: %+v", memOut)
	}
	if got := parseMeminfoFieldKB(memOut.Data, "MemTotal"); got != 512*1024 {
		t.Fatalf("proc/meminfo MemTotal = %d kB, want %d kB\n%s", got, 512*1024, memOut.Data)
	}
	if got := parseMeminfoFieldKB(memOut.Data, "HugePages_Total"); got != 0 {
		t.Fatalf("HugePages_Total = %d, want 0 (must not leak host)", got)
	}

	// Module 2: cpuinfo
	cpuOut := probe.Call(probeReq{Op: "read", Path: "proc/cpuinfo"})
	if cpuOut.Err != "" || strings.Count(cpuOut.Data, "processor\t:") != 2 {
		t.Fatalf("proc/cpuinfo want 2 CPUs, got err=%q:\n%s", cpuOut.Err, cpuOut.Data)
	}

	// Module 3: stat
	statOut := probe.Call(probeReq{Op: "read", Path: "proc/stat"})
	if statOut.Err != "" || !strings.Contains(statOut.Data, "\ncpu0 ") || !strings.Contains(statOut.Data, "\ncpu1 ") || strings.Contains(statOut.Data, "\ncpu2 ") {
		t.Fatalf("proc/stat want exactly cpu0..cpu1, got err=%q:\n%s", statOut.Err, statOut.Data)
	}

	// Module 4: uptime
	upOut := probe.Call(probeReq{Op: "read", Path: "proc/uptime"})
	upFields := strings.Fields(upOut.Data)
	if upOut.Err != "" || len(upFields) != 2 {
		t.Fatalf("proc/uptime invalid: %+v", upOut)
	}
	if upSec, err := strconv.ParseFloat(upFields[0], 64); err != nil || upSec < 0 || upSec > 120 {
		t.Fatalf("proc/uptime seconds = %q (expected short container uptime, not host)", upFields[0])
	}

	// Module 5: loadavg (run in nested CLONE_NEWPID to verify NSpid inner PID translation!)
	laOut := probe.Call(probeReq{Op: "read_in_pidns", Path: "proc/loadavg"})
	laFields := strings.Fields(laOut.Data)
	if laOut.Err != "" || len(laFields) != 5 {
		t.Fatalf("proc/loadavg invalid: %+v", laOut)
	}
	if laFields[4] != "1" {
		t.Fatalf("proc/loadavg last_pid = %q, want inner PID 1 (must not leak host PID)", laFields[4])
	}

	// Module 6: diskstats (no block volumes -> empty, never leaks host disks)
	dsOut := probe.Call(probeReq{Op: "read", Path: "proc/diskstats"})
	if dsOut.Err != "" || strings.TrimSpace(dsOut.Data) != "" {
		t.Fatalf("proc/diskstats expected empty when no volumes attached, got err=%q data=%q", dsOut.Err, dsOut.Data)
	}

	// Module 7: swaps (header present)
	swOut := probe.Call(probeReq{Op: "read", Path: "proc/swaps"})
	if swOut.Err != "" || !strings.HasPrefix(swOut.Data, "Filename\t") {
		t.Fatalf("proc/swaps unexpected: %+v", swOut)
	}

	// Module 8: pressure/{cpu,memory,io}
	for _, pFile := range []string{"proc/pressure/cpu", "proc/pressure/memory", "proc/pressure/io"} {
		prOut := probe.Call(probeReq{Op: "read", Path: pFile})
		if prOut.Err != "" || !strings.Contains(prOut.Data, "some avg10=") {
			t.Fatalf("%s unexpected: %+v", pFile, prOut)
		}
	}

	// Module 9: sys-cpu
	onlineOut := probe.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/online"})
	if onlineOut.Err != "" || strings.TrimSpace(onlineOut.Data) != "0-1" {
		t.Fatalf("sys/devices/system/cpu/online = %+v, want 0-1", onlineOut)
	}
	kmaxOut := probe.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/kernel_max"})
	if kmaxOut.Err != "" || strings.TrimSpace(kmaxOut.Data) != "1" {
		t.Fatalf("sys/devices/system/cpu/kernel_max = %+v, want 1", kmaxOut)
	}

	// Module 10: sys-node (including per-NUMA-node dynamic meminfo!)
	nodeOnline := probe.Call(probeReq{Op: "read", Path: "sys/devices/system/node/online"})
	if nodeOnline.Err != "" || strings.TrimSpace(nodeOnline.Data) != "0" {
		t.Fatalf("sys/devices/system/node/online = %+v, want 0", nodeOnline)
	}
	nodeMem := probe.Call(probeReq{Op: "read", Path: "sys/devices/system/node/node0/meminfo"})
	if nodeMem.Err != "" || !strings.Contains(nodeMem.Data, "Node 0 MemTotal:") || !strings.Contains(nodeMem.Data, "524288 kB") {
		t.Fatalf("sys/devices/system/node/node0/meminfo unexpected: %+v", nodeMem)
	}

	// Module 11: sys-block (empty, no host disks)
	blkList := probe.Call(probeReq{Op: "readdir", Path: "sys/block"})
	if blkList.Err != "" || len(blkList.Entries) != 0 {
		t.Fatalf("sys/block expected empty, got %+v", blkList)
	}

	// Module 12: partitions (header only, no host partitions)
	partOut := probe.Call(probeReq{Op: "read", Path: "proc/partitions"})
	if partOut.Err != "" || strings.TrimSpace(partOut.Data) != "major minor  #blocks  name" {
		t.Fatalf("proc/partitions unexpected: %+v", partOut)
	}

	// 4. Verify read-only (EROFS) & mount security flags (ro,nosuid,nodev,noexec).
	for _, roPath := range []string{"proc/meminfo", "sys/devices/system/cpu/online"} {
		wResp := probe.Call(probeReq{Op: "write", Path: roPath, Data: "tamper"})
		if wResp.Errno != int(unix.EROFS) {
			t.Fatalf("write %s errno = %d (%s), want EROFS (%d)", roPath, wResp.Errno, wResp.Err, unix.EROFS)
		}
	}
	miResp := probe.Call(probeReq{Op: "mountinfo"})
	if !strings.Contains(miResp.Data, "ro,nosuid,nodev,noexec") {
		t.Fatalf("expected ro,nosuid,nodev,noexec in container mountinfo:\n%s", miResp.Data)
	}

	// 5. Verify Live In-Place Vertical Scaling (UpdateContainer -> 3 CPUs without remount!).
	if err := os.WriteFile(filepath.Join(ctrCg, "cpu.max"), []byte("300000 100000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Adaptation().UpdateContainer(ctx, &adaptation.UpdateContainerRequest{
		Pod:       pod,
		Container: ctr,
		LinuxResources: &api.LinuxResources{
			Cpu: &api.LinuxCPU{Quota: api.Int64(300000), Period: api.UInt64(100000)},
		},
	}); err != nil {
		t.Fatalf("UpdateContainer: %v", err)
	}
	waitUntil(t, 3*time.Second, "live in-place resize reflected in FUSE cpuinfo & sys-cpu", func() bool {
		c := probe.Call(probeReq{Op: "read", Path: "proc/cpuinfo"})
		o := probe.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/online"})
		c2 := probe.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/cpu2/online"})
		return strings.Count(c.Data, "processor\t:") == 3 &&
			strings.TrimSpace(o.Data) == "0-2" &&
			strings.TrimSpace(c2.Data) == "1"
	})

	// 6. Verify module whitelist ("meminfo,cpuinfo") only bind-mounts selected modules.
	minCtrID := "e2ectr0000000002"
	_, minCg := makeKubeCgroup(t, podUID, minCtrID, 256*1024*1024, 100000)
	minCtr := makeCtr(pod, minCtrID, "min", 100000, 100000, 0, "")
	minResp, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: pod, Container: minCtr})
	if err != nil {
		t.Fatalf("CreateContainer(min): %v", err)
	}
	minBundle, minRootfs := prepareBundleRootfs(t)
	minProbe := startContainerProbe(t, minCg, minBundle, minRootfs, minResp.GetAdjust().GetHooks().GetCreateContainer()[0].GetArgs())
	defer minProbe.Close()

	if got := parseMeminfoFieldKB(minProbe.Call(probeReq{Op: "read", Path: "proc/meminfo"}).Data, "MemTotal"); got != 256*1024 {
		t.Fatalf("min container MemTotal = %d, want 256MiB", got)
	}
	if got := strings.TrimSpace(minProbe.Call(probeReq{Op: "read", Path: "proc/loadavg"}).Data); got != "UNVIRTUALIZED_SENTINEL" {
		t.Fatalf("min container loadavg should remain unmounted sentinel, got %q", got)
	}
	if got := strings.TrimSpace(minProbe.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/online"}).Data); got != "UNVIRTUALIZED_CPU" {
		t.Fatalf("min container sys-cpu should remain unmounted sentinel, got %q", got)
	}

	// 7. Verify nested Docker/DinD sub-cgroup dynamic sysfs CPU online/offline views!
	nestedCg := filepath.Join(podCg, "docker", "nested0001")
	if err := os.MkdirAll(nestedCg, 0o755); err != nil {
		t.Fatal(err)
	}
	// Enable cpu controller on docker/ parent if needed.
	_ = os.WriteFile(filepath.Join(podCg, "docker", "cgroup.subtree_control"), []byte("+cpu +memory +pids\n"), 0o644)
	_ = os.WriteFile(filepath.Join(nestedCg, "cpu.max"), []byte("100000 100000\n"), 0o644)
	// Reuse outer container's mounted view (with outer container key = 3 CPUs), but run caller in nestedCg (1 CPU limit).
	nestedBundle, nestedRootfs := prepareBundleRootfs(t)
	nestedProbe := startContainerProbe(t, nestedCg, nestedBundle, nestedRootfs, hookArgs)
	defer nestedProbe.Close()
	if got := strings.TrimSpace(nestedProbe.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/online"}).Data); got != "0" {
		t.Fatalf("nested docker online = %q, want 0", got)
	}
	if got := strings.TrimSpace(nestedProbe.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/offline"}).Data); got != "1-2" {
		t.Fatalf("nested docker offline = %q, want 1-2", got)
	}
	if got := strings.TrimSpace(nestedProbe.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/cpu1/online"}).Data); got != "0" {
		t.Fatalf("nested docker cpu1/online = %q, want 0", got)
	}

	// 8. Verify fuse/c/ is non-enumerable & removed container returns ENOENT.
	cEntries, err := os.ReadDir(filepath.Join(rtRoot, "fuse", "c"))
	if err != nil || len(cEntries) != 0 {
		t.Fatalf("fuse/c/ must be empty/non-enumerable, got entries=%v err=%v", cEntries, err)
	}

	nestedProbe.Close()
	minProbe.Close()
	probe.Close()

	if err := h.Adaptation().RemoveContainer(ctx, &adaptation.RemoveContainerRequest{Pod: pod, Container: minCtr}); err != nil {
		t.Fatalf("RemoveContainer(min): %v", err)
	}
	if _, err := os.Stat(filepath.Join(rtRoot, "fuse", "c", fusefs.ContainerKey(minCtrID))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("removed container key should return ENOENT, got err=%v", err)
	}
	if err := h.Adaptation().RemovePodSandbox(ctx, &adaptation.RemovePodSandboxRequest{Pod: pod}); err != nil {
		t.Fatalf("RemovePodSandbox: %v", err)
	}

	stAfter, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	if stAfter.FUSEStatus.RegisteredContainers != 0 || stAfter.FUSEStatus.OpenHandles != 0 {
		t.Fatalf("expected 0 registered containers and 0 open handles after teardown, got %+v", stAfter.FUSEStatus)
	}

	// 9. Clean shutdown + --cleanup --cleanup-binary + zero orphan resource audit.
	daemon.StopGraceful()
	cleanupRuntimeRootAndAssertZeroOrphans(t, rtRoot, optDir, fusePID, holderPID)
}

func TestE2ELinuxSecurityFailClosedEMFILEAndSymlinkRejection(t *testing.T) {
	requireFullStackLinuxEnv(t)

	h := newNRIRuntimeHarness(t)
	h.Start()

	base := shortTempDir(t, "rv-sec-")
	rtRoot := filepath.Join(base, "rt")
	optDir := filepath.Join(base, "opt")
	readyFile := filepath.Join(base, "ready")
	metricsAddr := freeLocalAddr(t)

	// 1. Untrusted world-writable (non-sticky) --opt-dir must cause daemon startup refusal.
	untrustedOpt := filepath.Join(base, "world-writable-opt")
	if err := os.MkdirAll(untrustedOpt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(untrustedOpt, 0o777); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runBinary(t, "",
		"--socket-path="+h.sockPath,
		"--opt-dir="+untrustedOpt,
		"--runtime-root="+rtRoot,
		"--ready-file="+readyFile,
	)
	if code == 0 {
		t.Fatalf("daemon accepted world-writable --opt-dir %s", untrustedOpt)
	}
	if !strings.Contains(stderr, "group/world writable") {
		t.Fatalf("expected group/world writable error, got stderr=%q", stderr)
	}

	// Start real daemon with trusted optDir.
	daemon := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, metricsAddr)
	var fusePID, holderPID int
	t.Cleanup(func() {
		daemon.StopGraceful()
		_, _, _ = runBinary(t, "", "--cleanup", "--cleanup-binary", "--runtime-root="+rtRoot, "--opt-dir="+optDir)
	})
	waitUntil(t, 15*time.Second, "daemon ready", func() bool { _, err := os.Stat(readyFile); return err == nil })
	st0, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	fusePID, holderPID = st0.FUSEStatus.PID, findHolderPID(rtRoot)

	// 2. Host process (non-k8s cgroup) opening EVERY root FUSE file must fail closed with EACCES.
	rootNodes := []string{"meminfo", "cpuinfo", "stat", "uptime", "loadavg", "diskstats", "swaps", "pressure-cpu", "pressure-memory", "pressure-io"}
	for _, name := range rootNodes {
		_, err := os.ReadFile(filepath.Join(rtRoot, "fuse", name))
		if !errors.Is(err, unix.EACCES) {
			t.Fatalf("host open/read fuse/%s err=%v, want EACCES", name, err)
		}
	}
	st1, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	if st1.FUSEStatus.EACCESErrors < uint64(len(rootNodes)) {
		t.Fatalf("expected eaccesErrors >= %d, got %d", len(rootNodes), st1.FUSEStatus.EACCESErrors)
	}
	_, mBody := httpGetBody(t, daemon.metricsURL+"/metrics")
	if !strings.Contains(mBody, fmt.Sprintf("resview_nri_fuse_eacces_errors_total %d", st1.FUSEStatus.EACCESErrors)) {
		t.Fatalf("/metrics missing updated eacces counter:\n%s", mBody)
	}

	// 3. Per-cgroup open handle cap (512 -> EMFILE) must not starve an independent Pod!
	pod1UID := "22222222-aaaa-bbbb-cccc-000000000001"
	pod2UID := "22222222-aaaa-bbbb-cccc-000000000002"
	_, cg1 := makeKubeCgroup(t, pod1UID, "ctr-quota-1", 256*1024*1024, 100000)
	_, cg2 := makeKubeCgroup(t, pod2UID, "ctr-quota-2", 256*1024*1024, 100000)

	ctx := context.Background()
	p1 := makePod(pod1UID, "default", "quota-p1", nil, map[string]string{nri.AnnotationEnable: "true"})
	c1 := makeCtr(p1, "ctr-quota-1", "app", 100000, 100000, 0, "")
	r1, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: p1, Container: c1})
	if err != nil {
		t.Fatal(err)
	}
	p2 := makePod(pod2UID, "default", "quota-p2", nil, map[string]string{nri.AnnotationEnable: "true"})
	c2 := makeCtr(p2, "ctr-quota-2", "app", 100000, 100000, 0, "")
	r2, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: p2, Container: c2})
	if err != nil {
		t.Fatal(err)
	}

	b1, rf1 := prepareBundleRootfs(t)
	b2, rf2 := prepareBundleRootfs(t)
	probe1 := startContainerProbe(t, cg1, b1, rf1, r1.GetAdjust().GetHooks().GetCreateContainer()[0].GetArgs())
	defer probe1.Close()
	probe2 := startContainerProbe(t, cg2, b2, rf2, r2.GetAdjust().GetHooks().GetCreateContainer()[0].GetArgs())
	defer probe2.Close()

	// Raise probe1's open attempt past 512: must cap at 512 and return EMFILE.
	holdResp := probe1.Call(probeReq{Op: "open_hold", Path: "proc/meminfo", Count: 520})
	if holdResp.Opened != 512 || holdResp.Errno != int(unix.EMFILE) {
		t.Fatalf("per-cgroup handle cap: opened=%d errno=%d (%s), want opened=512 errno=EMFILE(%d)",
			holdResp.Opened, holdResp.Errno, holdResp.Err, unix.EMFILE)
	}

	// Independent Pod 2 must still read cleanly without being starved.
	if p2Mem := probe2.Call(probeReq{Op: "read", Path: "proc/meminfo"}); p2Mem.Err != "" || parseMeminfoFieldKB(p2Mem.Data, "MemTotal") != 256*1024 {
		t.Fatalf("independent pod2 starved by pod1 EMFILE: %+v", p2Mem)
	}

	stEM, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	if stEM.FUSEStatus.EMFILEErrors == 0 || stEM.FUSEStatus.OpenHandles < 512 {
		t.Fatalf("expected emfileErrors > 0 and openHandles >= 512, got %+v", stEM.FUSEStatus)
	}

	// Closing held FDs must reclaim quota completely.
	probe1.Call(probeReq{Op: "close_held"})
	waitUntil(t, 3*time.Second, "openHandles reclaimed to 0", func() bool {
		st, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
		return st.FUSEStatus != nil && st.FUSEStatus.OpenHandles == 0
	})
	if p1Mem := probe1.Call(probeReq{Op: "read", Path: "proc/meminfo"}); p1Mem.Err != "" {
		t.Fatalf("pod1 failed to read after releasing handles: %+v", p1Mem)
	}

	// 3b. Per-Pod open handle cap (1024 across sibling containers in the same Pod).
	_, cg1b := makeKubeCgroup(t, pod1UID, "ctr-quota-1b", 256*1024*1024, 100000)
	_, cg1c := makeKubeCgroup(t, pod1UID, "ctr-quota-1c", 256*1024*1024, 100000)
	c1b := makeCtr(p1, "ctr-quota-1b", "side1", 100000, 100000, 0, "")
	c1c := makeCtr(p1, "ctr-quota-1c", "side2", 100000, 100000, 0, "")
	r1b, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: p1, Container: c1b})
	if err != nil {
		t.Fatal(err)
	}
	r1c, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: p1, Container: c1c})
	if err != nil {
		t.Fatal(err)
	}
	b1b, rf1b := prepareBundleRootfs(t)
	b1c, rf1c := prepareBundleRootfs(t)
	probe1b := startContainerProbe(t, cg1b, b1b, rf1b, r1b.GetAdjust().GetHooks().GetCreateContainer()[0].GetArgs())
	defer probe1b.Close()
	probe1c := startContainerProbe(t, cg1c, b1c, rf1c, r1c.GetAdjust().GetHooks().GetCreateContainer()[0].GetArgs())
	defer probe1c.Close()

	if h1 := probe1.Call(probeReq{Op: "open_hold", Path: "proc/meminfo", Count: 512}); h1.Opened != 512 {
		t.Fatalf("pod1 ctr1a open_hold = %+v", h1)
	}
	if h2 := probe1b.Call(probeReq{Op: "open_hold", Path: "proc/meminfo", Count: 512}); h2.Opened != 512 {
		t.Fatalf("pod1 ctr1b open_hold = %+v", h2)
	}
	// Third container in same Pod hits per-Pod 1024 cap with EMFILE, while Pod 2 succeeds.
	if h3 := probe1c.Call(probeReq{Op: "open_hold", Path: "proc/meminfo", Count: 2}); h3.Opened != 0 || h3.Errno != int(unix.EMFILE) {
		t.Fatalf("pod1 ctr1c expected immediate EMFILE at per-Pod cap 1024, got %+v", h3)
	}
	if p2Mem := probe2.Call(probeReq{Op: "read", Path: "proc/meminfo"}); p2Mem.Err != "" {
		t.Fatalf("pod2 starved by pod1 per-Pod handle cap: %+v", p2Mem)
	}
	probe1.Call(probeReq{Op: "close_held"})
	probe1b.Call(probeReq{Op: "close_held"})
	probe1b.Close()
	probe1c.Close()
	waitUntil(t, 3*time.Second, "openHandles back to 0 after per-Pod cap test", func() bool {
		st, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
		return st.FUSEStatus != nil && st.FUSEStatus.OpenHandles == 0
	})

	// 4. Malicious image planting symlink /proc/meminfo -> host file must be blocked by real --oci-hook.
	evilBundle := filepath.Join(t.TempDir(), "evil-bundle")
	evilRootfs := filepath.Join(evilBundle, "rootfs")
	if err := os.MkdirAll(filepath.Join(evilRootfs, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	hostSentinel := filepath.Join(t.TempDir(), "host-secret")
	if err := os.WriteFile(hostSentinel, []byte("DO_NOT_TOUCH"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostSentinel, filepath.Join(evilRootfs, "proc", "meminfo")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evilBundle, "config.json"), []byte(`{"root":{"path":"rootfs"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hostBin := filepath.Join(optDir, "bin", "resview-nri")
	hookCmd := exec.Command(hostBin, "--oci-hook", "--runtime-root="+rtRoot, "--container-key="+fusefs.ContainerKey("ctr-quota-1"), "--modules=0x1")
	hookCmd.Stdin = strings.NewReader(fmt.Sprintf(`{"bundle":%q}`, evilBundle))
	out, err := hookCmd.CombinedOutput()
	if err == nil {
		t.Fatalf("malicious symlink --oci-hook unexpectedly succeeded")
	}
	if !strings.Contains(string(out), "too many levels of symbolic links") && !strings.Contains(string(out), "ELOOP") {
		t.Fatalf("expected ELOOP on symlinked target, got: %s", string(out))
	}
	if b, _ := os.ReadFile(hostSentinel); string(b) != "DO_NOT_TOUCH" {
		t.Fatalf("host sentinel modified: %q", string(b))
	}

	probe1.Close()
	probe2.Close()
	daemon.StopGraceful()
	cleanupRuntimeRootAndAssertZeroOrphans(t, rtRoot, optDir, fusePID, holderPID)
}

func TestE2ELinuxZeroDowntimeTakeoverAndCrashRecovery(t *testing.T) {
	requireFullStackLinuxEnv(t)

	h := newNRIRuntimeHarness(t)
	h.Start()

	base := shortTempDir(t, "rv-rec-")
	rtRoot := filepath.Join(base, "rt")
	optDir := filepath.Join(base, "opt")
	readyFile := filepath.Join(base, "ready")

	daemon1 := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, "",
		"--fuse-workers=2",
		"--default-scope=container",
	)
	t.Cleanup(func() {
		daemon1.StopGraceful()
		_, _, _ = runBinary(t, "", "--cleanup", "--cleanup-binary", "--runtime-root="+rtRoot, "--opt-dir="+optDir)
	})
	waitUntil(t, 15*time.Second, "daemon1 ready", func() bool { _, err := os.Stat(readyFile); return err == nil })

	// Create live running container reading mounted FUSE views continuously.
	podUID := "33333333-aaaa-bbbb-cccc-000000000001"
	ctrID := "ctr-ha-000001"
	_, cgDir := makeKubeCgroup(t, podUID, ctrID, 384*1024*1024, 200000)
	pod := makePod(podUID, "default", "ha-pod", nil, map[string]string{nri.AnnotationEnable: "true"})
	ctr := makeCtr(pod, ctrID, "app", 200000, 100000, 0, "")
	h.SetSyncState([]*api.PodSandbox{pod}, []*api.Container{ctr})

	resp, err := h.Adaptation().CreateContainer(context.Background(), &adaptation.CreateContainerRequest{Pod: pod, Container: ctr})
	if err != nil {
		t.Fatal(err)
	}
	bundle, rootfs := prepareBundleRootfs(t)
	probe := startContainerProbe(t, cgDir, bundle, rootfs, resp.GetAdjust().GetHooks().GetCreateContainer()[0].GetArgs())
	defer probe.Close()

	st1, code1 := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	if code1 != 0 || st1.FUSEStatus.Workers != 2 || !st1.FUSEStatus.LoadAvgEnabled {
		t.Fatalf("initial status mismatch: code=%d st=%+v", code1, st1)
	}
	oldFusePID := st1.FUSEStatus.PID
	holderPID := findHolderPID(rtRoot)

	// ---- Scenario A: Zero-Downtime Live SCM_RIGHTS Takeover under continuous container load ----
	probe.Call(probeReq{
		Op:         "hammer_start",
		Paths:      []string{"proc/meminfo", "sys/devices/system/cpu/online"},
		IntervalMS: 5,
	})
	time.Sleep(100 * time.Millisecond)

	// Stop daemon1 (leaves detached FUSE alive), launch daemon2 with new FUSE options -> triggers --takeover.
	daemon1.StopGraceful()
	daemon2 := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, "",
		"--fuse-workers=6",
		"--disable-loadavg",
		"--default-scope=container",
	)
	t.Cleanup(func() { daemon2.StopGraceful() })
	waitUntil(t, 15*time.Second, "daemon2 ready after live takeover", func() bool {
		_, err := os.Stat(readyFile)
		return err == nil
	})
	time.Sleep(150 * time.Millisecond)

	hammerRes := probe.Call(probeReq{Op: "hammer_stop"})
	if hammerRes.Reads == 0 || len(hammerRes.Errors) > 0 {
		t.Fatalf("live takeover caused container read errors! reads=%d errors=%v", hammerRes.Reads, hammerRes.Errors)
	}

	st2, code2 := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	if code2 != 0 || st2.FUSEStatus.PID == oldFusePID || st2.FUSEStatus.Workers != 6 || st2.FUSEStatus.LoadAvgEnabled {
		t.Fatalf("takeover status mismatch: code=%d oldPID=%d new=%+v", code2, oldFusePID, st2.FUSEStatus)
	}
	newFusePID := st2.FUSEStatus.PID
	waitUntil(t, 5*time.Second, "old --serve-fuse exit after takeover", func() bool {
		return !pidAlive(oldFusePID)
	})

	// ---- Scenario B: Abrupt SIGKILL on --serve-fuse + FD-Escrow Zero-ENOTCONN Recovery ----
	if !fusefs.HolderHasFD(filepath.Join(rtRoot, fusefs.HolderSockName)) {
		t.Fatal("holder must hold escrowed FD before SIGKILL crash test")
	}
	daemon2.StopGraceful() // stop daemon so we control recovery deterministically
	if err := unix.Kill(newFusePID, unix.SIGKILL); err != nil {
		t.Fatalf("SIGKILL --serve-fuse pid %d: %v", newFusePID, err)
	}
	waitUntil(t, 5*time.Second, "killed --serve-fuse dead", func() bool { return !pidAlive(newFusePID) })

	// --health-check MUST fail fast (NOT hang waiting on FUSE mount) while --serve-fuse is dead!
	hcDone := make(chan int, 1)
	go func() {
		_, _, c := runBinary(t, "", "--health-check", "--socket-path="+h.sockPath, "--ready-file="+readyFile, "--runtime-root="+rtRoot)
		hcDone <- c
	}()
	select {
	case c := <-hcDone:
		if c == 0 {
			t.Fatal("expected --health-check to fail while --serve-fuse is dead")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("--health-check hung while --serve-fuse was dead with escrowed FD")
	}

	// Start a container read WHILE --serve-fuse is dead: because holder keeps /dev/fuse open,
	// kernel queues the request rather than returning ENOTCONN!
	inFlightRead := make(chan probeResp, 1)
	go func() {
		inFlightRead <- probe.Call(probeReq{Op: "read", Path: "proc/meminfo"})
	}()
	time.Sleep(150 * time.Millisecond)

	// Start daemon3 -> EnsureFuseDaemon spawns replacement --serve-fuse -> reclaims FD from holder!
	daemon3 := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, "",
		"--fuse-workers=4",
		"--default-scope=container",
	)
	t.Cleanup(func() { daemon3.StopGraceful() })
	waitUntil(t, 15*time.Second, "daemon3 ready after SIGKILL FD-escrow recovery", func() bool {
		_, err := os.Stat(readyFile)
		return err == nil
	})

	// Blocked container read MUST complete with valid 384 MiB MemTotal and ZERO ENOTCONN!
	select {
	case r := <-inFlightRead:
		if r.Err != "" || parseMeminfoFieldKB(r.Data, "MemTotal") != 384*1024 {
			t.Fatalf("in-flight read across SIGKILL crash failed (expected zero ENOTCONN): %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for blocked container read to unblock after FD-escrow recovery")
	}

	st3, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	recoveredFusePID := st3.FUSEStatus.PID
	if recoveredFusePID == newFusePID {
		t.Fatalf("expected new FUSE PID after crash recovery, still %d", recoveredFusePID)
	}

	// ---- Scenario B2: Live Watchdog Auto-Heal while Daemon Stays Running (non-short mode) ----
	if !testing.Short() {
		if !fusefs.HolderHasFD(filepath.Join(rtRoot, fusefs.HolderSockName)) {
			t.Fatal("holder must hold escrowed FD before live watchdog heal test")
		}
		if err := unix.Kill(recoveredFusePID, unix.SIGKILL); err != nil {
			t.Fatalf("SIGKILL --serve-fuse pid %d for watchdog heal: %v", recoveredFusePID, err)
		}
		waitUntil(t, 5*time.Second, "killed --serve-fuse dead for watchdog test", func() bool {
			return !pidAlive(recoveredFusePID)
		})
		watchdogRead := make(chan probeResp, 1)
		go func() {
			watchdogRead <- probe.Call(probeReq{Op: "read", Path: "proc/meminfo"})
		}()
		// Real daemon watchdog runs every 30s; wait up to 40s for automatic self-heal with zero ENOTCONN!
		select {
		case r := <-watchdogRead:
			if r.Err != "" || parseMeminfoFieldKB(r.Data, "MemTotal") != 384*1024 {
				t.Fatalf("in-flight read during live watchdog self-heal failed: %+v", r)
			}
		case <-time.After(40 * time.Second):
			t.Fatalf("live FUSE watchdog did not self-heal within 40s\ndaemon3 log:\n%s", daemon3.out.String())
		}
		stW, codeW := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
		if codeW != 0 || stW.FUSEStatus.PID == recoveredFusePID {
			t.Fatalf("expected new FUSE PID after watchdog heal, code=%d old=%d st=%+v", codeW, recoveredFusePID, stW.FUSEStatus)
		}
		recoveredFusePID = stW.FUSEStatus.PID
	}

	// ---- Scenario C: Abrupt SIGKILL on --hold-fuse-fd holder -> re-spawn & ESCROW ----
	daemon3.StopGraceful()
	if err := unix.Kill(holderPID, unix.SIGKILL); err != nil {
		t.Fatalf("SIGKILL holder pid %d: %v", holderPID, err)
	}
	waitUntil(t, 5*time.Second, "killed holder dead", func() bool { return !pidAlive(holderPID) })
	if fusefs.HolderHasFD(filepath.Join(rtRoot, fusefs.HolderSockName)) {
		t.Fatal("expected HolderHasFD false after holder SIGKILL")
	}
	// Existing FUSE server must remain 100% healthy while holder is down.
	if r := probe.Call(probeReq{Op: "read", Path: "proc/meminfo"}); r.Err != "" {
		t.Fatalf("container read failed after holder crash: %+v", r)
	}

	// Starting daemon4 with identical config hits EnsureFuseDaemon's healthy fast-path
	// -> calls ensureHolderEscrowed -> spawns new holder & sends ESCROW to live --serve-fuse!
	daemon4 := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, "",
		"--fuse-workers=4",
		"--default-scope=container",
	)
	t.Cleanup(func() { daemon4.StopGraceful() })
	waitUntil(t, 15*time.Second, "daemon4 ready and holder re-escrowed", func() bool {
		_, err := os.Stat(readyFile)
		return err == nil && fusefs.HolderHasFD(filepath.Join(rtRoot, fusefs.HolderSockName))
	})
	st4, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	if st4.FUSEStatus.PID != recoveredFusePID {
		t.Fatalf("holder recovery should keep same live FUSE PID %d, got %d", recoveredFusePID, st4.FUSEStatus.PID)
	}
	newHolderPID := findHolderPID(rtRoot)

	// ---- Scenario D: Dual Crash (BOTH --serve-fuse AND --hold-fuse-fd SIGKILL'd -> dead mount) ----
	probe.Close()
	daemon4.StopGraceful()
	_ = unix.Kill(recoveredFusePID, unix.SIGKILL)
	_ = unix.Kill(newHolderPID, unix.SIGKILL)
	waitUntil(t, 5*time.Second, "both FUSE and holder dead", func() bool {
		return !pidAlive(recoveredFusePID) && !pidAlive(newHolderPID)
	})
	// Mountpoint is now dead/ENOTCONN on disk; daemon5 must detach stale mount and mount fresh FUSE.
	daemon5 := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, "",
		"--fuse-workers=4",
		"--default-scope=container",
	)
	t.Cleanup(func() { daemon5.StopGraceful() })
	waitUntil(t, 15*time.Second, "daemon5 self-healed from dual crash dead mount", func() bool {
		_, err := os.Stat(readyFile)
		return err == nil
	})
	_, stderr5, code5 := runBinary(t, "", "--health-check", "--socket-path="+h.sockPath, "--ready-file="+readyFile, "--runtime-root="+rtRoot)
	if code5 != 0 {
		t.Fatalf("--health-check failed after dual crash recovery: code=%d stderr=%q", code5, stderr5)
	}
	st5, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	finalFusePID := st5.FUSEStatus.PID
	finalHolderPID := findHolderPID(rtRoot)

	// ---- Scenario E: Abnormal crash cleanup (--cleanup after SIGKILL leaves zero orphans) ----
	daemon5.KillAbrupt()
	_ = unix.Kill(finalFusePID, unix.SIGKILL)
	waitUntil(t, 5*time.Second, "finalFusePID dead before crash cleanup", func() bool { return !pidAlive(finalFusePID) })
	// Run --cleanup even when handoff.sock is stale and FUSE is dead while holder is still running!
	cleanupRuntimeRootAndAssertZeroOrphans(t, rtRoot, optDir, finalFusePID, finalHolderPID)
}

func TestE2ELinuxDaemonSIGKILLAndNRIRuntimeRestartRecovery(t *testing.T) {
	requireFullStackLinuxEnv(t)

	h := newNRIRuntimeHarness(t)
	h.Start()

	base := shortTempDir(t, "rv-nrir-")
	rtRoot := filepath.Join(base, "rt")
	optDir := filepath.Join(base, "opt")
	readyFile := filepath.Join(base, "ready")
	metricsAddr := freeLocalAddr(t)

	daemon := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, metricsAddr,
		"--fuse-workers=4",
		"--default-scope=container",
	)
	t.Cleanup(func() {
		daemon.StopGraceful()
		_, _, _ = runBinary(t, "", "--cleanup", "--cleanup-binary", "--runtime-root="+rtRoot, "--opt-dir="+optDir)
	})
	waitUntil(t, 15*time.Second, "initial daemon ready", func() bool { _, err := os.Stat(readyFile); return err == nil })

	// Create two containers (keep + vanish).
	podUID := "44444444-aaaa-bbbb-cccc-000000000001"
	_, keepCg := makeKubeCgroup(t, podUID, "ctr-survive", 256*1024*1024, 200000)
	_, _ = makeKubeCgroup(t, podUID, "ctr-vanish", 256*1024*1024, 100000)

	pod := makePod(podUID, "default", "restart-pod", nil, map[string]string{nri.AnnotationEnable: "true"})
	ctrKeep := makeCtr(pod, "ctr-survive", "keep", 200000, 100000, 0, "")
	ctrVanish := makeCtr(pod, "ctr-vanish", "vanish", 100000, 100000, 0, "")

	ctx := context.Background()
	rKeep, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: pod, Container: ctrKeep})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: pod, Container: ctrVanish}); err != nil {
		t.Fatal(err)
	}
	bundle, rootfs := prepareBundleRootfs(t)
	probe := startContainerProbe(t, keepCg, bundle, rootfs, rKeep.GetAdjust().GetHooks().GetCreateContainer()[0].GetArgs())
	defer probe.Close()

	stBefore, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	origFusePID := stBefore.FUSEStatus.PID
	holderPID := findHolderPID(rtRoot)
	if stBefore.FUSEStatus.RegisteredContainers != 2 {
		t.Fatalf("expected 2 registered containers, got %d", stBefore.FUSEStatus.RegisteredContainers)
	}

	// 1. Simulate containerd/CRI-O restart: stop NRI runtime -> readyFile removed, /healthz 503,
	//    yet existing container's FUSE views keep serving cleanly!
	h.Stop()
	waitUntil(t, 5*time.Second, "readyFile removed when NRI disconnects", func() bool {
		_, err := os.Stat(readyFile)
		return os.IsNotExist(err)
	})
	if hc, _ := httpGetBody(t, daemon.metricsURL+"/healthz"); hc != http.StatusServiceUnavailable {
		t.Fatalf("expected /healthz 503 while NRI disconnected, got %d", hc)
	}
	if mem := probe.Call(probeReq{Op: "read", Path: "proc/meminfo"}); mem.Err != "" || parseMeminfoFieldKB(mem.Data, "MemTotal") != 256*1024 {
		t.Fatalf("container FUSE read failed while NRI disconnected: %+v", mem)
	}

	// Restart NRI runtime with only ctr-survive (ctr-vanish died during outage).
	h.SetSyncState([]*api.PodSandbox{pod}, []*api.Container{ctrKeep})
	h.Start()

	// Daemon reconnects (2s retryDelay in main.go), runs Synchronize, prunes ctr-vanish, restores readyFile!
	waitUntil(t, 12*time.Second, "daemon reconnect and readyFile restore", func() bool {
		_, err := os.Stat(readyFile)
		return err == nil
	})
	if hc, _ := httpGetBody(t, daemon.metricsURL+"/healthz"); hc != http.StatusOK {
		t.Fatalf("expected /healthz 200 after NRI reconnect, got %d", hc)
	}
	stRec, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	if stRec.FUSEStatus.RegisteredContainers != 1 || stRec.FUSEStatus.PID != origFusePID {
		t.Fatalf("after NRI reconnect expected 1 container & same FUSE PID %d, got %+v", origFusePID, stRec.FUSEStatus)
	}

	// 2. Abrupt SIGKILL on the resview-nri daemon process itself (leaving FUSE running and readyFile stale).
	daemon.KillAbrupt()
	// Container views MUST remain uninterrupted while daemon is dead!
	if mem := probe.Call(probeReq{Op: "read", Path: "proc/meminfo"}); mem.Err != "" || parseMeminfoFieldKB(mem.Data, "MemTotal") != 256*1024 {
		t.Fatalf("container FUSE read failed while daemon was SIGKILL'd: %+v", mem)
	}

	// Start replacement daemon -> acquires slab flock, adopts running FUSE without remounting, reconciles!
	daemon2 := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, "",
		"--fuse-workers=4",
		"--default-scope=container",
	)
	t.Cleanup(func() { daemon2.StopGraceful() })
	prevSync := h.syncCount.Load()
	h.WaitSyncCount(prevSync+1, 10*time.Second)
	waitUntil(t, 5*time.Second, "daemon2 readyFile", func() bool { _, err := os.Stat(readyFile); return err == nil })

	stAfter, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	if stAfter.FUSEStatus.PID != origFusePID || stAfter.FUSEStatus.RegisteredContainers != 1 {
		t.Fatalf("daemon restart should adopt live FUSE PID %d without remount, got %+v", origFusePID, stAfter.FUSEStatus)
	}

	probe.Close()
	daemon2.StopGraceful()
	cleanupRuntimeRootAndAssertZeroOrphans(t, rtRoot, optDir, origFusePID, holderPID)
}

func TestE2ELinuxConcurrentMultiContainerIsolationAndTeardown(t *testing.T) {
	requireFullStackLinuxEnv(t)

	h := newNRIRuntimeHarness(t)
	h.Start()

	base := shortTempDir(t, "rv-iso-")
	rtRoot := filepath.Join(base, "rt")
	optDir := filepath.Join(base, "opt")
	readyFile := filepath.Join(base, "ready")

	daemon := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, "",
		"--fuse-workers=8",
		"--default-scope=container",
	)
	t.Cleanup(func() {
		daemon.StopGraceful()
		_, _, _ = runBinary(t, "", "--cleanup", "--cleanup-binary", "--runtime-root="+rtRoot, "--opt-dir="+optDir)
	})
	waitUntil(t, 15*time.Second, "daemon ready", func() bool { _, err := os.Stat(readyFile); return err == nil })

	st0, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	fusePID, holderPID := st0.FUSEStatus.PID, findHolderPID(rtRoot)

	type spec struct {
		podUID string
		ctrID  string
		memMiB int64
		cpus   int
	}
	specs := []spec{
		{"55555555-aaaa-0000-0000-000000000001", "iso-ctr-01", 128, 1},
		{"55555555-aaaa-0000-0000-000000000002", "iso-ctr-02", 256, 2},
		{"55555555-aaaa-0000-0000-000000000003", "iso-ctr-03", 384, 3},
		{"55555555-aaaa-0000-0000-000000000004", "iso-ctr-04", 512, 4},
		{"55555555-aaaa-0000-0000-000000000005", "iso-ctr-05", 192, 1},
		{"55555555-aaaa-0000-0000-000000000006", "iso-ctr-06", 320, 2},
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(specs)*4)
	ctx := context.Background()

	for _, sp := range specs {
		wg.Add(1)
		go func(sp spec) {
			defer wg.Done()
			_, cgDir := makeKubeCgroup(t, sp.podUID, sp.ctrID, sp.memMiB*1024*1024, int64(sp.cpus)*100000)
			pod := makePod(sp.podUID, "default", "iso-"+sp.ctrID, nil, map[string]string{nri.AnnotationEnable: "true"})
			ctr := makeCtr(pod, sp.ctrID, "app", int64(sp.cpus)*100000, 100000, 0, "")
			resp, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: pod, Container: ctr})
			if err != nil {
				errCh <- fmt.Errorf("%s create: %w", sp.ctrID, err)
				return
			}
			bundle, rootfs := prepareBundleRootfs(t)
			probe := startContainerProbe(t, cgDir, bundle, rootfs, resp.GetAdjust().GetHooks().GetCreateContainer()[0].GetArgs())
			defer probe.Close()

			for range 10 {
				mem := probe.Call(probeReq{Op: "read", Path: "proc/meminfo"})
				if mem.Err != "" {
					errCh <- fmt.Errorf("%s meminfo err: %s", sp.ctrID, mem.Err)
					return
				}
				if got := parseMeminfoFieldKB(mem.Data, "MemTotal"); got != sp.memMiB*1024 {
					errCh <- fmt.Errorf("%s MemTotal=%d kB, want %d kB (cross-container leak?)", sp.ctrID, got, sp.memMiB*1024)
					return
				}
				cpu := probe.Call(probeReq{Op: "read", Path: "proc/cpuinfo"})
				if cpu.Err != "" || strings.Count(cpu.Data, "processor\t:") != sp.cpus {
					errCh <- fmt.Errorf("%s cpuinfo count=%d, want %d (err=%s)", sp.ctrID, strings.Count(cpu.Data, "processor\t:"), sp.cpus, cpu.Err)
					return
				}
				online := probe.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/online"})
				wantOnline := "0"
				if sp.cpus > 1 {
					wantOnline = fmt.Sprintf("0-%d", sp.cpus-1)
				}
				if online.Err != "" || strings.TrimSpace(online.Data) != wantOnline {
					errCh <- fmt.Errorf("%s online=%q, want %q (err=%s)", sp.ctrID, strings.TrimSpace(online.Data), wantOnline, online.Err)
					return
				}
			}

			probe.Close()
			if err := h.Adaptation().RemovePodSandbox(ctx, &adaptation.RemovePodSandboxRequest{Pod: pod}); err != nil {
				errCh <- fmt.Errorf("%s remove pod: %w", sp.ctrID, err)
				return
			}
		}(sp)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	stAfter, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	if stAfter.FUSEStatus.RegisteredContainers != 0 || stAfter.FUSEStatus.OpenHandles != 0 {
		t.Fatalf("expected 0 registered containers and 0 open handles after concurrent teardown, got %+v", stAfter.FUSEStatus)
	}
	if stAfter.FUSEStatus.RenderCacheHits == 0 {
		t.Logf("note: renderCacheHits=%d (may be 0 if reads spanned >50ms)", stAfter.FUSEStatus.RenderCacheHits)
	}

	daemon.StopGraceful()
	cleanupRuntimeRootAndAssertZeroOrphans(t, rtRoot, optDir, fusePID, holderPID)
}

func TestE2ELinuxBlockDevicesHostTopologyPodScopeAndLegacyCompat(t *testing.T) {
	requireFullStackLinuxEnv(t)

	h := newNRIRuntimeHarness(t)
	h.Start()

	base := shortTempDir(t, "rv-blk-")
	rtRoot := filepath.Join(base, "rt")
	optDir := filepath.Join(base, "opt")
	readyFile := filepath.Join(base, "ready")

	daemon := startRealDaemon(t, h.sockPath, optDir, rtRoot, readyFile, "",
		"--fuse-workers=4",
		"--default-scope=container",
		"--disk-name-prefix=xv",
		"--priority-mounts=/dev/data-prio",
		"--ignore-mounts=/dev/data-ignored",
	)
	t.Cleanup(func() {
		daemon.StopGraceful()
		_, _, _ = runBinary(t, "", "--cleanup", "--cleanup-binary", "--runtime-root="+rtRoot, "--opt-dir="+optDir)
	})
	waitUntil(t, 15*time.Second, "daemon ready", func() bool { _, err := os.Stat(readyFile); return err == nil })
	st0, _ := queryStatusCLI(t, h.sockPath, readyFile, rtRoot)
	fusePID, holderPID := st0.FUSEStatus.PID, findHolderPID(rtRoot)

	ctx := context.Background()

	// 1. Raw Block devices (ram0=1:0, ram1=1:1, ram2=1:2) + priority/ignore/prefix + topology-mode=host.
	podUID := "66666666-aaaa-bbbb-cccc-000000000001"
	podCg, ctrACg := makeKubeCgroup(t, podUID, "blk-topo-ctr", 256*1024*1024, 200000)
	if err := os.WriteFile(filepath.Join(podCg, "memory.max"), []byte(strconv.FormatInt(512*1024*1024, 10)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pod := makePod(podUID, "default", "blk-topo-pod", nil, map[string]string{
		nri.AnnotationEnable:                        "true",
		nri.AnnotationTopologyModePrefix + "blkapp": "host",
		nri.AnnotationScopePrefix + "podscoped":     "pod",
	})
	ctrA := makeCtr(pod, "blk-topo-ctr", "blkapp", 200000, 100000, 0, "0-1")
	// Attach three Raw Block devices if /sys/dev/block/1:0..1:2 exist.
	hasRamDevs := true
	for _, mm := range []string{"1:0", "1:1", "1:2"} {
		if _, err := os.Stat("/sys/dev/block/" + mm); err != nil {
			hasRamDevs = false
			break
		}
	}
	if hasRamDevs {
		ctrA.Linux.Devices = []*api.LinuxDevice{
			{Path: "/dev/data-regular", Type: "b", Major: 1, Minor: 0},
			{Path: "/dev/data-prio", Type: "b", Major: 1, Minor: 1},
			{Path: "/dev/data-ignored", Type: "b", Major: 1, Minor: 2},
		}
	}
	respA, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: pod, Container: ctrA})
	if err != nil {
		t.Fatalf("CreateContainer(blkapp): %v", err)
	}
	bA, rfA := prepareBundleRootfs(t)
	probeA := startContainerProbe(t, ctrACg, bA, rfA, respA.GetAdjust().GetHooks().GetCreateContainer()[0].GetArgs())
	defer probeA.Close()

	// Verify topology-mode=host renders cpus 0-1 + real topology files.
	if got := strings.TrimSpace(probeA.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/online"}).Data); got != "0-1" {
		t.Fatalf("host-topology online = %q, want 0-1", got)
	}
	if pkg := probeA.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/cpu0/topology/physical_package_id"}); pkg.Err != "" || strings.TrimSpace(pkg.Data) == "" {
		t.Fatalf("host-topology physical_package_id unexpected: %+v", pkg)
	}
	if cpuOut := probeA.Call(probeReq{Op: "read", Path: "proc/cpuinfo"}); cpuOut.Err != "" || strings.Count(cpuOut.Data, "processor\t:") != 2 {
		t.Fatalf("host-topology cpuinfo want 2 CPUs, got err=%q:\n%s", cpuOut.Err, cpuOut.Data)
	}

	if hasRamDevs {
		// xva must be /dev/data-prio (1:1), xvb must be /dev/data-regular (1:0), /dev/data-ignored excluded!
		blkList := probeA.Call(probeReq{Op: "readdir", Path: "sys/block"})
		if blkList.Err != "" || len(blkList.Entries) != 2 || blkList.Entries[0] != "xva" || blkList.Entries[1] != "xvb" {
			t.Fatalf("sys/block entries = %v (err=%s), want [xva xvb]", blkList.Entries, blkList.Err)
		}
		if devA := strings.TrimSpace(probeA.Call(probeReq{Op: "read", Path: "sys/block/xva/dev"}).Data); devA != "1:1" {
			t.Fatalf("sys/block/xva/dev = %q, want 1:1 (priority mount)", devA)
		}
		if devB := strings.TrimSpace(probeA.Call(probeReq{Op: "read", Path: "sys/block/xvb/dev"}).Data); devB != "1:0" {
			t.Fatalf("sys/block/xvb/dev = %q, want 1:0", devB)
		}
		if statA := probeA.Call(probeReq{Op: "read", Path: "sys/block/xva/stat"}); statA.Err != "" || len(strings.Fields(statA.Data)) != 17 {
			t.Fatalf("sys/block/xva/stat invalid: %+v", statA)
		}
		if hwSec := strings.TrimSpace(probeA.Call(probeReq{Op: "read", Path: "sys/block/xva/queue/hw_sector_size"}).Data); hwSec == "" || hwSec == "0" {
			t.Fatalf("sys/block/xva/queue/hw_sector_size = %q", hwSec)
		}
		dsOut := probeA.Call(probeReq{Op: "read", Path: "proc/diskstats"}).Data
		if !strings.Contains(dsOut, " xva ") || !strings.Contains(dsOut, " xvb ") || strings.Contains(dsOut, " xvc ") {
			t.Fatalf("proc/diskstats mismatch:\n%s", dsOut)
		}
		partOut := probeA.Call(probeReq{Op: "read", Path: "proc/partitions"}).Data
		if !strings.Contains(partOut, " xva\n") || !strings.Contains(partOut, " xvb\n") || strings.Contains(partOut, " xvc\n") {
			t.Fatalf("proc/partitions mismatch:\n%s", partOut)
		}
	}

	// 2. Verify scope=pod vs scope=container in the same Pod (Pod memory.max=512MiB, ctrA=256MiB, ctrB unlimited->512MiB).
	_, ctrBCg := makeKubeCgroup(t, podUID, "pod-scoped-ctr", 0, 100000)
	ctrB := makeCtr(pod, "pod-scoped-ctr", "podscoped", 100000, 100000, 0, "")
	respB, err := h.Adaptation().CreateContainer(ctx, &adaptation.CreateContainerRequest{Pod: pod, Container: ctrB})
	if err != nil {
		t.Fatal(err)
	}
	bB, rfB := prepareBundleRootfs(t)
	probeB := startContainerProbe(t, ctrBCg, bB, rfB, respB.GetAdjust().GetHooks().GetCreateContainer()[0].GetArgs())
	defer probeB.Close()

	if gotA := parseMeminfoFieldKB(probeA.Call(probeReq{Op: "read", Path: "proc/meminfo"}).Data, "MemTotal"); gotA != 256*1024 {
		t.Fatalf("container-scoped ctrA MemTotal = %d kB, want 256MiB", gotA)
	}
	if gotB := parseMeminfoFieldKB(probeB.Call(probeReq{Op: "read", Path: "proc/meminfo"}).Data, "MemTotal"); gotB != 512*1024 {
		t.Fatalf("pod-scoped ctrB MemTotal = %d kB, want 512MiB", gotB)
	}

	// 3. Verify legacy v0.2 --pod-key hook fallback + fuse/blockstat-vda overlay compatibility.
	legacyCtrID := "legacy-v02-ctr"
	legacyPodUID := "77777777-aaaa-bbbb-cccc-000000000001"
	_, legacyCg := makeKubeCgroup(t, legacyPodUID, legacyCtrID, 128*1024*1024, 100000)
	legacyViewDir := filepath.Join(rtRoot, "pods", podKeyLegacy(legacyPodUID), fusefs.ContainerKey(legacyCtrID))
	for _, d := range []string{
		filepath.Join(legacyViewDir, "sys-cpu"),
		filepath.Join(legacyViewDir, "sys-block", "vda"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(legacyViewDir, "sys-cpu", "online"), []byte("0\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyViewDir, "sys-block", "vda", "stat"), []byte("0\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	legacyBundle, legacyRootfs := prepareBundleRootfs(t)
	legacyHookArgs := []string{
		filepath.Join(optDir, "bin", "resview-nri"),
		"--oci-hook",
		"--runtime-root=" + rtRoot,
		"--pod-key=" + podKeyLegacy(legacyPodUID),
		"--container-key=" + fusefs.ContainerKey(legacyCtrID),
	}
	legacyProbe := startContainerProbe(t, legacyCg, legacyBundle, legacyRootfs, legacyHookArgs)
	defer legacyProbe.Close()
	if got := parseMeminfoFieldKB(legacyProbe.Call(probeReq{Op: "read", Path: "proc/meminfo"}).Data, "MemTotal"); got != 128*1024 {
		t.Fatalf("legacy v0.2 hook meminfo MemTotal = %d kB, want 128MiB", got)
	}
	if got := strings.TrimSpace(legacyProbe.Call(probeReq{Op: "read", Path: "sys/devices/system/cpu/online"}).Data); got != "0" {
		t.Fatalf("legacy v0.2 hook sys-cpu/online = %q, want 0", got)
	}
	if stat := legacyProbe.Call(probeReq{Op: "read", Path: "sys/block/vda/stat"}); stat.Err != "" || len(strings.Fields(stat.Data)) != 17 {
		t.Fatalf("legacy v0.2 hook blockstat-vda overlay failed: %+v", stat)
	}

	legacyProbe.Close()
	probeB.Close()
	probeA.Close()
	daemon.StopGraceful()
	cleanupRuntimeRootAndAssertZeroOrphans(t, rtRoot, optDir, fusePID, holderPID)
}
