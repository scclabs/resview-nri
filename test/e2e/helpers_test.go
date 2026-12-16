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
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/adaptation"
	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"

	"github.com/scclabs/resview-nri/internal/nri"
)

const testBinaryVersion = "e2e-v1.0.0"

var (
	e2eBinaryPath string
	repoRootDir   string
	extraHelpers  = map[string]func() int{}
)

func TestMain(m *testing.M) {
	if mode := os.Getenv("RESVIEW_E2E_HELPER"); mode != "" {
		if fn, ok := extraHelpers[mode]; ok {
			os.Exit(fn())
		}
		switch mode {
		case "slab-lock-holder":
			os.Exit(helperSlabLockHolder())
		case "slab-crash-odd-seq":
			os.Exit(helperSlabCrashOddSeq())
		default:
			fmt.Fprintf(os.Stderr, "unknown RESVIEW_E2E_HELPER=%q\n", mode)
			os.Exit(2)
		}
	}

	root, err := findRepoRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: find repo root: %v\n", err)
		os.Exit(1)
	}
	repoRootDir = root

	if envBin := os.Getenv("RESVIEW_E2E_BIN"); envBin != "" {
		e2eBinaryPath = envBin
		os.Exit(m.Run())
	}

	tmpDir, err := os.MkdirTemp("", "resview-e2e-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: mkdir temp bin dir: %v\n", err)
		os.Exit(1)
	}
	binPath := filepath.Join(tmpDir, "resview-nri")
	buildCmd := exec.Command("go", "build",
		"-ldflags", "-X main.version="+testBinaryVersion,
		"-o", binPath,
		"./cmd/resview-nri",
	)
	buildCmd.Dir = repoRootDir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(tmpDir)
		fmt.Fprintf(os.Stderr, "e2e: build resview-nri binary failed: %v\n%s\n", err, string(out))
		os.Exit(1)
	}
	e2eBinaryPath = binPath

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func findRepoRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for dir := wd; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found above %s", wd)
		}
	}
}

// shortTempDir returns a short temp dir under /tmp so Unix domain sockets never
// hit macOS's 104-byte sun_path limit.
func shortTempDir(t testing.TB, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatalf("MkdirTemp /tmp/%s: %v", prefix, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func runBinary(t testing.TB, stdin string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e2eBinaryPath, args...)
	if stdin != "" {
		cmd.Stdin = bytes.NewBufferString(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err == nil {
		return outBuf.String(), errBuf.String(), 0
	}
	var exitErr *exec.ExitError
	if ok := errorAs(err, &exitErr); ok {
		return outBuf.String(), errBuf.String(), exitErr.ExitCode()
	}
	t.Fatalf("run %s %v: %v", e2eBinaryPath, args, err)
	return "", "", -1
}

func errorAs[T error](err error, target *T) bool {
	if err == nil {
		return false
	}
	if v, ok := err.(T); ok {
		*target = v
		return true
	}
	type unwrapper interface{ Unwrap() error }
	for err != nil {
		if v, ok := err.(T); ok {
			*target = v
			return true
		}
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// nriRuntimeHarness runs a real containerd/nri Adaptation server behind a
// managed Unix-socket proxy so Stop() severs active external plugin connections
// just like a real containerd/CRI-O restart does.
type nriRuntimeHarness struct {
	t          testing.TB
	sockPath   string
	backend    string
	pluginDir  string
	cfgDir     string
	mu         sync.Mutex
	adapt      *adaptation.Adaptation
	proxyLn    net.Listener
	proxyConns map[net.Conn]struct{}
	proxyWG    sync.WaitGroup
	stateMu    sync.Mutex
	pods       []*api.PodSandbox
	containers []*api.Container
	syncCount  atomic.Int32
	syncCh     chan struct{}
}

func newNRIRuntimeHarness(t testing.TB) *nriRuntimeHarness {
	t.Helper()
	dir := shortTempDir(t, "rv-nri-")
	pluginDir := filepath.Join(dir, "plugins")
	cfgDir := filepath.Join(dir, "conf.d")
	for _, d := range []string{pluginDir, cfgDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h := &nriRuntimeHarness{
		t:          t,
		sockPath:   filepath.Join(dir, "nri.sock"),
		backend:    filepath.Join(dir, "nri-be.sock"),
		pluginDir:  pluginDir,
		cfgDir:     cfgDir,
		proxyConns: make(map[net.Conn]struct{}),
		syncCh:     make(chan struct{}, 32),
	}
	t.Cleanup(h.Stop)
	return h
}

func (h *nriRuntimeHarness) SetSyncState(pods []*api.PodSandbox, containers []*api.Container) {
	h.stateMu.Lock()
	h.pods = pods
	h.containers = containers
	h.stateMu.Unlock()
}

func (h *nriRuntimeHarness) Start() {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.adapt != nil {
		return
	}
	_ = os.Remove(h.sockPath)
	_ = os.Remove(h.backend)
	var ready atomic.Bool
	adapt, err := adaptation.New(
		"resview-e2e-runtime",
		"1.0.0",
		func(ctx context.Context, cb adaptation.SyncCB) error {
			h.stateMu.Lock()
			pods := append([]*api.PodSandbox(nil), h.pods...)
			ctrs := append([]*api.Container(nil), h.containers...)
			h.stateMu.Unlock()
			if _, err := cb(ctx, pods, ctrs); err != nil {
				return err
			}
			if ready.Load() {
				h.syncCount.Add(1)
				select {
				case h.syncCh <- struct{}{}:
				default:
				}
			}
			return nil
		},
		func(_ context.Context, _ []*api.ContainerUpdate) ([]*api.ContainerUpdate, error) {
			return nil, nil
		},
		adaptation.WithSocketPath(h.backend),
		adaptation.WithPluginPath(h.pluginDir),
		adaptation.WithPluginConfigPath(h.cfgDir),
	)
	if err != nil {
		h.t.Fatalf("adaptation.New: %v", err)
	}
	if err := adapt.Start(); err != nil {
		h.t.Fatalf("adaptation.Start: %v", err)
	}
	ln, err := net.Listen("unix", h.sockPath)
	if err != nil {
		adapt.Stop()
		h.t.Fatalf("listen proxy %s: %v", h.sockPath, err)
	}
	ready.Store(true)
	h.adapt = adapt
	h.proxyLn = ln
	h.proxyWG.Add(1)
	go h.serveProxy(ln, h.backend)
}

func (h *nriRuntimeHarness) serveProxy(ln net.Listener, backend string) {
	defer h.proxyWG.Done()
	for {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		srv, err := net.DialTimeout("unix", backend, 2*time.Second)
		if err != nil {
			_ = client.Close()
			continue
		}
		h.mu.Lock()
		h.proxyConns[client] = struct{}{}
		h.proxyConns[srv] = struct{}{}
		h.mu.Unlock()

		h.proxyWG.Add(1)
		go func(c1, c2 net.Conn) {
			defer h.proxyWG.Done()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(c2, c1); done <- struct{}{} }()
			go func() { _, _ = io.Copy(c1, c2); done <- struct{}{} }()
			<-done
			_ = c1.Close()
			_ = c2.Close()
			<-done
			h.mu.Lock()
			delete(h.proxyConns, c1)
			delete(h.proxyConns, c2)
			h.mu.Unlock()
		}(client, srv)
	}
}

func (h *nriRuntimeHarness) Stop() {
	h.mu.Lock()
	adapt := h.adapt
	ln := h.proxyLn
	h.adapt = nil
	h.proxyLn = nil
	conns := make([]net.Conn, 0, len(h.proxyConns))
	for c := range h.proxyConns {
		conns = append(conns, c)
	}
	h.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	h.proxyWG.Wait()
	if adapt != nil {
		adapt.Stop()
	}
	_ = os.Remove(h.sockPath)
	_ = os.Remove(h.backend)
}

func (h *nriRuntimeHarness) Adaptation() *adaptation.Adaptation {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.adapt
}

func (h *nriRuntimeHarness) WaitSyncCount(want int32, timeout time.Duration) {
	h.t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for h.syncCount.Load() < want {
		select {
		case <-h.syncCh:
		case <-deadline.C:
			h.t.Fatalf("timed out waiting for NRI Synchronize count >= %d (got %d)", want, h.syncCount.Load())
		}
	}
}

// connectPlugin attaches a real nri.Plugin over the real NRI Unix socket using
// containerd/nri/pkg/stub and waits for Configure+Synchronize to finish.
func connectPlugin(t testing.TB, h *nriRuntimeHarness, p *nri.Plugin) (stub.Stub, <-chan struct{}) {
	t.Helper()
	prevSync := h.syncCount.Load()
	closed := make(chan struct{})
	var closeOnce sync.Once
	s, err := stub.New(p,
		stub.WithPluginName("resview-nri"),
		stub.WithPluginIdx("05"),
		stub.WithSocketPath(h.sockPath),
		stub.WithOnClose(func() {
			closeOnce.Do(func() { close(closed) })
		}),
	)
	if err != nil {
		t.Fatalf("stub.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatalf("stub.Start: %v", err)
	}
	t.Cleanup(func() {
		s.Stop()
	})
	h.WaitSyncCount(prevSync+1, 5*time.Second)
	return s, closed
}

func waitUntil(t testing.TB, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func listenDummyUnixSock(t testing.TB, sockPath string) net.Listener {
	t.Helper()
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	})
	return ln
}
