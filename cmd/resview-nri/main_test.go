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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scclabs/resview-nri/internal/fusefs"
	"github.com/scclabs/resview-nri/internal/nri"
)

func TestParseCLIFlagsAndBuildConfigs(t *testing.T) {
	args := []string{
		"--socket-path=/run/nri/nri.sock",
		"--opt-dir=/opt/custom",
		"--runtime-root=/run/custom",
		"--plugin-name=custom-resview",
		"--plugin-idx=06",
		"--log-level=debug",
		"--log-format=json",
		"--fuse-workers=8",
		"--disable-loadavg",
		"--default-enabled",
		"--include-namespaces=ns1, ns2",
		"--exclude-namespaces=kube-system,kube-public",
		"--pod-label-selector=app=worker,tier=compute",
		"--default-scope=container",
		"--cpu-rounding=floor",
		"--cpu-fallback-requests",
		"--topology-mode=host",
		"--disabled-modules=swaps,pressure",
		"--priority-mounts=/mnt/fast,/mnt/slow",
		"--ignore-mounts=/mnt/ignored",
		"--metrics-addr=:9402",
	}
	var errBuf bytes.Buffer
	cfg, err := parseCLIFlags(args, &errBuf)
	if err != nil {
		t.Fatalf("parseCLIFlags: %v (%s)", err, errBuf.String())
	}
	policy, blockCfg, err := buildConfigs(cfg)
	if err != nil {
		t.Fatalf("buildConfigs: %v", err)
	}
	if !policy.DefaultEnabled ||
		len(policy.IncludeNamespaces) != 2 || policy.IncludeNamespaces[1] != "ns2" ||
		len(policy.ExcludeNamespaces) != 2 ||
		policy.PodLabelSelector["app"] != "worker" || policy.PodLabelSelector["tier"] != "compute" ||
		policy.DefaultScope != fusefs.ViewScopeContainer ||
		policy.CPURounding != fusefs.CPURoundingFloor ||
		!policy.CPUFallbackRequests ||
		policy.TopologyMode != "host" ||
		len(policy.DisabledModules) != 3 || !slices.Contains(policy.DisabledModules, "loadavg") {
		t.Fatalf("unexpected policy config: %+v", policy)
	}
	if len(blockCfg.PriorityMounts) != 2 || blockCfg.PriorityMounts[0] != "/mnt/fast" ||
		len(blockCfg.IgnoreMounts) != 1 || blockCfg.IgnoreMounts[0] != "/mnt/ignored" ||
		blockCfg.DiskNamePrefix != "vd" {
		t.Fatalf("unexpected block config: %+v", blockCfg)
	}

	// Default --priority-mounts keeps DefaultBlockConfig when omitted.
	cfgDefault, err := parseCLIFlags([]string{}, &errBuf)
	if err != nil {
		t.Fatalf("parseCLIFlags default: %v", err)
	}
	_, defaultBlock, err := buildConfigs(cfgDefault)
	if err != nil {
		t.Fatalf("buildConfigs default: %v", err)
	}
	if len(defaultBlock.PriorityMounts) != 0 || defaultBlock.DiskNamePrefix != "vd" {
		t.Fatalf("expected generic DefaultBlockConfig, got %+v", defaultBlock)
	}
	defaultPolicy, _, _ := buildConfigs(cfgDefault)
	if defaultPolicy.DefaultScope != fusefs.ViewScopeContainer ||
		!slices.Equal(defaultPolicy.ExcludeNamespaces, []string{"kube-system", "kube-public", "kube-node-lease"}) {
		t.Fatalf("unexpected default policy: %+v", defaultPolicy)
	}

	// Invalid --disabled-modules / --disk-name-prefix fail validation.
	for _, bad := range [][]string{{"--disabled-modules=nosuch"}, {"--disk-name-prefix=../x"}} {
		if c, err := parseCLIFlags(bad, &errBuf); err == nil {
			if _, _, err := buildConfigs(c); err == nil {
				t.Fatalf("expected %v to be rejected", bad)
			}
		}
	}

	// Invalid --pod-label-selector fails with exit code 2.
	var outBuf bytes.Buffer
	errBuf.Reset()
	code := runWithIO([]string{"--pod-label-selector=malformed"}, strings.NewReader(""), &outBuf, &errBuf, defaultRuntimeDeps())
	if code != 2 {
		t.Fatalf("expected exit 2 for malformed selector, got %d", code)
	}
}

func listenTempUnixSocket(t *testing.T, dir string) string {
	t.Helper()
	sockPath := filepath.Join(dir, "n.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		// macOS sun_path is capped at 104 bytes; fall back to short /tmp dir if needed.
		shortDir, mkErr := os.MkdirTemp("/tmp", "rv-")
		if mkErr != nil {
			t.Fatalf("listen unix %s: %v", sockPath, err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
		sockPath = filepath.Join(shortDir, "n.sock")
		ln, err = net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix %s: %v", sockPath, err)
		}
	}
	t.Cleanup(func() { _ = ln.Close() })
	return sockPath
}

func TestRunHealthCheck(t *testing.T) {
	dir := t.TempDir()
	readyFile := filepath.Join(dir, "ready")
	rtRoot := filepath.Join(dir, "rt")
	fuseDir := filepath.Join(rtRoot, "fuse")
	if err := os.MkdirAll(fuseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sockPath := listenTempUnixSocket(t, dir)

	pingAlive := true
	deps := runtimeDeps{
		pingHandoff: func(string) (string, bool) { return version, pingAlive },
	}
	var errOut bytes.Buffer

	// 1. Missing readyFile -> 1.
	if code := runHealthCheck(sockPath, readyFile, rtRoot, &errOut, deps); code != 1 {
		t.Fatalf("missing readyFile code=%d, want 1", code)
	}
	if err := os.WriteFile(readyFile, []byte("dev\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Non-socket path -> 1.
	notSock := filepath.Join(dir, "regular")
	_ = os.WriteFile(notSock, []byte("x"), 0o644)
	if code := runHealthCheck(notSock, readyFile, rtRoot, &errOut, deps); code != 1 {
		t.Fatalf("non-socket code=%d, want 1", code)
	}

	// 3. Missing fuse/meminfo -> 1.
	if code := runHealthCheck(sockPath, readyFile, rtRoot, &errOut, deps); code != 1 {
		t.Fatalf("missing fuse/meminfo code=%d, want 1", code)
	}
	_ = os.WriteFile(filepath.Join(fuseDir, "meminfo"), []byte("MemTotal: 1024 kB\n"), 0o444)

	// 4. Unresponsive handoff.sock -> 1 (even if fuse/meminfo cached).
	pingAlive = false
	if code := runHealthCheck(sockPath, readyFile, rtRoot, &errOut, deps); code != 1 {
		t.Fatalf("unresponsive handoff code=%d, want 1", code)
	}

	// 5. All healthy -> 0.
	pingAlive = true
	if code := runHealthCheck(sockPath, readyFile, rtRoot, &errOut, deps); code != 0 {
		t.Fatalf("healthy check code=%d, want 0 (%s)", code, errOut.String())
	}
}

func TestRunStatusAndDelegatedModes(t *testing.T) {
	dir := t.TempDir()
	readyFile := filepath.Join(dir, "ready")
	_ = os.WriteFile(readyFile, []byte("0.2.0\n"), 0o644)
	sockPath := listenTempUnixSocket(t, dir)
	rtRoot := filepath.Join(dir, "rt")

	var cleanupCalled bool
	var hookPod, hookCtr string
	var hookArgsGot nri.HookArgs
	var fuseOptsGot fusefs.FuseOptions
	deps := runtimeDeps{
		queryStatus: func(string) (*fusefs.ServerStatus, error) {
			return &fusefs.ServerStatus{
				Version:        "0.2.0",
				PID:            42,
				Workers:        8,
				TotalRequests:  100,
				LoadAvgEnabled: true,
				NodeRequests:   map[string]uint64{"meminfo": 70, "loadavg": 30},
			}, nil
		},
		cleanup: func(runtimeRoot, hostBin string, removeBinary bool, _ func(string, ...any)) error {
			cleanupCalled = runtimeRoot == rtRoot && strings.HasSuffix(hostBin, filepath.Join("bin", "resview-nri")) && removeBinary
			return nil
		},
		runOCIHook: func(_ io.Reader, args nri.HookArgs) error {
			hookPod = args.LegacyPodKey
			hookCtr = args.ContainerKey
			hookArgsGot = args
			return nil
		},
		serveFuse: func(_ string, _ string, takeover bool, opts fusefs.FuseOptions, _ func(string, ...any)) error {
			if !takeover {
				return errors.New("expected takeover")
			}
			fuseOptsGot = opts
			return nil
		},
	}

	var out, errOut bytes.Buffer
	code := runWithIO([]string{"--status", "--socket-path=" + sockPath, "--ready-file=" + readyFile, "--runtime-root=" + rtRoot}, strings.NewReader(""), &out, &errOut, deps)
	if code != 0 {
		t.Fatalf("--status code=%d, stderr=%s", code, errOut.String())
	}
	var rep statusReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode --status JSON: %v\n%s", err, out.String())
	}
	if !rep.NRIReady || !rep.NRISocket || !rep.FUSEAlive || rep.FUSEStatus == nil || rep.FUSEStatus.Workers != 8 {
		t.Fatalf("unexpected statusReport: %+v", rep)
	}

	// Status when FUSE unreachable returns exit 1 with JSON payload.
	out.Reset()
	depsDown := deps
	depsDown.queryStatus = func(string) (*fusefs.ServerStatus, error) { return nil, errors.New("dial failed") }
	if code := runWithIO([]string{"--status", "--socket-path=" + sockPath, "--ready-file=" + readyFile, "--runtime-root=" + rtRoot}, strings.NewReader(""), &out, &errOut, depsDown); code != 1 {
		t.Fatalf("expected --status down exit 1, got %d", code)
	}

	// Cleanup delegation.
	if code := runWithIO([]string{"--cleanup", "--cleanup-binary", "--runtime-root=" + rtRoot, "--opt-dir=" + filepath.Join(dir, "opt")}, strings.NewReader(""), &out, &errOut, deps); code != 0 || !cleanupCalled {
		t.Fatalf("--cleanup failed: code=%d called=%v", code, cleanupCalled)
	}

	// OCI hook delegation with --container-key.
	if code := runWithIO([]string{"--oci-hook", "--runtime-root=" + rtRoot, "--pod-key=p-0123456789abcdef", "--container-key=c-fedcba9876543210"}, strings.NewReader("{}"), &out, &errOut, deps); code != 0 || hookPod != "p-0123456789abcdef" || hookCtr != "c-fedcba9876543210" {
		t.Fatalf("--oci-hook failed: code=%d pod=%q ctr=%q", code, hookPod, hookCtr)
	}
	if hookArgsGot.HasModules || hookArgsGot.RuntimeRoot != rtRoot {
		t.Fatalf("unexpected hook args: %+v", hookArgsGot)
	}
	if code := runWithIO([]string{"--oci-hook", "--runtime-root=" + rtRoot, "--container-key=c-fedcba9876543210", "--modules=0x3"}, strings.NewReader("{}"), &out, &errOut, deps); code != 0 || !hookArgsGot.HasModules || hookArgsGot.Modules != 3 || hookArgsGot.LegacyPodKey != "" {
		t.Fatalf("--oci-hook --modules failed: code=%d args=%+v", code, hookArgsGot)
	}
	if code := runWithIO([]string{"--oci-hook", "--runtime-root=" + rtRoot, "--container-key=c-fedcba9876543210", "--modules=zz"}, strings.NewReader("{}"), &out, &errOut, deps); code == 0 {
		t.Fatalf("expected invalid --modules to fail")
	}

	// Serve FUSE delegation passes options.
	if code := runWithIO([]string{"--serve-fuse", "--takeover", "--fuse-workers=6", "--disable-loadavg", "--default-scope=container", "--runtime-root=" + rtRoot}, strings.NewReader(""), &out, &errOut, deps); code != 0 {
		t.Fatalf("--serve-fuse failed: code=%d", code)
	}
	if fuseOptsGot.Workers != 6 || !fuseOptsGot.DisableLoadAvg || fuseOptsGot.DefaultScope != fusefs.ViewScopeContainer {
		t.Fatalf("unexpected FuseOptions passed to --serve-fuse: %+v", fuseOptsGot)
	}
}

func TestPrometheusMetricsAndHealthz(t *testing.T) {
	dir := t.TempDir()
	readyFile := filepath.Join(dir, "ready")
	fuseDir := filepath.Join(dir, "fuse")
	_ = os.MkdirAll(fuseDir, 0o755)
	_ = os.WriteFile(readyFile, []byte("0.2.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(fuseDir, "meminfo"), []byte("MemTotal: 1024 kB\n"), 0o444)

	metrics := &nri.PluginMetrics{}
	metrics.CreateContainer.Store(3)
	metrics.UpdateContainer.Store(1)
	metrics.RemoveContainer.Store(1)
	metrics.RemovePod.Store(1)
	metrics.Errors.Store(2)

	deps := runtimeDeps{
		pingHandoff: func(string) (string, bool) { return "0.2.0", true },
		queryStatus: func(string) (*fusefs.ServerStatus, error) {
			return &fusefs.ServerStatus{
				Version:               "0.2.0",
				PID:                   123,
				UptimeSeconds:         12.5,
				Workers:               4,
				OpenHandles:           2,
				TotalRequests:         50,
				TotalErrors:           1,
				EACCESErrors:          1,
				EMFILEErrors:          0,
				TrackedLoadAvgCgroups: 3,
				RegisteredContainers:  2,
				NodeRequests: map[string]uint64{
					"meminfo": 40,
					"cpuinfo": 10,
				},
			}, nil
		},
	}

	srv := newMetricsHTTPServer("127.0.0.1:0", dir, readyFile, metrics, deps)
	if srv.ReadHeaderTimeout != 5*time.Second {
		t.Fatalf("ReadHeaderTimeout = %v, want 5s", srv.ReadHeaderTimeout)
	}

	mux := newMetricsMux(dir, readyFile, metrics, deps)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"resview_nri_create_container_total 3",
		"resview_nri_update_container_total 1",
		"resview_nri_remove_container_total 1",
		"resview_nri_remove_pod_total 1",
		"resview_nri_errors_total 2",
		"resview_nri_fuse_up 1",
		"resview_nri_fuse_requests_total 50",
		`resview_nri_fuse_node_requests_total{node="cpuinfo"} 10`,
		`resview_nri_fuse_node_requests_total{node="meminfo"} 40`,
		"resview_nri_fuse_registered_containers 2",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/metrics missing %q in:\n%s", want, body)
		}
	}

	hRec := httptest.NewRecorder()
	mux.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hRec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d body=%s", hRec.Code, hRec.Body.String())
	}

	// Verify down FUSE state renders resview_nri_fuse_up 0 and /healthz 503.
	depsDown := runtimeDeps{
		pingHandoff: func(string) (string, bool) { return "", false },
		queryStatus: func(string) (*fusefs.ServerStatus, error) { return nil, errors.New("down") },
	}
	muxDown := newMetricsMux(dir, readyFile, metrics, depsDown)
	recDown := httptest.NewRecorder()
	muxDown.ServeHTTP(recDown, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(recDown.Body.String(), "resview_nri_fuse_up 0\n") {
		t.Fatalf("expected resview_nri_fuse_up 0, got:\n%s", recDown.Body.String())
	}
	hRecDown := httptest.NewRecorder()
	muxDown.ServeHTTP(hRecDown, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hRecDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /healthz 503 when FUSE down, got %d", hRecDown.Code)
	}
}

func TestInstallSelfTrustedDir(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := checkTrustedDir(base); err != nil {
		t.Skipf("temp dir ancestors not trusted on this host: %v", err)
	}

	// Happy path: install, then idempotent reinstall.
	dst := filepath.Join(base, "opt", "bin", "resview-nri")
	if err := installSelf(dst); err != nil {
		t.Fatalf("installSelf: %v", err)
	}
	fi, err := os.Lstat(dst)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o755 {
		t.Fatalf("installed binary: fi=%v err=%v", fi, err)
	}
	if err := installSelf(dst); err != nil {
		t.Fatalf("reinstall: %v", err)
	}

	// World-writable (non-sticky) directory is rejected.
	ww := filepath.Join(base, "ww")
	if err := os.Mkdir(ww, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ww, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := installSelf(filepath.Join(ww, "bin", "resview-nri")); err == nil {
		t.Fatalf("expected world-writable ancestor to be rejected")
	}
	// Sticky world-writable (like /tmp) is accepted.
	if err := os.Chmod(ww, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := checkTrustedDir(ww); err != nil {
		t.Fatalf("sticky dir rejected: %v", err)
	}

	// Symlinked ancestor is rejected.
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(base, "opt"), link); err != nil {
		t.Fatal(err)
	}
	if err := checkTrustedDir(filepath.Join(link, "bin")); err == nil {
		t.Fatalf("expected symlinked ancestor to be rejected")
	}
}

type fakeNRIStub struct {
	startFn func(context.Context) error
	done    chan struct{}
	once    sync.Once
}

func (f *fakeNRIStub) Start(ctx context.Context) error { return f.startFn(ctx) }
func (f *fakeNRIStub) Wait()                           { <-f.done }
func (f *fakeNRIStub) Stop()                           { f.once.Do(func() { close(f.done) }) }

func TestRunNRIReconnectLoopReadyFileSequencing(t *testing.T) {
	dir := t.TempDir()
	readyFile := filepath.Join(dir, "resview-nri.ready")
	cfg := cliConfig{
		readyFile:  readyFile,
		pluginName: "resview-nri",
		pluginIdx:  "05",
		socketPath: filepath.Join(dir, "nri.sock"),
	}
	logger := newLogger("error", "text", io.Discard)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	startEntered := make(chan struct{})
	allowStartFinish := make(chan struct{})
	readyObserved := make(chan struct{})

	attempt := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		runNRIReconnectLoop(ctx, cfg, func(_ func()) (nriStub, error) {
			attempt++
			cur := attempt
			st := &fakeNRIStub{done: make(chan struct{})}
			st.startFn = func(_ context.Context) error {
				if cur == 1 {
					// First attempt fails (e.g. Configure/Synchronize error): readyFile must NOT exist.
					if _, err := os.Stat(readyFile); err == nil {
						t.Errorf("readyFile existed before Start succeeded")
					}
					return errors.New("synchronize failed")
				}
				close(startEntered)
				<-allowStartFinish
				return nil
			}
			if cur == 2 {
				go func() {
					// Wait until readyFile appears AFTER allowStartFinish is closed, then stop.
					deadline := time.Now().Add(2 * time.Second)
					for time.Now().Before(deadline) {
						if _, err := os.Stat(readyFile); err == nil {
							close(readyObserved)
							cancel()
							return
						}
						time.Sleep(5 * time.Millisecond)
					}
				}()
			}
			return st, nil
		}, 10*time.Millisecond, logger)
	}()

	<-startEntered
	// While Start (Configure + Synchronize) is still in flight, readyFile MUST NOT exist yet.
	if _, err := os.Stat(readyFile); !os.IsNotExist(err) {
		t.Fatalf("readyFile written prematurely while Start in progress: err=%v", err)
	}
	close(allowStartFinish)

	select {
	case <-readyObserved:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for readyFile after Start succeeded")
	}
	<-done
	if _, err := os.Stat(readyFile); !os.IsNotExist(err) {
		t.Fatalf("expected readyFile removed on shutdown, err=%v", err)
	}
}
