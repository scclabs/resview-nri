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

// Command resview-nri is a zero-port containerd and CRI-O NRI plugin that
// virtualizes container-scoped views for `free`, `lscpu`, `nproc`, `iostat`,
// `top`, `uptime`, `/proc/loadavg`, `/proc/swaps`, and `/proc/pressure/*`
// without hostPath volumes or privileged workload Pods.
//
// The same static binary serves six modes:
//   - default daemon: atomically installs itself to <opt-dir>/bin/resview-nri,
//     opens the shared state.slab table, ensures the host-detached --serve-fuse
//     server is running (upgrading live via SCM_RIGHTS /dev/fuse handoff), runs
//     a FUSE health watchdog, and serves NRI requests on --socket-path (plus the
//     --metrics-addr HTTP server when set).
//   - --serve-fuse: detached host-level read-only FUSE v7 server serving
//     per-caller cgroup v2 /proc files and per-container sysfs/partitions views.
//   - --oci-hook: OCI CreateContainer hook invoked by runc/crun to bind-mount
//     the FUSE views into the container.
//   - --health-check: verifies NRI readiness file, socket, FUSE handoff ping,
//     and FUSE meminfo health.
//   - --status: queries live FUSE server status and NRI status as JSON.
//   - --cleanup: shuts down FUSE, unmounts mounts, cleans runtime state, and
//     optionally removes the installed host binary (--cleanup-binary).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/nri/pkg/stub"
	"slices"

	"github.com/scclabs/resview-nri/internal/fusefs"
	"github.com/scclabs/resview-nri/internal/nri"
)

var version = "dev"

const (
	defaultSocketPath       = "/var/run/nri/nri.sock"
	defaultReadyFile        = "/tmp/resview-nri.ready"
	defaultPluginName       = "resview-nri"
	defaultPluginIdx        = "05"
	defaultFuseWatchdogTick = 30 * time.Second
	slabLockTimeout         = 30 * time.Second

	defaultExcludeNamespaces = "kube-system,kube-public,kube-node-lease"
)

type cliConfig struct {
	ociHook             bool
	serveFuse           bool
	holdFuseFD          bool
	takeover            bool
	healthCheck         bool
	status              bool
	cleanup             bool
	cleanupBinary       bool
	showVersion         bool
	socketPath          string
	readyFile           string
	pluginName          string
	pluginIdx           string
	optDir              string
	runtimeRoot         string
	podKey              string
	containerKey        string
	modules             string
	fuseWorkers         int
	disableLoadAvg      bool
	defaultEnabled      bool
	includeNamespaces   string
	excludeNamespaces   string
	podLabelSelector    string
	defaultScope        string
	cpuRounding         string
	cpuFallbackRequests bool
	topologyMode        string
	disabledModules     string
	priorityMounts      string
	allowHostRootMounts string
	ignoreMounts        string
	diskNamePrefix      string
	logLevel            string
	logFormat           string
	metricsAddr         string
}

type runtimeDeps struct {
	pingHandoff func(sockPath string) (string, bool)
	queryStatus func(sockPath string) (*fusefs.ServerStatus, error)
	cleanup     func(runtimeRoot, hostBin string, removeBinary bool, logf func(string, ...any)) error
	runOCIHook  func(stdin io.Reader, args nri.HookArgs) error
	serveFuse   func(runtimeRoot, ver string, takeover bool, opts fusefs.FuseOptions, logf func(string, ...any)) error
	holdFuseFD  func(runtimeRoot string, logf func(string, ...any)) error
}

func defaultRuntimeDeps() runtimeDeps {
	return runtimeDeps{
		pingHandoff: fusefs.PingHandoff,
		queryStatus: fusefs.QueryStatus,
		cleanup:     fusefs.CleanupRuntime,
		runOCIHook:  nri.RunOCIHook,
		serveFuse:   fusefs.RunDetachedFuse,
		holdFuseFD:  fusefs.RunFuseHolder,
	}
}

type statusReport struct {
	Version    string               `json:"version"`
	NRIReady   bool                 `json:"nriReady"`
	NRISocket  bool                 `json:"nriSocket"`
	FUSEAlive  bool                 `json:"fuseAlive"`
	FUSEError  string               `json:"fuseError,omitempty"`
	FUSEStatus *fusefs.ServerStatus `json:"fuseStatus,omitempty"`
}

func main() {
	runtime.LockOSThread()
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	return runWithIO(args, os.Stdin, os.Stdout, os.Stderr, defaultRuntimeDeps())
}

func parseCLIFlags(args []string, errOut io.Writer) (cliConfig, error) {
	var cfg cliConfig
	fs := flag.NewFlagSet("resview-nri", flag.ContinueOnError)
	fs.SetOutput(errOut)

	fs.BoolVar(&cfg.ociHook, "oci-hook", false, "Run as OCI CreateContainer hook (invoked by runc/crun).")
	fs.BoolVar(&cfg.serveFuse, "serve-fuse", false, "Run detached host-scoped FUSE server for /proc virtualization.")
	fs.BoolVar(&cfg.holdFuseFD, "hold-fuse-fd", false, "Run detached FUSE /dev/fuse FD escrow holder for crash recovery.")
	fs.BoolVar(&cfg.takeover, "takeover", false, "Take over an existing /dev/fuse fd via SCM_RIGHTS (--serve-fuse mode).")
	fs.BoolVar(&cfg.healthCheck, "health-check", false, "Check daemon and FUSE readiness and exit 0 when healthy.")
	fs.BoolVar(&cfg.status, "status", false, "Query live FUSE server status and NRI readiness and print JSON.")
	fs.BoolVar(&cfg.cleanup, "cleanup", false, "Shut down detached FUSE server, unmount FUSE, and clean runtime state.")
	fs.BoolVar(&cfg.cleanupBinary, "cleanup-binary", false, "With --cleanup, also remove installed binary under --opt-dir.")
	fs.BoolVar(&cfg.showVersion, "version", false, "Print version and exit.")

	fs.StringVar(&cfg.socketPath, "socket-path", defaultSocketPath, "Path to containerd or CRI-O NRI socket.")
	fs.StringVar(&cfg.readyFile, "ready-file", defaultReadyFile, "Local readiness file written while connected to NRI.")
	fs.StringVar(&cfg.pluginName, "plugin-name", defaultPluginName, "NRI plugin name.")
	fs.StringVar(&cfg.pluginIdx, "plugin-idx", defaultPluginIdx, "NRI plugin index (two digits; keep it before mount-rewriting plugins).")
	fs.StringVar(&cfg.optDir, "opt-dir", nri.DefaultHostOptDir, "Host directory where static resview-nri binary is installed.")
	fs.StringVar(&cfg.runtimeRoot, "runtime-root", nri.DefaultRuntimeRoot, "Host runtime directory for the FUSE mount, state.slab, and handoff.sock.")
	fs.StringVar(&cfg.containerKey, "container-key", "", "Per-container key (--oci-hook mode).")
	fs.StringVar(&cfg.modules, "modules", "", "Enabled module mask as 0x-prefixed hex (--oci-hook mode).")
	fs.StringVar(&cfg.podKey, "pod-key", "", "Deprecated: per-Pod key passed by hooks injected by v0.2 (--oci-hook mode).")

	fs.IntVar(&cfg.fuseWorkers, "fuse-workers", 4, "Number of concurrent FUSE worker goroutines (clamped 1..32).")
	fs.BoolVar(&cfg.disableLoadAvg, "disable-loadavg", false, "Shorthand for adding loadavg to --disabled-modules (also stops EWMA sampling).")

	fs.BoolVar(&cfg.defaultEnabled, "default-enabled", false, "Enable virtualization by default for Pods matching policy filters.")
	fs.StringVar(&cfg.includeNamespaces, "include-namespaces", "", "Comma-separated namespace allowlist for policy matching.")
	fs.StringVar(&cfg.excludeNamespaces, "exclude-namespaces", defaultExcludeNamespaces, "Comma-separated namespace denylist for policy matching (empty excludes nothing).")
	fs.StringVar(&cfg.podLabelSelector, "pod-label-selector", "", "Comma-separated key=value Pod label selector filter.")
	fs.StringVar(&cfg.defaultScope, "default-scope", string(fusefs.ViewScopeContainer), "Default view scope (container or pod).")
	fs.StringVar(&cfg.cpuRounding, "cpu-rounding", string(fusefs.CPURoundingCeil), "Default fractional CPU quota rounding (ceil, round, or floor).")
	fs.BoolVar(&cfg.cpuFallbackRequests, "cpu-fallback-requests", false, "Fall back to CPU requests when CPU limit is unset.")
	fs.StringVar(&cfg.topologyMode, "topology-mode", "virtual", "Default sysfs CPU/NUMA topology mode (virtual or host).")
	fs.StringVar(&cfg.disabledModules, "disabled-modules", "", "Comma-separated virtualization modules disabled by default ("+strings.Join(fusefs.ModuleNames(), ",")+").")

	fs.StringVar(&cfg.priorityMounts, "priority-mounts", "", "Comma-separated mount destinations named first (<prefix>a, <prefix>b, ...).")
	fs.StringVar(&cfg.allowHostRootMounts, "allow-host-root-mounts", "", "Comma-separated mount destinations allowed to expose the host root disk.")
	fs.StringVar(&cfg.ignoreMounts, "ignore-mounts", "", "Comma-separated mount destinations excluded from block device discovery.")
	fs.StringVar(&cfg.diskNamePrefix, "disk-name-prefix", "vd", "Virtual block device name prefix.")

	fs.StringVar(&cfg.logLevel, "log-level", "info", "Log verbosity level (debug, info, warn, error).")
	fs.StringVar(&cfg.logFormat, "log-format", "text", "Log output format (text or json).")
	fs.StringVar(&cfg.metricsAddr, "metrics-addr", "", "Optional HTTP listen address for Prometheus /metrics (disabled when empty).")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if !fusefs.IsSafeDiskPrefix(cfg.diskNamePrefix) {
		err := fmt.Errorf("invalid --disk-name-prefix %q", cfg.diskNamePrefix)
		_, _ = fmt.Fprintln(errOut, err)
		return cfg, err
	}
	for _, m := range splitCSV(cfg.disabledModules) {
		if _, ok := fusefs.ModuleByName(m); !ok {
			err := fmt.Errorf("unknown module %q in --disabled-modules", m)
			_, _ = fmt.Fprintln(errOut, err)
			return cfg, err
		}
	}
	return cfg, nil
}

func runWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer, deps runtimeDeps) int {
	cfg, err := parseCLIFlags(args, stderr)
	if err != nil {
		return 2
	}
	if cfg.showVersion {
		_, _ = fmt.Fprintln(stdout, version)
		return 0
	}

	logger := newLogger(cfg.logLevel, cfg.logFormat, stderr)
	logf := func(format string, a ...any) {
		logger.Info(fmt.Sprintf(format, a...))
	}

	if cfg.healthCheck {
		return runHealthCheck(cfg.socketPath, cfg.readyFile, cfg.runtimeRoot, stderr, deps)
	}
	if cfg.status {
		return runStatus(cfg.socketPath, cfg.readyFile, cfg.runtimeRoot, stdout, deps)
	}
	if cfg.cleanup {
		hostBin := filepath.Join(cfg.optDir, "bin", "resview-nri")
		if err := deps.cleanup(cfg.runtimeRoot, hostBin, cfg.cleanupBinary, logf); err != nil {
			logger.Error("cleanup failed", "err", err)
			return 1
		}
		return 0
	}
	if cfg.ociHook {
		hookArgs := nri.HookArgs{
			RuntimeRoot:  cfg.runtimeRoot,
			ContainerKey: cfg.containerKey,
			LegacyPodKey: cfg.podKey,
		}
		if cfg.modules != "" {
			mods, ok := fusefs.ParseModulesHex(cfg.modules)
			if !ok {
				_, _ = fmt.Fprintf(stderr, "resview-nri --oci-hook: invalid --modules %q\n", cfg.modules)
				return 1
			}
			hookArgs.Modules, hookArgs.HasModules = mods, true
		}
		if err := deps.runOCIHook(stdin, hookArgs); err != nil {
			_, _ = fmt.Fprintf(stderr, "resview-nri --oci-hook: %v\n", err)
			return 1
		}
		return 0
	}

	disabled := disabledModules(cfg)
	fuseOpts := fusefs.FuseOptions{
		Workers:        cfg.fuseWorkers,
		DisableLoadAvg: !fusefs.DisableModules(fusefs.ModAll, disabled).Has(fusefs.ModLoadAvg),
		DefaultScope:   fusefs.ParseViewScope(cfg.defaultScope),
	}
	if cfg.holdFuseFD {
		if err := deps.holdFuseFD(cfg.runtimeRoot, logf); err != nil {
			logger.Error("resview-nri --hold-fuse-fd failed", "err", err)
			return 1
		}
		return 0
	}
	if cfg.serveFuse {
		if err := deps.serveFuse(cfg.runtimeRoot, version, cfg.takeover, fuseOpts, logf); err != nil {
			logger.Error("resview-nri --serve-fuse failed", "err", err)
			return 1
		}
		return 0
	}

	policy, blockCfg, err := buildConfigs(cfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "resview-nri invalid configuration: %v\n", err)
		return 2
	}
	return runDaemon(cfg, policy, blockCfg, fuseOpts, logger, logf)
}

func buildConfigs(cfg cliConfig) (nri.PolicyConfig, nri.BlockConfig, error) {
	labelSel, err := parseLabelSelector(cfg.podLabelSelector)
	if err != nil {
		return nri.PolicyConfig{}, nri.BlockConfig{}, err
	}
	topoMode := "virtual"
	if strings.EqualFold(strings.TrimSpace(cfg.topologyMode), "host") {
		topoMode = "host"
	}
	policy := nri.PolicyConfig{
		DefaultEnabled:      cfg.defaultEnabled,
		IncludeNamespaces:   splitCSV(cfg.includeNamespaces),
		ExcludeNamespaces:   splitCSV(cfg.excludeNamespaces),
		PodLabelSelector:    labelSel,
		DefaultScope:        fusefs.ParseViewScope(cfg.defaultScope),
		CPURounding:         fusefs.ParseCPURounding(cfg.cpuRounding),
		CPUFallbackRequests: cfg.cpuFallbackRequests,
		TopologyMode:        topoMode,
		DisabledModules:     disabledModules(cfg),
	}
	blockCfg := nri.BlockConfig{
		PriorityMounts:      splitCSV(cfg.priorityMounts),
		AllowHostRootMounts: splitCSV(cfg.allowHostRootMounts),
		IgnoreMounts:        splitCSV(cfg.ignoreMounts),
		DiskNamePrefix:      cfg.diskNamePrefix,
	}
	return policy, blockCfg, nil
}

// disabledModules merges --disabled-modules with the --disable-loadavg shorthand.
func disabledModules(cfg cliConfig) []string {
	mods := splitCSV(cfg.disabledModules)
	if cfg.disableLoadAvg && !slices.Contains(mods, "loadavg") {
		mods = append(mods, "loadavg")
	}
	return mods
}

func newLogger(levelStr, formatStr string, w io.Writer) *slog.Logger {
	var level slog.Level
	switch strings.ToLower(strings.TrimSpace(levelStr)) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: level}
	var handler slog.Handler
	if strings.EqualFold(strings.TrimSpace(formatStr), "json") {
		handler = slog.NewJSONHandler(w, opts)
	} else {
		handler = slog.NewTextHandler(w, opts)
	}
	logger := slog.New(handler)
	slog.SetDefault(logger)
	return logger
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseLabelSelector(s string) (map[string]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	out := make(map[string]string)
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid pod label selector entry %q (expected key=value)", part)
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func checkNRISocket(socketPath string) error {
	fi, err := os.Stat(socketPath)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("path is not a unix socket: %s", socketPath)
	}
	return nil
}

func runHealthCheck(socketPath, readyFile, runtimeRoot string, errOut io.Writer, deps runtimeDeps) int {
	if _, err := os.Stat(readyFile); err != nil {
		_, _ = fmt.Fprintf(errOut, "resview-nri not ready: %v\n", err)
		return 1
	}
	if err := checkNRISocket(socketPath); err != nil {
		_, _ = fmt.Fprintf(errOut, "resview-nri NRI socket unhealthy: %v\n", err)
		return 1
	}
	handoffSock := filepath.Join(runtimeRoot, "handoff.sock")
	if _, alive := deps.pingHandoff(handoffSock); !alive {
		_, _ = fmt.Fprintf(errOut, "resview-nri FUSE handoff socket unresponsive: %s\n", handoffSock)
		return 1
	}
	if _, err := os.Stat(filepath.Join(runtimeRoot, "fuse", "meminfo")); err != nil {
		_, _ = fmt.Fprintf(errOut, "resview-nri FUSE meminfo unhealthy: %v\n", err)
		return 1
	}
	return 0
}

func runStatus(socketPath, readyFile, runtimeRoot string, out io.Writer, deps runtimeDeps) int {
	_, readyErr := os.Stat(readyFile)
	sockErr := checkNRISocket(socketPath)
	st, err := deps.queryStatus(filepath.Join(runtimeRoot, "handoff.sock"))
	report := statusReport{
		Version:   version,
		NRIReady:  readyErr == nil,
		NRISocket: sockErr == nil,
		FUSEAlive: err == nil && st != nil,
	}
	if err != nil {
		report.FUSEError = err.Error()
	} else {
		report.FUSEStatus = st
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)
	if !report.FUSEAlive {
		return 1
	}
	return 0
}

func runDaemon(
	cfg cliConfig,
	policy nri.PolicyConfig,
	blockCfg nri.BlockConfig,
	fuseOpts fusefs.FuseOptions,
	logger *slog.Logger,
	logf func(string, ...any),
) int {
	hostBin := filepath.Join(cfg.optDir, "bin", "resview-nri")
	if err := installSelf(hostBin); err != nil {
		logger.Error("failed to install resview-nri binary", "path", hostBin, "err", err)
		return 1
	}
	logger.Info("installed resview-nri binary", "path", hostBin, "version", version)

	//nolint:staticcheck // non-Linux stub always returns an error
	if err := fusefs.EnsureSharedDir(cfg.runtimeRoot); err != nil {
		logger.Error("failed to prepare shared runtime root", "runtimeRoot", cfg.runtimeRoot, "err", err)
		return 1
	}

	// The slab must exist before the FUSE server maps it; the exclusive lock
	// also keeps a lingering old daemon from writing concurrently.
	slab, err := fusefs.OpenSlabWriter(filepath.Join(cfg.runtimeRoot, fusefs.SlabFileName), slabLockTimeout)
	if err != nil {
		logger.Error("failed to open state slab", "runtimeRoot", cfg.runtimeRoot, "err", err)
		return 1
	}
	defer slab.Close()

	var fuseMu sync.Mutex
	fuseMu.Lock()
	//nolint:staticcheck // non-Linux stub always returns an error
	ensureErr := fusefs.EnsureFuseDaemon(hostBin, cfg.runtimeRoot, version, fuseOpts, logf)
	fuseMu.Unlock()
	if ensureErr != nil {
		logger.Error("failed to start detached FUSE server", "err", ensureErr)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	defer func() { _ = os.Remove(cfg.readyFile) }()

	metrics := &nri.PluginMetrics{}

	p := &nri.Plugin{
		RuntimeRoot: cfg.runtimeRoot,
		HookPath:    hostBin,
		Slab:        slab,
		Policy:      policy,
		BlockCfg:    blockCfg,
		Metrics:     metrics,
		Logf:        logf,
	}

	var bgWG sync.WaitGroup

	// Watchdog periodically verifies the detached FUSE daemon is alive via
	// handoff.sock (bypassing the 60s FUSE dentry cache) and self-heals if needed.
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		runFuseWatchdog(ctx, hostBin, cfg.runtimeRoot, fuseOpts, &fuseMu, logger, logf)
	}()

	var metricsSrv *http.Server
	if addr := strings.TrimSpace(cfg.metricsAddr); addr != "" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			logger.Error("failed to listen on metrics-addr", "addr", addr, "err", err)
			stop()
			bgWG.Wait()
			return 1
		}
		metricsSrv = newMetricsHTTPServer(addr, cfg.runtimeRoot, cfg.readyFile, metrics, defaultRuntimeDeps())
		logger.Info("serving Prometheus metrics", "addr", ln.Addr().String())
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			if err := metricsSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("metrics server exited unexpectedly", "err", err)
			}
		}()
	}

	shutdownAll := func() {
		stop()
		if metricsSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = metricsSrv.Shutdown(shutCtx)
			cancel()
		}
		bgWG.Wait()
	}

	// Reconnect loop survives containerd/CRI-O restarts without exiting the DaemonSet.
	runNRIReconnectLoop(ctx, cfg, func(onClose func()) (nriStub, error) {
		return stub.New(p,
			stub.WithPluginName(cfg.pluginName),
			stub.WithPluginIdx(cfg.pluginIdx),
			stub.WithSocketPath(cfg.socketPath),
			stub.WithOnClose(onClose),
		)
	}, 2*time.Second, logger)
	shutdownAll()
	return 0
}

type nriStub interface {
	Start(context.Context) error
	Wait()
	Stop()
}

func runNRIReconnectLoop(
	ctx context.Context,
	cfg cliConfig,
	newStub func(onClose func()) (nriStub, error),
	retryDelay time.Duration,
	logger *slog.Logger,
) {
	for {
		_ = os.Remove(cfg.readyFile)
		closed := make(chan struct{})
		var closeOnce sync.Once
		s, err := newStub(func() {
			logger.Warn("NRI connection closed; will reconnect")
			closeOnce.Do(func() { close(closed) })
		})
		if err != nil {
			logger.Warn("failed to create NRI stub", "socket", cfg.socketPath, "err", err)
			if !sleepOrDone(ctx, retryDelay) {
				return
			}
			continue
		}

		// Start registers the plugin and runs Configure + Synchronize synchronously;
		// only mark --ready-file ready after both succeed.
		if err := s.Start(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.Warn("failed to start NRI plugin; will retry", "socket", cfg.socketPath, "err", err)
			if !sleepOrDone(ctx, retryDelay) {
				return
			}
			continue
		}

		if err := os.WriteFile(cfg.readyFile, []byte(version+"\n"), 0o644); err != nil {
			logger.Warn("could not write ready file", "path", cfg.readyFile, "err", err)
		}
		logger.Info("registered NRI plugin", "idx", cfg.pluginIdx, "name", cfg.pluginName, "socket", cfg.socketPath)

		waitDone := make(chan struct{})
		go func() {
			s.Wait()
			close(waitDone)
		}()

		select {
		case <-ctx.Done():
			s.Stop()
			<-waitDone
			_ = os.Remove(cfg.readyFile)
			return
		case <-waitDone:
			if ctx.Err() != nil {
				_ = os.Remove(cfg.readyFile)
				return
			}
			s.Stop()
			logger.Warn("NRI stub exited; reconnecting")
		case <-closed:
			s.Stop()
			<-waitDone
			if ctx.Err() != nil {
				_ = os.Remove(cfg.readyFile)
				return
			}
		}
		_ = os.Remove(cfg.readyFile)
		if !sleepOrDone(ctx, retryDelay) {
			return
		}
	}
}

func runFuseWatchdog(
	ctx context.Context,
	hostBin, runtimeRoot string,
	fuseOpts fusefs.FuseOptions,
	fuseMu *sync.Mutex,
	logger *slog.Logger,
	logf func(string, ...any),
) {
	ticker := time.NewTicker(defaultFuseWatchdogTick)
	defer ticker.Stop()
	handoffSock := filepath.Join(runtimeRoot, "handoff.sock")
	holderSock := filepath.Join(runtimeRoot, fusefs.HolderSockName)
	fuseDir := filepath.Join(runtimeRoot, "fuse")

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			st, statusErr := fusefs.QueryStatus(handoffSock)
			var mountOK, holderOK bool
			if statusErr == nil && fusefs.StatusMatchesConfig(st, version, fuseOpts) {
				mountOK = fusefs.IsFuseMountHealthy(fuseDir)
				holderOK = fusefs.HolderHasFD(holderSock)
				if mountOK && holderOK {
					continue
				}
			}
			var runningVer string
			if st != nil {
				runningVer = st.Version
			}
			logger.Warn("FUSE watchdog detected unhealthy or out-of-sync server or holder; healing",
				"alive", statusErr == nil, "mountHealthy", mountOK, "holderHasFD", holderOK,
				"runningVersion", runningVer, "expectedVersion", version,
				"statusErr", statusErr)
			fuseMu.Lock()
			//nolint:staticcheck // non-Linux stub always returns an error
			err := fusefs.EnsureFuseDaemon(hostBin, runtimeRoot, version, fuseOpts, logf)
			fuseMu.Unlock()
			if err != nil {
				logger.Error("FUSE watchdog heal failed", "err", err)
			}
		}
	}
}

func newMetricsHTTPServer(addr, runtimeRoot, readyFile string, metrics *nri.PluginMetrics, deps runtimeDeps) *http.Server {
	mux := newMetricsMux(runtimeRoot, readyFile, metrics, deps)
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
}

func newMetricsMux(runtimeRoot, readyFile string, metrics *nri.PluginMetrics, deps runtimeDeps) *http.ServeMux {
	mux := http.NewServeMux()
	handoffSock := filepath.Join(runtimeRoot, "handoff.sock")
	meminfoPath := filepath.Join(runtimeRoot, "fuse", "meminfo")

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		st, err := deps.queryStatus(handoffSock)
		fuseUp := err == nil && st != nil
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = io.WriteString(w, renderPrometheusMetrics(metrics, st, fuseUp))
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := os.Stat(readyFile); err != nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		if _, alive := deps.pingHandoff(handoffSock); !alive {
			http.Error(w, "fuse handoff unavailable", http.StatusServiceUnavailable)
			return
		}
		if _, err := os.Stat(meminfoPath); err != nil {
			http.Error(w, "fuse meminfo unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	return mux
}

func renderPrometheusMetrics(metrics *nri.PluginMetrics, st *fusefs.ServerStatus, fuseUp bool) string {
	var b strings.Builder
	var createCnt, updateCnt, removeCtrCnt, removePodCnt, errCnt uint64
	if metrics != nil {
		createCnt = metrics.CreateContainer.Load()
		updateCnt = metrics.UpdateContainer.Load()
		removeCtrCnt = metrics.RemoveContainer.Load()
		removePodCnt = metrics.RemovePod.Load()
		errCnt = metrics.Errors.Load()
	}

	writeMetric := func(name, typ, help, val string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n%s %s\n", name, help, name, typ, name, val)
	}
	writeMetric("resview_nri_create_container_total", "counter", "Total NRI CreateContainer callbacks.", fmt.Sprintf("%d", createCnt))
	writeMetric("resview_nri_update_container_total", "counter", "Total NRI UpdateContainer callbacks.", fmt.Sprintf("%d", updateCnt))
	writeMetric("resview_nri_remove_container_total", "counter", "Total NRI RemoveContainer callbacks.", fmt.Sprintf("%d", removeCtrCnt))
	writeMetric("resview_nri_remove_pod_total", "counter", "Total NRI RemovePodSandbox callbacks.", fmt.Sprintf("%d", removePodCnt))
	writeMetric("resview_nri_errors_total", "counter", "Total NRI plugin handler errors.", fmt.Sprintf("%d", errCnt))

	upVal := "0"
	if fuseUp && st != nil {
		upVal = "1"
	}
	writeMetric("resview_nri_fuse_up", "gauge", "Whether the detached FUSE daemon is reachable via handoff.sock (1 = up, 0 = down).", upVal)
	if !fuseUp || st == nil {
		return b.String()
	}

	writeMetric("resview_nri_fuse_uptime_seconds", "gauge", "FUSE daemon uptime in seconds.", fmt.Sprintf("%.3f", st.UptimeSeconds))
	writeMetric("resview_nri_fuse_workers", "gauge", "Configured FUSE worker goroutines.", fmt.Sprintf("%d", st.Workers))
	writeMetric("resview_nri_fuse_open_handles", "gauge", "Current open FUSE file handles.", fmt.Sprintf("%d", st.OpenHandles))
	writeMetric("resview_nri_fuse_requests_total", "counter", "Total FUSE requests processed.", fmt.Sprintf("%d", st.TotalRequests))
	writeMetric("resview_nri_fuse_errors_total", "counter", "Total FUSE error replies.", fmt.Sprintf("%d", st.TotalErrors))
	writeMetric("resview_nri_fuse_eacces_errors_total", "counter", "Total FUSE EACCES fail-closed replies.", fmt.Sprintf("%d", st.EACCESErrors))
	writeMetric("resview_nri_fuse_emfile_errors_total", "counter", "Total FUSE EMFILE handle limit rejections.", fmt.Sprintf("%d", st.EMFILEErrors))
	writeMetric("resview_nri_fuse_tracked_loadavg_cgroups", "gauge", "Currently tracked loadavg cgroups.", fmt.Sprintf("%d", st.TrackedLoadAvgCgroups))
	writeMetric("resview_nri_fuse_registered_containers", "gauge", "Containers registered in state.slab.", fmt.Sprintf("%d", st.RegisteredContainers))
	writeMetric("resview_nri_fuse_slab_capacity", "gauge", "Allocated state.slab slots.", fmt.Sprintf("%d", st.SlabCapacity))
	writeMetric("resview_nri_fuse_render_cache_hits_total", "counter", "FUSE reads served from the 50ms render cache.", fmt.Sprintf("%d", st.RenderCacheHits))
	capsVal := "0"
	if st.CapabilitiesDropped {
		capsVal = "1"
	}
	writeMetric("resview_nri_fuse_capabilities_dropped", "gauge", "Whether the FUSE server dropped all capabilities except CAP_DAC_READ_SEARCH.", capsVal)

	if len(st.NodeRequests) > 0 {
		nodes := make([]string, 0, len(st.NodeRequests))
		for k := range st.NodeRequests {
			nodes = append(nodes, k)
		}
		sort.Strings(nodes)
		b.WriteString("# HELP resview_nri_fuse_node_requests_total Total FUSE read requests per virtual node.\n")
		b.WriteString("# TYPE resview_nri_fuse_node_requests_total counter\n")
		for _, n := range nodes {
			escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(n)
			fmt.Fprintf(&b, "resview_nri_fuse_node_requests_total{node=\"%s\"} %d\n", escaped, st.NodeRequests[n])
		}
	}
	return b.String()
}

func sleepOrDone(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// installSelf atomically installs the running binary at dst. The target
// directory and its parents must not be group/world writable or owned by a
// non-root user other than us, so an unprivileged host user cannot swap the
// binary that runc executes as the OCI hook.
func installSelf(dst string) error {
	dstDir := filepath.Dir(dst)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	if err := checkTrustedDir(dstDir); err != nil {
		return err
	}
	src, err := os.Executable()
	if err != nil {
		return err
	}
	if src == dst {
		return nil
	}
	if srcFI, err1 := os.Stat(src); err1 == nil {
		if dstFI, err2 := os.Lstat(dst); err2 == nil && dstFI.Mode().IsRegular() && os.SameFile(srcFI, dstFI) {
			return nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	var out *os.File
	var tmpName string
	for i := 0; ; i++ {
		tmpName = filepath.Join(dstDir, fmt.Sprintf(".%s.tmp-%d-%d", filepath.Base(dst), os.Getpid(), i))
		out, err = os.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || i >= 16 {
			return err
		}
	}
	cleanup := func() {
		_ = out.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := io.Copy(out, in); err != nil {
		cleanup()
		return err
	}
	if err := out.Chmod(0o755); err != nil {
		cleanup()
		return err
	}
	if err := out.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, dst)
}

// checkTrustedDir verifies dir and all its ancestors are real directories
// owned by root (or the current user) without group/other write permission.
func checkTrustedDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	euid := os.Geteuid()
	for p := abs; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("install path component %s is not a directory", p)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if int(st.Uid) != 0 && int(st.Uid) != euid {
				return fmt.Errorf("install path component %s is owned by uid %d", p, st.Uid)
			}
		}
		if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("install path component %s is group/world writable (%v)", p, fi.Mode().Perm())
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}
