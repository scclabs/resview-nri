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

// Command resview-nri is a zero-port containerd NRI plugin (index 05) that
// virtualizes container-scoped views for `free`, `lscpu`, `iostat`, `top`, and
// `uptime` without hostPath volumes or privileged business Pods.
//
// The same static binary serves four modes:
//   - default daemon: atomically installs itself to <opt-dir>/bin/resview-nri,
//     ensures the host-detached --serve-fuse server is running (upgrading live
//     via SCM_RIGHTS /dev/fuse handoff), and serves NRI requests on --socket-path.
//   - --serve-fuse: detached host-level read-only FUSE v7 server serving
//     per-caller Cgroup v2 /proc/{meminfo,cpuinfo,stat,uptime,diskstats} and
//     /sys/block/<dev>/stat (blockstat-vd*).
//   - --oci-hook: OCI CreateContainer hook invoked by runc to bind-mount the
//     per-Pod static sysfs/proc views and FUSE virtual files inside the container.
//   - --health-check: verifies NRI socket, daemon readiness file, and FUSE health.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/nri/pkg/stub"

	"github.com/scclabs/resview-nri/internal/fusefs"
	"github.com/scclabs/resview-nri/internal/nri"
)

var version = "dev"

const (
	defaultSocketPath = "/var/run/nri/nri.sock"
	defaultReadyFile  = "/tmp/resview-nri.ready"
	defaultPluginName = "resview-nri"
	defaultPluginIdx  = "05"
)

func main() {
	runtime.LockOSThread()
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("resview-nri", flag.ContinueOnError)
	var (
		ociHook     bool
		serveFuse   bool
		takeover    bool
		healthCheck bool
		showVersion bool
		socketPath  string
		readyFile   string
		pluginName  string
		pluginIdx   string
		optDir      string
		runtimeRoot string
		podKey      string
	)
	fs.BoolVar(&ociHook, "oci-hook", false, "Run as OCI CreateContainer hook (invoked by runc).")
	fs.BoolVar(&serveFuse, "serve-fuse", false, "Run detached host-scoped FUSE server for /proc virtualization.")
	fs.BoolVar(&takeover, "takeover", false, "Take over an existing /dev/fuse fd via SCM_RIGHTS (--serve-fuse mode).")
	fs.BoolVar(&healthCheck, "health-check", false, "Check daemon and FUSE readiness and exit 0 when healthy.")
	fs.BoolVar(&showVersion, "version", false, "Print version and exit.")
	fs.StringVar(&socketPath, "socket-path", defaultSocketPath, "Path to containerd NRI socket.")
	fs.StringVar(&readyFile, "ready-file", defaultReadyFile, "Local readiness file written while connected to NRI.")
	fs.StringVar(&pluginName, "plugin-name", defaultPluginName, "NRI plugin name.")
	fs.StringVar(&pluginIdx, "plugin-idx", defaultPluginIdx, "NRI plugin index (two digits, before 10-overlay-nri).")
	fs.StringVar(&optDir, "opt-dir", nri.DefaultHostOptDir, "Host directory where static resview-nri binary is installed.")
	fs.StringVar(&runtimeRoot, "runtime-root", nri.DefaultRuntimeRoot, "Host runtime directory for FUSE mount, static sysfs views, and state.")
	fs.StringVar(&podKey, "pod-key", "", "Per-Pod key (--oci-hook mode).")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if showVersion {
		fmt.Println(version)
		return 0
	}
	if healthCheck {
		return runHealthCheck(socketPath, readyFile, runtimeRoot)
	}
	if ociHook {
		//nolint:staticcheck // non-Linux stub always returns an error
		if err := nri.RunOCIHook(os.Stdin, runtimeRoot, podKey); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "resview-nri --oci-hook: %v\n", err)
			return 1
		}
		return 0
	}
	if serveFuse {
		log.SetFlags(log.LstdFlags | log.LUTC)
		//nolint:staticcheck // non-Linux stub always returns an error
		if err := fusefs.RunDetachedFuse(runtimeRoot, version, takeover, log.Printf); err != nil {
			log.Printf("resview-nri --serve-fuse failed: %v", err)
			return 1
		}
		return 0
	}
	return runDaemon(socketPath, readyFile, pluginName, pluginIdx, optDir, runtimeRoot)
}

func runHealthCheck(socketPath, readyFile, runtimeRoot string) int {
	if _, err := os.Stat(readyFile); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "resview-nri not ready: %v\n", err)
		return 1
	}
	fi, err := os.Stat(socketPath)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "resview-nri NRI socket missing: %v\n", err)
		return 1
	}
	if fi.Mode()&os.ModeSocket == 0 {
		_, _ = fmt.Fprintf(os.Stderr, "resview-nri path is not a unix socket: %s\n", socketPath)
		return 1
	}
	if _, err := os.Stat(filepath.Join(runtimeRoot, "fuse", "meminfo")); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "resview-nri FUSE meminfo unhealthy: %v\n", err)
		return 1
	}
	return 0
}

func runDaemon(socketPath, readyFile, pluginName, pluginIdx, optDir, runtimeRoot string) int {
	log.SetFlags(log.LstdFlags | log.LUTC)

	hostBin := filepath.Join(optDir, "bin", "resview-nri")
	if err := installSelf(hostBin); err != nil {
		log.Printf("Failed to install resview-nri binary to %s: %v", hostBin, err)
		return 1
	}
	log.Printf("Installed resview-nri binary path=%s version=%s", hostBin, version)

	//nolint:staticcheck // non-Linux stub always returns an error
	if err := fusefs.EnsureSharedDir(runtimeRoot); err != nil {
		log.Printf("Failed to prepare shared runtime root %s: %v", runtimeRoot, err)
		return 1
	}
	//nolint:staticcheck // non-Linux stub always returns an error
	if err := fusefs.EnsureFuseDaemon(hostBin, runtimeRoot, version, log.Printf); err != nil {
		log.Printf("Failed to start detached FUSE server: %v", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	defer func() { _ = os.Remove(readyFile) }()

	hostSysCPU := "/proc/1/root/sys/devices/system/cpu"
	if _, err := os.Stat(hostSysCPU); err != nil {
		hostSysCPU = "/sys/devices/system/cpu"
	}

	p := &nri.Plugin{
		RuntimeRoot: runtimeRoot,
		HookPath:    hostBin,
		HostSysCPU:  hostSysCPU,
		Logf:        log.Printf,
	}

	// Reconnect loop survives containerd restarts without exiting the DaemonSet.
	for {
		_ = os.Remove(readyFile)
		closed := make(chan struct{})
		var closeOnce sync.Once
		s, err := stub.New(p,
			stub.WithPluginName(pluginName),
			stub.WithPluginIdx(pluginIdx),
			stub.WithSocketPath(socketPath),
			stub.WithOnClose(func() {
				log.Printf("NRI connection closed; will reconnect")
				closeOnce.Do(func() { close(closed) })
			}),
		)
		if err != nil {
			log.Printf("Failed to create NRI stub (socket=%s): %v", socketPath, err)
			if !sleepOrDone(ctx, 2*time.Second) {
				return 0
			}
			continue
		}

		runErr := make(chan error, 1)
		go func() {
			runErr <- s.Run(ctx)
		}()

		if err := os.WriteFile(readyFile, []byte(version+"\n"), 0o644); err != nil {
			log.Printf("Warning: could not write ready file %s: %v", readyFile, err)
		}
		log.Printf("Registered NRI plugin %s-%s on %s", pluginIdx, pluginName, socketPath)

		select {
		case <-ctx.Done():
			s.Stop()
			return 0
		case err := <-runErr:
			if ctx.Err() != nil {
				return 0
			}
			log.Printf("NRI stub exited: %v; reconnecting", err)
		case <-closed:
			if ctx.Err() != nil {
				return 0
			}
			s.Stop()
		}
		if !sleepOrDone(ctx, 2*time.Second) {
			return 0
		}
	}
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

func installSelf(dst string) error {
	dstDir := filepath.Dir(dst)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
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
		if dstFI, err2 := os.Stat(dst); err2 == nil && os.SameFile(srcFI, dstFI) {
			return nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.CreateTemp(dstDir, filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := out.Name()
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
