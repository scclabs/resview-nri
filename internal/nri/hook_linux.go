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

package nri

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

type ociHookState struct {
	Bundle string `json:"bundle"`
}

type ociConfig struct {
	Root struct {
		Path string `json:"path"`
	} `json:"root"`
}

// RunOCIHookContainer executes inside the container's mount namespace right after
// runc/crun mounts /proc and /sys and right before overlay-nri's CreateContainer
// hook moves /proc and /sys into the persistent OverlayFS merged root. Running as
// an OCI CreateContainer hook avoids runc v1.2+'s checkProcMount rejection of
// spec.Mounts entries beneath /proc while remaining completely unprivileged
// inside the final container.
func RunOCIHookContainer(stdin io.Reader, runtimeRoot, podKey, ctrKey string) error {
	if runtimeRoot == "" {
		runtimeRoot = DefaultRuntimeRoot
	}
	if !isValidPodKey(podKey) {
		return fmt.Errorf("invalid --pod-key %q", podKey)
	}
	if ctrKey != "" && !isValidContainerKey(ctrKey) {
		return fmt.Errorf("invalid --container-key %q", ctrKey)
	}

	var state ociHookState
	if err := json.NewDecoder(io.LimitReader(stdin, 1<<20)).Decode(&state); err != nil {
		return fmt.Errorf("decode OCI hook state: %w", err)
	}
	if state.Bundle == "" || !filepath.IsAbs(state.Bundle) {
		return fmt.Errorf("OCI hook state has invalid bundle path %q", state.Bundle)
	}
	rootfs, err := resolveBundleRootfs(filepath.Clean(state.Bundle))
	if err != nil {
		return err
	}

	fuseDir := filepath.Join(runtimeRoot, "fuse")
	viewDir := filepath.Join(runtimeRoot, "pods", podKey)
	if ctrKey != "" {
		viewDir = filepath.Join(viewDir, ctrKey)
	}

	manifest, hasManifest := ReadHookManifest(filepath.Join(viewDir, "hook.json"))
	modEnabled := func(name string) bool {
		if !hasManifest || manifest.Modules == nil {
			return true
		}
		return manifest.Modules[name]
	}

	type mountPair struct {
		module      string
		src         string
		dst         string
		optional    bool
		makePrivate bool
	}
	pairs := []mountPair{
		// Dynamic Cgroup v2 FUSE virtual files
		{module: "meminfo", src: filepath.Join(fuseDir, "meminfo"), dst: "proc/meminfo"},
		{module: "cpuinfo", src: filepath.Join(fuseDir, "cpuinfo"), dst: "proc/cpuinfo"},
		{module: "stat", src: filepath.Join(fuseDir, "stat"), dst: "proc/stat"},
		{module: "uptime", src: filepath.Join(fuseDir, "uptime"), dst: "proc/uptime"},
		{module: "loadavg", src: filepath.Join(fuseDir, "loadavg"), dst: "proc/loadavg", optional: true},
		{module: "diskstats", src: filepath.Join(fuseDir, "diskstats"), dst: "proc/diskstats"},
		{module: "swaps", src: filepath.Join(fuseDir, "swaps"), dst: "proc/swaps", optional: true},
		{module: "pressure", src: filepath.Join(fuseDir, "pressure-cpu"), dst: "proc/pressure/cpu", optional: true},
		{module: "pressure", src: filepath.Join(fuseDir, "pressure-memory"), dst: "proc/pressure/memory", optional: true},
		{module: "pressure", src: filepath.Join(fuseDir, "pressure-io"), dst: "proc/pressure/io", optional: true},
		// Static per-container views
		{module: "partitions", src: filepath.Join(viewDir, "partitions"), dst: "proc/partitions", optional: true},
		{module: "sys-cpu", src: filepath.Join(viewDir, "sys-cpu"), dst: "sys/devices/system/cpu"},
		{module: "sys-node", src: filepath.Join(viewDir, "sys-node"), dst: "sys/devices/system/node", optional: true},
		// Isolate sys/block as MS_PRIVATE so child blockstat mounts below never
		// propagate back into runtimeRoot or sibling containers in the same Pod.
		{module: "sys-block", src: filepath.Join(viewDir, "sys-block"), dst: "sys/block", makePrivate: true},
	}

	for _, mp := range pairs {
		if !modEnabled(mp.module) {
			continue
		}
		if err := bindMountNoFollow(rootfs, mp.dst, mp.src, mp.optional, mp.makePrivate); err != nil {
			return err
		}
	}

	// Bind dynamic FUSE /sys/block/<vdev>/stat files for each container-owned block
	// device so modern sysstat `iostat` (>= 12.x) sees live Cgroup v2 IO counters.
	if modEnabled("sys-block") {
		sysBlockViewDir := filepath.Join(viewDir, "sys-block")
		if entries, readErr := os.ReadDir(sysBlockViewDir); readErr == nil {
			for _, e := range entries {
				if !e.IsDir() || !fusefs.IsSafeDevName(e.Name()) {
					continue
				}
				srcStat := filepath.Join(fuseDir, "blockstat-"+e.Name())
				if _, statErr := os.Stat(srcStat); statErr != nil {
					continue
				}
				dstRel := filepath.ToSlash(filepath.Join("sys/block", e.Name(), "stat"))
				if err := bindMountNoFollow(rootfs, dstRel, srcStat, true, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func bindMountNoFollow(rootfs, relDst, src string, optional, makePrivate bool) error {
	const roFlags = unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC

	fd, err := openNoFollowUnderRoot(rootfs, relDst)
	if err != nil {
		if optional && errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("resolve mount target %s under %s: %w", relDst, rootfs, err)
	}
	if optional {
		if _, statErr := os.Stat(src); errors.Is(statErr, os.ErrNotExist) {
			_ = unix.Close(fd)
			return nil
		}
	}
	fdPath := "/proc/self/fd/" + strconv.Itoa(fd)
	bindErr := unix.Mount(src, fdPath, "", unix.MS_BIND, "")
	_ = unix.Close(fd)
	if bindErr != nil {
		if optional && errors.Is(bindErr, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("bind mount %s -> %s: %w", src, filepath.Join(rootfs, relDst), bindErr)
	}

	// Re-open after MS_BIND so the O_PATH fd points to the newly stacked
	// vfsmount rather than the pre-mount underlying dentry.
	postFD, err := openNoFollowUnderRoot(rootfs, relDst)
	if err != nil {
		return fmt.Errorf("reopen mounted target %s under %s: %w", relDst, rootfs, err)
	}
	defer func() { _ = unix.Close(postFD) }()
	postFDPath := "/proc/self/fd/" + strconv.Itoa(postFD)

	if makePrivate {
		// Prevent sub-mounts beneath this bind mount from propagating back into
		// runtimeRoot (which is MS_SHARED).
		if err := unix.Mount("", postFDPath, "", unix.MS_PRIVATE, ""); err != nil {
			return fmt.Errorf("make private %s: %w", filepath.Join(rootfs, relDst), err)
		}
	}
	// Lock mount read-only + nosuid/nodev/noexec. Ignore EPERM only if the
	// underlying mount in a nested userns already enforces locked flags.
	if err := unix.Mount("", postFDPath, "", roFlags, ""); err != nil && !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("remount read-only %s: %w", filepath.Join(rootfs, relDst), err)
	}
	return nil
}

// openNoFollowUnderRoot walks relPath component-by-component starting from rootfs
// with O_NOFOLLOW | O_PATH and verifies via Fstat that no component is a symlink
// (on Linux, O_PATH|O_NOFOLLOW opens the symlink itself instead of returning ELOOP).
func openNoFollowUnderRoot(rootfs, relPath string) (int, error) {
	cleanRel := filepath.Clean(relPath)
	if cleanRel == "." || cleanRel == "/" || strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
		return -1, fmt.Errorf("unsafe relative mount path %q", relPath)
	}
	curFD, err := unix.Open(rootfs, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(cleanRel, string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(curFD)
			return -1, fmt.Errorf("invalid path component %q in %q", part, relPath)
		}
		flags := unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if i < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		nextFD, err := unix.Openat(curFD, part, flags, 0)
		_ = unix.Close(curFD)
		if err != nil {
			return -1, err
		}
		var st unix.Stat_t
		if err := unix.Fstat(nextFD, &st); err != nil {
			_ = unix.Close(nextFD)
			return -1, err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			_ = unix.Close(nextFD)
			return -1, unix.ELOOP
		}
		curFD = nextFD
	}
	return curFD, nil
}

func resolveBundleRootfs(bundle string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(bundle, "config.json"))
	if err != nil {
		return "", fmt.Errorf("read bundle config.json: %w", err)
	}
	var cfg ociConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return "", fmt.Errorf("parse bundle config.json: %w", err)
	}
	if cfg.Root.Path == "" {
		return "", errors.New("bundle config.json has empty root.path")
	}
	if filepath.IsAbs(cfg.Root.Path) {
		return filepath.Clean(cfg.Root.Path), nil
	}
	joined := filepath.Clean(filepath.Join(bundle, cfg.Root.Path))
	if !strings.HasPrefix(joined, bundle+"/") && joined != bundle {
		return "", fmt.Errorf("bundle root.path %q escapes bundle %q", cfg.Root.Path, bundle)
	}
	return joined, nil
}
