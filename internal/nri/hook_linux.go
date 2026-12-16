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

// hookMount is one bind mount performed by the OCI hook.
type hookMount struct {
	module      fusefs.Modules
	src         string
	dst         string // relative to the container rootfs
	skipMissing bool   // tolerate a missing source or target
	makePrivate bool
}

// RunOCIHook executes inside the container's mount namespace right after
// runc/crun mounts /proc and /sys and before pivot_root. Running as an OCI
// CreateContainer hook avoids runc v1.2+'s checkProcMount rejection of
// spec.Mounts entries beneath /proc while remaining unprivileged inside the
// final container. Every view is a read-only bind mount of the shared FUSE
// filesystem; nothing is written to the host.
func RunOCIHook(stdin io.Reader, args HookArgs) error {
	root := args.RuntimeRoot
	if root == "" {
		root = DefaultRuntimeRoot
	}
	if !isValidContainerKey(args.ContainerKey) {
		return fmt.Errorf("invalid --container-key %q", args.ContainerKey)
	}
	if args.LegacyPodKey != "" && !isValidPodKey(args.LegacyPodKey) {
		return fmt.Errorf("invalid --pod-key %q", args.LegacyPodKey)
	}
	mods := fusefs.ModAll
	if args.HasModules {
		mods = args.Modules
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

	for _, m := range hookMounts(root, args) {
		if mods&m.module == 0 {
			continue
		}
		if err := bindMountBeneath(rootfs, m); err != nil {
			return err
		}
	}
	return nil
}

// hookMounts returns the bind mounts for a container. Containers created by a
// v0.2 plugin (LegacyPodKey set) whose record is not in the FUSE tree use their
// static per-container tmpfs view instead.
func hookMounts(root string, args HookArgs) []hookMount {
	fuseDir := filepath.Join(root, "fuse")
	viewDir := filepath.Join(fuseDir, "c", args.ContainerKey)
	legacy := false
	if args.LegacyPodKey != "" {
		if _, err := os.Stat(viewDir); err != nil {
			viewDir = filepath.Join(root, "pods", args.LegacyPodKey, args.ContainerKey)
			legacy = true
		}
	}
	ms := []hookMount{
		{module: fusefs.ModMeminfo, src: filepath.Join(fuseDir, "meminfo"), dst: "proc/meminfo"},
		{module: fusefs.ModCPUInfo, src: filepath.Join(fuseDir, "cpuinfo"), dst: "proc/cpuinfo"},
		{module: fusefs.ModStat, src: filepath.Join(fuseDir, "stat"), dst: "proc/stat"},
		{module: fusefs.ModUptime, src: filepath.Join(fuseDir, "uptime"), dst: "proc/uptime"},
		{module: fusefs.ModLoadAvg, src: filepath.Join(fuseDir, "loadavg"), dst: "proc/loadavg", skipMissing: true},
		{module: fusefs.ModDiskstats, src: filepath.Join(fuseDir, "diskstats"), dst: "proc/diskstats"},
		{module: fusefs.ModSwaps, src: filepath.Join(fuseDir, "swaps"), dst: "proc/swaps", skipMissing: true},
		{module: fusefs.ModPressure, src: filepath.Join(fuseDir, "pressure-cpu"), dst: "proc/pressure/cpu", skipMissing: true},
		{module: fusefs.ModPressure, src: filepath.Join(fuseDir, "pressure-memory"), dst: "proc/pressure/memory", skipMissing: true},
		{module: fusefs.ModPressure, src: filepath.Join(fuseDir, "pressure-io"), dst: "proc/pressure/io", skipMissing: true},
		{module: fusefs.ModPartitions, src: filepath.Join(viewDir, "partitions"), dst: "proc/partitions", skipMissing: true},
		{module: fusefs.ModSysCPU, src: filepath.Join(viewDir, "sys-cpu"), dst: "sys/devices/system/cpu", skipMissing: legacy},
		{module: fusefs.ModSysNode, src: filepath.Join(viewDir, "sys-node"), dst: "sys/devices/system/node", skipMissing: true},
		{module: fusefs.ModSysBlock, src: filepath.Join(viewDir, "sys-block"), dst: "sys/block", skipMissing: legacy, makePrivate: legacy},
	}
	if !legacy {
		return ms
	}
	// v0.2 static sys-block views overlay a live FUSE stat file per disk.
	entries, _ := os.ReadDir(filepath.Join(viewDir, "sys-block"))
	for _, e := range entries {
		if !e.IsDir() || !fusefs.IsSafeDevName(e.Name()) {
			continue
		}
		ms = append(ms, hookMount{
			module:      fusefs.ModSysBlock,
			src:         filepath.Join(fuseDir, "blockstat-"+e.Name()),
			dst:         "sys/block/" + e.Name() + "/stat",
			skipMissing: true,
		})
	}
	return ms
}

func bindMountBeneath(rootfs string, m hookMount) error {
	const roFlags = unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC

	if m.skipMissing {
		if _, err := os.Stat(m.src); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	fd, err := openBeneath(rootfs, m.dst)
	if err != nil {
		if m.skipMissing && errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("resolve mount target %s under %s: %w", m.dst, rootfs, err)
	}
	bindErr := unix.Mount(m.src, "/proc/self/fd/"+strconv.Itoa(fd), "", unix.MS_BIND, "")
	_ = unix.Close(fd)
	if bindErr != nil {
		if m.skipMissing && errors.Is(bindErr, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("bind mount %s -> %s: %w", m.src, filepath.Join(rootfs, m.dst), bindErr)
	}

	// Re-open after MS_BIND so the O_PATH fd refers to the new mount rather
	// than the dentry underneath it.
	postFD, err := openBeneath(rootfs, m.dst)
	if err != nil {
		return fmt.Errorf("reopen mounted target %s under %s: %w", m.dst, rootfs, err)
	}
	defer func() { _ = unix.Close(postFD) }()
	postPath := "/proc/self/fd/" + strconv.Itoa(postFD)
	if m.makePrivate {
		// Keep per-disk sub-mounts from propagating back into runtimeRoot.
		if err := unix.Mount("", postPath, "", unix.MS_PRIVATE, ""); err != nil {
			return fmt.Errorf("make private %s: %w", filepath.Join(rootfs, m.dst), err)
		}
	}
	// Lock read-only + nosuid/nodev/noexec. EPERM means a nested user
	// namespace already locked the flags.
	if err := unix.Mount("", postPath, "", roFlags, ""); err != nil && !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("remount read-only %s: %w", filepath.Join(rootfs, m.dst), err)
	}
	return nil
}

// openBeneath opens relPath under rootfs as an O_PATH fd without following any
// symlink (a malicious image may plant /proc or /sys symlinks to host paths).
// It uses openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)
// and falls back to a component-wise O_NOFOLLOW walk on kernels without it.
func openBeneath(rootfs, relPath string) (int, error) {
	cleanRel := filepath.Clean(relPath)
	if cleanRel == "." || strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
		return -1, fmt.Errorf("unsafe relative mount path %q", relPath)
	}
	rootFD, err := unix.Open(rootfs, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(rootFD) }()
	// No O_NOFOLLOW: with O_PATH it would return the trailing symlink itself,
	// whereas RESOLVE_NO_SYMLINKS fails it with ELOOP.
	fd, err := unix.Openat2(rootFD, cleanRel, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	switch {
	case err == nil:
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT == unix.S_IFLNK {
			_ = unix.Close(fd)
			return -1, unix.ELOOP
		}
		return fd, nil
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EPERM), errors.Is(err, unix.E2BIG):
		return openNoFollowWalk(rootFD, cleanRel)
	default:
		return -1, err
	}
}

// openNoFollowWalk resolves cleanRel component by component with
// O_PATH|O_NOFOLLOW, rejecting symlinks (O_PATH|O_NOFOLLOW opens a symlink
// itself instead of failing with ELOOP).
func openNoFollowWalk(rootFD int, cleanRel string) (int, error) {
	curFD, err := unix.Dup(rootFD)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(cleanRel, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(curFD)
			return -1, fmt.Errorf("invalid path component %q in %q", part, cleanRel)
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
	raw, err := readFileNoFollow(filepath.Join(bundle, "config.json"), 16<<20)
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
	var rootfs string
	if filepath.IsAbs(cfg.Root.Path) {
		rootfs = filepath.Clean(cfg.Root.Path)
	} else {
		joined := filepath.Clean(filepath.Join(bundle, cfg.Root.Path))
		if !strings.HasPrefix(joined, bundle+"/") && joined != bundle {
			return "", fmt.Errorf("bundle root.path %q escapes bundle %q", cfg.Root.Path, bundle)
		}
		rootfs = joined
	}
	if rootfs == "/" || sameHostRootInode(rootfs) {
		return "", fmt.Errorf("refusing bundle root.path %q resolving to host rootfs", cfg.Root.Path)
	}
	return rootfs, nil
}

func sameHostRootInode(rootfs string) bool {
	var targetSt unix.Stat_t
	if err := unix.Stat(rootfs, &targetSt); err != nil {
		return false
	}
	var rootSt unix.Stat_t
	if err := unix.Stat("/", &rootSt); err == nil && rootSt.Dev == targetSt.Dev && rootSt.Ino == targetSt.Ino {
		return true
	}
	var initRootSt unix.Stat_t
	if err := unix.Stat("/proc/1/root", &initRootSt); err == nil && initRootSt.Dev == targetSt.Dev && initRootSt.Ino == targetSt.Ino {
		return true
	}
	return false
}

// readFileNoFollow reads a regular file without following a final symlink,
// bounded to limit bytes.
func readFileNoFollow(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}
