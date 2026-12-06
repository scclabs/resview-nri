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

	"golang.org/x/sys/unix"
)

type ociHookState struct {
	Bundle string `json:"bundle"`
}

type ociConfig struct {
	Root struct {
		Path string `json:"path"`
	} `json:"root"`
}

// RunOCIHook executes inside the container's mount namespace right after runc
// mounts /proc and /sys and right before overlay-nri's CreateContainer hook
// moves /proc and /sys into the persistent OverlayFS merged root. Running as
// an OCI CreateContainer hook avoids runc v1.2+'s checkProcMount rejection of
// spec.Mounts entries beneath /proc while remaining completely unprivileged
// inside the final container.
func RunOCIHook(stdin io.Reader, runtimeRoot, podKey string) error {
	if runtimeRoot == "" {
		runtimeRoot = DefaultRuntimeRoot
	}
	if podKey == "" {
		return errors.New("empty --pod-key")
	}
	var state ociHookState
	if err := json.NewDecoder(io.LimitReader(stdin, 1<<20)).Decode(&state); err != nil {
		return fmt.Errorf("decode OCI hook state: %w", err)
	}
	if state.Bundle == "" {
		return errors.New("OCI hook state has empty bundle path")
	}
	rootfs, err := resolveBundleRootfs(state.Bundle)
	if err != nil {
		return err
	}

	fuseDir := filepath.Join(runtimeRoot, "fuse")
	podDir := filepath.Join(runtimeRoot, "pods", podKey)

	type mountPair struct {
		src      string
		dst      string
		optional bool
	}
	pairs := []mountPair{
		// Dynamic Cgroup v2 FUSE virtual files
		{src: filepath.Join(fuseDir, "meminfo"), dst: "proc/meminfo"},
		{src: filepath.Join(fuseDir, "cpuinfo"), dst: "proc/cpuinfo"},
		{src: filepath.Join(fuseDir, "stat"), dst: "proc/stat"},
		{src: filepath.Join(fuseDir, "uptime"), dst: "proc/uptime"},
		{src: filepath.Join(fuseDir, "diskstats"), dst: "proc/diskstats"},
		// Static per-Pod views
		{src: filepath.Join(podDir, "swaps"), dst: "proc/swaps", optional: true},
		{src: filepath.Join(podDir, "partitions"), dst: "proc/partitions", optional: true},
		{src: filepath.Join(podDir, "sys-cpu"), dst: "sys/devices/system/cpu"},
		{src: filepath.Join(podDir, "sys-node"), dst: "sys/devices/system/node", optional: true},
		{src: filepath.Join(podDir, "sys-block"), dst: "sys/block"},
	}

	const roFlags = unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	for _, mp := range pairs {
		dstPath := filepath.Join(rootfs, mp.dst)
		if _, err := os.Stat(dstPath); err != nil {
			if mp.optional {
				continue
			}
			return fmt.Errorf("mount target %s missing: %w", dstPath, err)
		}
		if err := unix.Mount(mp.src, dstPath, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind mount %s -> %s: %w", mp.src, dstPath, err)
		}
		// Lock mount read-only + nosuid/nodev/noexec. Ignore EINVAL/EPERM if
		// source mount is already read-only FUSE with stricter flags.
		_ = unix.Mount("", dstPath, "", roFlags, "")
	}

	// Bind dynamic FUSE /sys/block/<vdev>/stat files for each Pod-owned block
	// device so modern sysstat `iostat` (>= 12.x) sees live Cgroup v2 IO counters.
	sysBlockPodDir := filepath.Join(podDir, "sys-block")
	if entries, readErr := os.ReadDir(sysBlockPodDir); readErr == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			srcStat := filepath.Join(fuseDir, "blockstat-"+e.Name())
			if _, statErr := os.Stat(srcStat); statErr != nil {
				continue
			}
			dstStat := filepath.Join(rootfs, "sys/block", e.Name(), "stat")
			if _, statErr := os.Stat(dstStat); statErr != nil {
				continue
			}
			if err := unix.Mount(srcStat, dstStat, "", unix.MS_BIND, ""); err != nil {
				return fmt.Errorf("bind mount %s -> %s: %w", srcStat, dstStat, err)
			}
			_ = unix.Mount("", dstStat, "", roFlags, "")
		}
	}
	return nil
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
	return filepath.Join(bundle, cfg.Root.Path), nil
}
