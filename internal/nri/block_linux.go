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
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/containerd/nri/pkg/api"
	"golang.org/x/sys/unix"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

type blockDiscoveryDeps struct {
	hostRootBlockDev func() (uint32, uint32)
	statDev          func(hostPath string) (uint32, uint32, bool)
	sysDevBlock      func(major, minor uint32) string
}

func defaultBlockDiscoveryDeps() blockDiscoveryDeps {
	return blockDiscoveryDeps{
		hostRootBlockDev: hostRootBlockDev,
		statDev: func(hostPath string) (uint32, uint32, bool) {
			var st unix.Stat_t
			if err := statHostPath(hostPath, &st); err != nil {
				return 0, 0, false
			}
			return unix.Major(st.Dev), unix.Minor(st.Dev), true
		},
		sysDevBlock: hostSysDevBlock,
	}
}

// DiscoverBlockDevices inspects container mounts (while rootdisk and docker-data
// mounts are still attached in 05-resview-nri before 10-overlay-nri / 20-docker-nri
// remove them) and resolves each real block-backed PVC mount to a clean virtual
// whole-disk entry using DefaultBlockConfig.
func DiscoverBlockDevices(mounts []*api.Mount) []fusefs.BlockDevice {
	return DiscoverBlockDevicesWithConfig(mounts, nil, DefaultBlockConfig())
}

// DiscoverBlockDevicesWithConfig inspects container filesystem mounts and Raw
// Block (volumeMode: Block) devices and resolves each block volume to a clean
// virtual whole-disk entry ordered and filtered by cfg.
func DiscoverBlockDevicesWithConfig(mounts []*api.Mount, devices []*api.LinuxDevice, cfg BlockConfig) []fusefs.BlockDevice {
	return discoverBlockDevicesWithDeps(mounts, devices, cfg, defaultBlockDiscoveryDeps())
}

func discoverBlockDevicesWithDeps(mounts []*api.Mount, devices []*api.LinuxDevice, cfg BlockConfig, deps blockDiscoveryDeps) []fusefs.BlockDevice {
	prefix := cfg.DiskNamePrefix
	if prefix == "" || !fusefs.IsSafeDevName(prefix+"a") {
		prefix = "vd"
	}

	prioMap := make(map[string]int, len(cfg.PriorityMounts))
	for i, p := range cfg.PriorityMounts {
		cp := path.Clean(strings.TrimSpace(p))
		if cp != "" && cp != "." {
			if _, exists := prioMap[cp]; !exists {
				prioMap[cp] = i
			}
		}
	}
	allowHostRoot := make(map[string]bool, len(cfg.AllowHostRootMounts))
	for _, p := range cfg.AllowHostRootMounts {
		cp := path.Clean(strings.TrimSpace(p))
		if cp != "" && cp != "." {
			allowHostRoot[cp] = true
		}
	}
	ignoreMap := make(map[string]bool, len(cfg.IgnoreMounts))
	for _, p := range cfg.IgnoreMounts {
		cp := path.Clean(strings.TrimSpace(p))
		if cp != "" && cp != "." {
			ignoreMap[cp] = true
		}
	}

	hostRootMajor, hostRootMinor := deps.hostRootBlockDev()

	type candidate struct {
		priority  int
		dest      string
		major     uint32
		minor     uint32
		sectors   uint64
		secSize   uint32
		exclusive bool
	}

	seenDev := make(map[string]bool)
	var cands []candidate
	defaultPrio := len(cfg.PriorityMounts) + 100

	addCandidate := func(major, minor uint32, dest string) {
		wholeMaj, wholeMin, isPart := resolveWholeDiskWithSys(major, minor, deps.sysDevBlock)
		if wholeMaj == 0 {
			return
		}
		// Skip kubelet host-root-backed mounts unless explicitly allowlisted
		// (e.g. DevBox rootdisk / docker-data local-path block volumes).
		isHostRoot := hostRootMajor > 0 && wholeMaj == hostRootMajor && wholeMin == hostRootMinor
		if isHostRoot && !allowHostRoot[dest] {
			return
		}
		key := fmt.Sprintf("%d:%d", wholeMaj, wholeMin)
		if seenDev[key] {
			return
		}
		seenDev[key] = true

		sectors, secSize := readBlockDevGeometryWithSys(wholeMaj, wholeMin, deps.sysDevBlock)
		prio := defaultPrio
		if p, exists := prioMap[dest]; exists {
			prio = p
		}
		cands = append(cands, candidate{
			priority:  prio,
			dest:      dest,
			major:     wholeMaj,
			minor:     wholeMin,
			sectors:   sectors,
			secSize:   secSize,
			exclusive: !isHostRoot && !isPart,
		})
	}

	for _, m := range mounts {
		if m == nil || m.Source == "" || m.Destination == "" {
			continue
		}
		dest := path.Clean(m.Destination)
		if isIgnoredMountDest(dest) || ignoreMap[dest] {
			continue
		}
		major, minor, ok := deps.statDev(m.Source)
		// Major 0 indicates anonymous/virtual filesystems (tmpfs, overlay, nfs, cephfs, fuse).
		if !ok || major == 0 {
			continue
		}
		addCandidate(major, minor, dest)
	}

	// Scan Raw Block PVC device nodes (volumeMode: Block).
	for _, dev := range devices {
		if dev == nil || dev.Type != "b" || dev.Major <= 0 || dev.Minor < 0 {
			continue
		}
		if dev.Major > math.MaxUint32 || dev.Minor > math.MaxUint32 {
			continue
		}
		dest := fmt.Sprintf("block:%d:%d", dev.Major, dev.Minor)
		if dev.Path != "" {
			dest = path.Clean(dev.Path)
		}
		if ignoreMap[dest] {
			continue
		}
		addCandidate(uint32(dev.Major), uint32(dev.Minor), dest)
	}

	sort.Slice(cands, func(i, j int) bool {
		if cands[i].priority != cands[j].priority {
			return cands[i].priority < cands[j].priority
		}
		return cands[i].dest < cands[j].dest
	})

	out := make([]fusefs.BlockDevice, 0, len(cands))
	for i, c := range cands {
		out = append(out, fusefs.BlockDevice{
			Name:         virtualDiskNameWithPrefix(prefix, i),
			MountDest:    c.dest,
			Major:        c.major,
			Minor:        c.minor,
			Sectors:      c.sectors,
			HwSectorSize: c.secSize,
			Exclusive:    c.exclusive,
		})
	}
	return out
}

func virtualDiskNameWithPrefix(prefix string, idx int) string {
	if idx < 26 {
		return fmt.Sprintf("%s%c", prefix, 'a'+idx)
	}
	return fmt.Sprintf("%s%d", prefix, idx)
}

func isIgnoredMountDest(dest string) bool {
	switch dest {
	case "/", "/dev", "/dev/shm", "/proc", "/sys",
		"/etc/hosts", "/etc/hostname", "/etc/resolv.conf",
		"/dev/termination-log", "/run/devbox", "/run/devbox-ssh", "/run/devbox-docker":
		return true
	}
	for _, pfx := range []string{"/proc/", "/sys/", "/dev/", "/var/run/secrets/"} {
		if strings.HasPrefix(dest, pfx) {
			return true
		}
	}
	return false
}

var (
	hostRootOnce  sync.Once
	hostRootMajor uint32
	hostRootMinor uint32
)

func hostRootBlockDev() (uint32, uint32) {
	hostRootOnce.Do(func() {
		var st unix.Stat_t
		// In hostPID=true container, /proc/1/root points to the real host rootfs.
		if err := unix.Stat("/proc/1/root", &st); err != nil {
			return
		}
		maj := unix.Major(st.Dev)
		min := unix.Minor(st.Dev)
		if maj == 0 {
			return
		}
		hostRootMajor, hostRootMinor, _ = resolveWholeDiskWithSys(maj, min, hostSysDevBlock)
	})
	return hostRootMajor, hostRootMinor
}

func statHostPath(hostPath string, st *unix.Stat_t) error {
	prefixed := filepath.Join("/proc/1/root", strings.TrimPrefix(filepath.Clean(hostPath), "/"))
	if err := unix.Stat(prefixed, st); err == nil {
		return nil
	}
	return unix.Stat(hostPath, st)
}

func hostSysDevBlock(major, minor uint32) string {
	p := fmt.Sprintf("/proc/1/root/sys/dev/block/%d:%d", major, minor)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return fmt.Sprintf("/sys/dev/block/%d:%d", major, minor)
}

func resolveWholeDiskWithSys(major, minor uint32, sysDevBlock func(uint32, uint32) string) (uint32, uint32, bool) {
	devDir := sysDevBlock(major, minor)
	if _, err := os.Stat(filepath.Join(devDir, "partition")); err != nil {
		// Not a partition (whole block device such as rbd*, loop*, nvme0n1, dm-*).
		return major, minor, false
	}
	raw, err := os.ReadFile(filepath.Join(devDir, "..", "dev"))
	if err != nil {
		return major, minor, true
	}
	majStr, minStr, ok := strings.Cut(strings.TrimSpace(string(raw)), ":")
	if !ok {
		return major, minor, true
	}
	pMaj, err1 := strconv.ParseUint(majStr, 10, 32)
	pMin, err2 := strconv.ParseUint(minStr, 10, 32)
	if err1 != nil || err2 != nil {
		return major, minor, true
	}
	return uint32(pMaj), uint32(pMin), true
}

func readBlockDevGeometryWithSys(major, minor uint32, sysDevBlock func(uint32, uint32) string) (sectors uint64, hwSectorSize uint32) {
	devDir := sysDevBlock(major, minor)
	if raw, err := os.ReadFile(filepath.Join(devDir, "size")); err == nil {
		sectors, _ = strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	}
	hwSectorSize = 512
	if raw, err := os.ReadFile(filepath.Join(devDir, "queue", "hw_sector_size")); err == nil {
		if v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 32); err == nil && v > 0 {
			hwSectorSize = uint32(v)
		}
	}
	return sectors, hwSectorSize
}
