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
	"os"
	"path/filepath"
	"testing"

	"github.com/containerd/nri/pkg/api"
	"golang.org/x/sys/unix"
)

func TestDefaultBlockConfig(t *testing.T) {
	cfg := DefaultBlockConfig()
	if len(cfg.PriorityMounts) != 0 || len(cfg.AllowHostRootMounts) != 0 || len(cfg.IgnoreMounts) != 0 || cfg.DiskNamePrefix != "vd" {
		t.Fatalf("DefaultBlockConfig must be neutral: %+v", cfg)
	}
}

func TestDiscoverBlockDevicesWithConfigAndRawBlockPVC(t *testing.T) {
	sysRoot := t.TempDir()
	// Create fake /sys/dev/block entries:
	// - 8:0 (host root whole disk)
	// - 8:1 (host root partition -> parent 8:0)
	// - 252:0 (whole disk PVC, size 204800 sectors, hw_sector_size 4096)
	// - 252:16 (raw block whole disk, size 102400 sectors)
	// - 252:17 (partition of 252:16 -> parent 252:16)
	// - 253:0 (extra PVC mount, size 409600 sectors)
	mkDev := func(maj, min uint32, size, hwSec string, parent *string) {
		dir := filepath.Join(sysRoot, fmt.Sprintf("%d:%d", maj, min))
		if err := os.MkdirAll(filepath.Join(dir, "queue"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "dev"), []byte(fmt.Sprintf("%d:%d\n", maj, min)), 0o444)
		_ = os.WriteFile(filepath.Join(dir, "size"), []byte(size+"\n"), 0o444)
		if hwSec != "" {
			_ = os.WriteFile(filepath.Join(dir, "queue", "hw_sector_size"), []byte(hwSec+"\n"), 0o444)
		}
		if parent != nil {
			// In real sysfs, ../dev resolves to the parent block device; simulate
			// a sub-directory or separate hierarchy using a dedicated parent dir.
			partDir := filepath.Join(sysRoot, fmt.Sprintf("disk_%d_%d", maj, min), "part")
			if err := os.MkdirAll(partDir, 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(filepath.Join(partDir, "partition"), []byte("1\n"), 0o444)
			_ = os.WriteFile(filepath.Join(sysRoot, fmt.Sprintf("disk_%d_%d", maj, min), "dev"), []byte(*parent+"\n"), 0o444)
		}
	}

	parentHost := "8:0"
	parentRaw := "252:16"
	mkDev(8, 0, "1000000", "512", nil)
	mkDev(8, 1, "500000", "512", &parentHost)
	mkDev(252, 0, "204800", "4096", nil)
	mkDev(252, 16, "102400", "512", nil)
	mkDev(252, 17, "51200", "512", &parentRaw)
	mkDev(253, 0, "409600", "512", nil)

	deps := blockDiscoveryDeps{
		hostRootBlockDev: func() (uint32, uint32) { return 8, 0 },
		statDev: func(hostPath string) (uint32, uint32, bool) {
			switch hostPath {
			case "/var/lib/kubelet/rootdisk":
				return 8, 1, true
			case "/var/lib/kubelet/emptydir":
				return 8, 1, true
			case "/var/lib/kubelet/data":
				return 252, 0, true
			case "/var/lib/kubelet/ignored":
				return 253, 0, true
			case "/var/lib/kubelet/tmpfs":
				return 0, 12, true
			default:
				return 0, 0, false
			}
		},
		sysDevBlock: func(maj, min uint32) string {
			if maj == 8 && min == 1 {
				return filepath.Join(sysRoot, "disk_8_1", "part")
			}
			if maj == 252 && min == 17 {
				return filepath.Join(sysRoot, "disk_252_17", "part")
			}
			return filepath.Join(sysRoot, fmt.Sprintf("%d:%d", maj, min))
		},
	}

	mounts := []*api.Mount{
		{Source: "/var/lib/kubelet/emptydir", Destination: "/var/lib/emptydir"},
		{Source: "/var/lib/kubelet/tmpfs", Destination: "/mnt/tmpfs"},
		{Source: "/var/lib/kubelet/ignored", Destination: "/mnt/skipme"},
		{Source: "/var/lib/kubelet/data", Destination: "/mnt/data"},
		{Source: "/var/lib/kubelet/rootdisk", Destination: "/mnt/host-data"},
	}
	devices := []*api.LinuxDevice{
		{Path: "/dev/null", Type: "c", Major: 1, Minor: 3},       // char device ignored
		{Path: "/dev/host-root", Type: "b", Major: 8, Minor: 1},  // host root device ignored
		{Path: "/dev/dup-data", Type: "b", Major: 252, Minor: 0}, // deduplicated against /mnt/data
		{Path: "/dev/raw-pvc", Type: "b", Major: 252, Minor: 17}, // Raw Block PVC (partition -> whole 252:16)
	}

	cfg := BlockConfig{
		PriorityMounts:      []string{"/mnt/data", "/mnt/host-data"},
		AllowHostRootMounts: []string{"/mnt/host-data"},
		IgnoreMounts:        []string{"/mnt/skipme"},
		DiskNamePrefix:      "xv",
	}

	got := discoverBlockDevicesWithDeps(mounts, devices, cfg, deps)
	if len(got) != 3 {
		t.Fatalf("expected 3 block devices, got %d: %+v", len(got), got)
	}

	// Priority 0: /mnt/data -> xva (252:0, exclusive=true, sectorSize=4096)
	if got[0].Name != "xva" || got[0].Major != 252 || got[0].Minor != 0 ||
		got[0].Sectors != 204800 || got[0].HwSectorSize != 4096 || !got[0].Exclusive {
		t.Fatalf("unexpected device[0]: %+v", got[0])
	}
	// Priority 1: /mnt/host-data -> xvb (allowlisted host root 8:0, exclusive=false)
	if got[1].Name != "xvb" || got[1].Major != 8 || got[1].Minor != 0 || got[1].Exclusive {
		t.Fatalf("unexpected device[1]: %+v", got[1])
	}
	// Priority default: Raw Block PVC /dev/raw-pvc -> xvc (resolved to whole 252:16, isPart=true -> exclusive=false)
	if got[2].Name != "xvc" || got[2].Major != 252 || got[2].Minor != 16 || got[2].Sectors != 102400 || got[2].Exclusive {
		t.Fatalf("unexpected device[2]: %+v", got[2])
	}
}

func TestResolveWholeDiskSysfsSymlinks(t *testing.T) {
	sysRoot := t.TempDir()
	blockDir := filepath.Join(sysRoot, "block")
	if err := os.MkdirAll(blockDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Real Linux /sys/dev/block/<maj>:<min> layout uses relative symlinks into
	// ../devices/<disk>/<part>, so lexical filepath.Join(devDir, "..", "dev")
	// without os.Readlink would wrongly hit /sys/dev/block/dev (ENOENT).
	mkWholeAndPartSymlinks := func(diskName string, wMaj, wMin uint32, wSize, hwSec string, partName string, pMaj, pMin uint32) {
		diskDir := filepath.Join(sysRoot, "devices", diskName)
		partDir := filepath.Join(diskDir, partName)
		if err := os.MkdirAll(filepath.Join(diskDir, "queue"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(partDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(diskDir, "dev"), []byte(fmt.Sprintf("%d:%d\n", wMaj, wMin)), 0o444)
		_ = os.WriteFile(filepath.Join(diskDir, "size"), []byte(wSize+"\n"), 0o444)
		_ = os.WriteFile(filepath.Join(diskDir, "queue", "hw_sector_size"), []byte(hwSec+"\n"), 0o444)
		_ = os.WriteFile(filepath.Join(partDir, "dev"), []byte(fmt.Sprintf("%d:%d\n", pMaj, pMin)), 0o444)
		_ = os.WriteFile(filepath.Join(partDir, "partition"), []byte("1\n"), 0o444)

		if err := os.Symlink(filepath.Join("..", "devices", diskName), filepath.Join(blockDir, fmt.Sprintf("%d:%d", wMaj, wMin))); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", "devices", diskName, partName), filepath.Join(blockDir, fmt.Sprintf("%d:%d", pMaj, pMin))); err != nil {
			t.Fatal(err)
		}
	}

	mkWholeAndPartSymlinks("sda", 8, 0, "2000000", "512", "sda1", 8, 1)
	mkWholeAndPartSymlinks("vdb", 252, 16, "409600", "4096", "vdb1", 252, 17)

	sysDevBlock := func(maj, min uint32) string {
		return filepath.Join(blockDir, fmt.Sprintf("%d:%d", maj, min))
	}

	maj, min, isPart := resolveWholeDiskWithSys(8, 1, sysDevBlock)
	if maj != 8 || min != 0 || !isPart {
		t.Fatalf("resolveWholeDiskWithSys(8:1 symlink) = (%d:%d, isPart=%v), want (8:0, true)", maj, min, isPart)
	}
	wMaj, wMin, wPart := resolveWholeDiskWithSys(252, 16, sysDevBlock)
	if wMaj != 252 || wMin != 16 || wPart {
		t.Fatalf("resolveWholeDiskWithSys(252:16 whole symlink) = (%d:%d, isPart=%v), want (252:16, false)", wMaj, wMin, wPart)
	}

	deps := blockDiscoveryDeps{
		hostRootBlockDev: func() (uint32, uint32) { return 8, 0 },
		statDev: func(hostPath string) (uint32, uint32, bool) {
			switch hostPath {
			case "/var/lib/kubelet/pods/p1/emptydir":
				return 8, 1, true // host root partition -> resolved via symlink to 8:0 and filtered!
			case "/var/lib/kubelet/pods/p1/pvc":
				return 252, 17, true // PVC partition -> resolved via symlink to 252:16
			default:
				return 0, 0, false
			}
		},
		sysDevBlock: sysDevBlock,
	}
	mounts := []*api.Mount{
		{Source: "/var/lib/kubelet/pods/p1/emptydir", Destination: "/cache"},
		{Source: "/var/lib/kubelet/pods/p1/pvc", Destination: "/data"},
	}
	got := discoverBlockDevicesWithDeps(mounts, nil, DefaultBlockConfig(), deps)
	if len(got) != 1 || got[0].Name != "vda" || got[0].Major != 252 || got[0].Minor != 16 || got[0].Sectors != 409600 || got[0].HwSectorSize != 4096 {
		t.Fatalf("expected only PVC whole disk 252:16 (host root partition 8:1 filtered), got %+v", got)
	}
}

func TestStatPathInRootConfinesAbsoluteSymlinks(t *testing.T) {
	fakeHostRoot := t.TempDir()
	outerSecret := filepath.Join(t.TempDir(), "outer-file")
	if err := os.WriteFile(outerSecret, []byte("outer"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Host has /var/lib/kubelet -> /data/kubelet (an absolute symlink) and the
	// real volume directory at /data/kubelet/pods/p1/vol inside fakeHostRoot.
	volTarget := filepath.Join(fakeHostRoot, "data", "kubelet", "pods", "p1", "vol")
	if err := os.MkdirAll(volTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(fakeHostRoot, "var", "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/data/kubelet", filepath.Join(fakeHostRoot, "var", "lib", "kubelet")); err != nil {
		t.Fatal(err)
	}
	// Plant an absolute symlink pointing to outerSecret outside fakeHostRoot.
	if err := os.Symlink(outerSecret, filepath.Join(fakeHostRoot, "var", "lib", "escape")); err != nil {
		t.Fatal(err)
	}

	var wantSt, gotSt unix.Stat_t
	if err := unix.Stat(volTarget, &wantSt); err != nil {
		t.Fatal(err)
	}
	if err := statPathInRoot(fakeHostRoot, "/var/lib/kubelet/pods/p1/vol", &gotSt); err != nil {
		t.Fatalf("statPathInRoot absolute host symlink failed: %v", err)
	}
	if gotSt.Dev != wantSt.Dev || gotSt.Ino != wantSt.Ino {
		t.Fatalf("statPathInRoot inode = (%d,%d), want (%d,%d)", gotSt.Dev, gotSt.Ino, wantSt.Dev, wantSt.Ino)
	}

	// Unless outerSecret's path also exists inside fakeHostRoot (it does not),
	// RESOLVE_IN_ROOT confines the absolute symlink inside fakeHostRoot -> ENOENT.
	var escSt unix.Stat_t
	if err := statPathInRoot(fakeHostRoot, "/var/lib/escape", &escSt); err == nil {
		if probeFD, pErr := unix.Openat2(unix.AT_FDCWD, fakeHostRoot, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC}); pErr == nil {
			_ = unix.Close(probeFD)
			t.Fatalf("expected RESOLVE_IN_ROOT to confine absolute symlink inside fakeHostRoot")
		}
	}
}
