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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSecurityOCIHookBlocksTraversalAndSymlinks(t *testing.T) {
	dir := t.TempDir()

	// Unsafe --pod-key must be rejected before reading stdin or touching filesystem.
	for _, key := range []string{"", "../../etc", "p-1234", "p-GGGGGGGGGGGGGGGG"} {
		err := RunOCIHook(strings.NewReader(`{"bundle":"/tmp/b"}`), dir, key)
		if err == nil {
			t.Fatalf("RunOCIHook accepted unsafe podKey %q", key)
		}
	}

	validPodKey := "p-0123456789abcdef"
	// Unsafe non-empty --container-key must also be rejected.
	for _, cKey := range []string{"../../etc", "c-1234", "c-GGGGGGGGGGGGGGGG", "p-0123456789abcdef"} {
		err := RunOCIHookContainer(strings.NewReader(`{"bundle":"/tmp/b"}`), dir, validPodKey, cKey)
		if err == nil {
			t.Fatalf("RunOCIHookContainer accepted unsafe ctrKey %q", cKey)
		}
	}

	// Relative bundle path must be rejected.
	if err := RunOCIHook(strings.NewReader(`{"bundle":"relative/bundle"}`), dir, validPodKey); err == nil {
		t.Fatalf("RunOCIHook accepted relative bundle path")
	}

	// Bundle config.json escaping bundle root must be rejected.
	bundle := filepath.Join(dir, "bundle")
	if err := os.MkdirAll(bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), []byte(`{"root":{"path":"../../escape"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveBundleRootfs(bundle); err == nil {
		t.Fatalf("resolveBundleRootfs accepted escaping relative root.path")
	}

	// Symlink inside container rootfs must fail with ELOOP in openNoFollowUnderRoot.
	rootfs := filepath.Join(dir, "rootfs")
	if err := os.MkdirAll(filepath.Join(rootfs, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(rootfs, "proc", "meminfo")); err != nil {
		t.Fatal(err)
	}
	if fd, err := openNoFollowUnderRoot(rootfs, "proc/meminfo"); !errors.Is(err, unix.ELOOP) {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		t.Fatalf("openNoFollowUnderRoot on symlink got (fd=%d, err=%v), want ELOOP", fd, err)
	}
}

func TestSecurityOCIHookBindMountReadOnlyAndPrivate(t *testing.T) {
	if os.Getenv("RESVIEW_MOUNT_TEST_CHILD") == "1" {
		runBindMountNamespaceChild(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecurityOCIHookBindMountReadOnlyAndPrivate$", "-test.v")
	cmd.Env = append(os.Environ(), "RESVIEW_MOUNT_TEST_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		outStr := string(out)
		if strings.Contains(outStr, "SKIP_UNSHARE") {
			t.Skipf("user/mount namespace unshare unavailable in this sandbox: %s", outStr)
		}
		t.Fatalf("mount namespace child failed: %v\n%s", err, outStr)
	}
}

func TestSecurityOCIHookContainerManifestAndIsolation(t *testing.T) {
	if os.Getenv("RESVIEW_HOOK_CONTAINER_CHILD") == "1" {
		runHookContainerChild(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecurityOCIHookContainerManifestAndIsolation$", "-test.v")
	cmd.Env = append(os.Environ(), "RESVIEW_HOOK_CONTAINER_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		outStr := string(out)
		if strings.Contains(outStr, "SKIP_UNSHARE") {
			t.Skipf("user/mount namespace unshare unavailable in this sandbox: %s", outStr)
		}
		t.Fatalf("hook container child failed: %v\n%s", err, outStr)
	}
}

func setupIsolatedMountNamespace(t *testing.T) bool {
	t.Helper()
	runtime.LockOSThread()
	uid := os.Getuid()
	gid := os.Getgid()
	if err := unix.Unshare(unix.CLONE_NEWUSER | unix.CLONE_NEWNS); err != nil {
		if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
			t.Logf("SKIP_UNSHARE: %v", err)
			runtime.UnlockOSThread()
			return false
		}
	} else {
		_ = os.WriteFile("/proc/self/setgroups", []byte("deny"), 0o644)
		_ = os.WriteFile("/proc/self/uid_map", []byte("0 "+itoa(uid)+" 1\n"), 0o644)
		_ = os.WriteFile("/proc/self/gid_map", []byte("0 "+itoa(gid)+" 1\n"), 0o644)
	}
	return true
}

func runBindMountNamespaceChild(t *testing.T) {
	t.Helper()
	if !setupIsolatedMountNamespace(t) {
		return
	}
	defer runtime.UnlockOSThread()

	dir, err := os.MkdirTemp("", "resview-bind-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	srcRoot := filepath.Join(dir, "src")
	sysBlockSrc := filepath.Join(srcRoot, "sys-block")
	if err := os.MkdirAll(filepath.Join(sysBlockSrc, "vda"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysBlockSrc, "vda", "stat"), []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fileSrc := filepath.Join(srcRoot, "meminfo")
	if err := os.WriteFile(fileSrc, []byte("MemTotal: 1024 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Make srcRoot a shared mount so MS_PRIVATE transition on the target mount is observable.
	if err := unix.Mount(srcRoot, srcRoot, "", unix.MS_BIND, ""); err != nil {
		t.Logf("SKIP_UNSHARE: bind mount unavailable: %v", err)
		return
	}
	defer func() { _ = unix.Unmount(srcRoot, unix.MNT_DETACH) }()
	if err := unix.Mount("", srcRoot, "", unix.MS_SHARED, ""); err != nil {
		t.Logf("SKIP_UNSHARE: MS_SHARED unavailable: %v", err)
		return
	}

	rootfs := filepath.Join(dir, "rootfs")
	if err := os.MkdirAll(filepath.Join(rootfs, "sys", "block"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootfs, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootfs, "proc", "meminfo"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := bindMountNoFollow(rootfs, "sys/block", sysBlockSrc, false, true); err != nil {
		t.Fatalf("bindMountNoFollow(sys/block): %v", err)
	}
	defer func() { _ = unix.Unmount(filepath.Join(rootfs, "sys", "block"), unix.MNT_DETACH) }()
	if err := bindMountNoFollow(rootfs, "proc/meminfo", fileSrc, false, false); err != nil {
		t.Fatalf("bindMountNoFollow(proc/meminfo): %v", err)
	}
	defer func() { _ = unix.Unmount(filepath.Join(rootfs, "proc", "meminfo"), unix.MNT_DETACH) }()

	// Verify writes to the mounted targets fail with EROFS (mount is read-only).
	if err := os.WriteFile(filepath.Join(rootfs, "sys", "block", "probe"), []byte("x"), 0o644); !errors.Is(err, unix.EROFS) {
		t.Fatalf("expected EROFS writing to mounted sys/block, got: %v", err)
	}
	if err := os.WriteFile(filepath.Join(rootfs, "proc", "meminfo"), []byte("x"), 0o644); !errors.Is(err, unix.EROFS) {
		t.Fatalf("expected EROFS writing to mounted proc/meminfo, got: %v", err)
	}

	assertPrivateMount(t, filepath.Join(rootfs, "sys", "block"))
}

func runHookContainerChild(t *testing.T) {
	t.Helper()
	if !setupIsolatedMountNamespace(t) {
		return
	}
	defer runtime.UnlockOSThread()

	dir, err := os.MkdirTemp("", "resview-hook-ctr-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	pKey := "p-0123456789abcdef"
	cKey := "c-fedcba9876543210"
	rtRoot := filepath.Join(dir, "runtime")
	fuseDir := filepath.Join(rtRoot, "fuse")
	viewDir := filepath.Join(rtRoot, "pods", pKey, cKey)
	for _, d := range []string{
		fuseDir,
		filepath.Join(viewDir, "sys-cpu"),
		filepath.Join(viewDir, "sys-block", "vda"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	_ = os.WriteFile(filepath.Join(fuseDir, "meminfo"), []byte("MemTotal: 2048 kB\n"), 0o444)
	_ = os.WriteFile(filepath.Join(fuseDir, "cpuinfo"), []byte("processor\t: 0\n"), 0o444)
	_ = os.WriteFile(filepath.Join(fuseDir, "loadavg"), []byte("0.10 0.05 0.01 1/3 99\n"), 0o444)
	_ = os.WriteFile(filepath.Join(fuseDir, "blockstat-vda"), []byte("7 0 14 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"), 0o444)
	_ = os.WriteFile(filepath.Join(viewDir, "partitions"), []byte("major minor  #blocks  name\n\n"), 0o444)
	_ = os.WriteFile(filepath.Join(viewDir, "sys-cpu", "online"), []byte("0-1\n"), 0o444)
	_ = os.WriteFile(filepath.Join(viewDir, "sys-block", "vda", "stat"), []byte("0\n"), 0o444)

	if err := WriteHookManifest(filepath.Join(viewDir, "hook.json"), HookManifest{
		Modules: map[string]bool{
			"meminfo":    true,
			"loadavg":    true,
			"partitions": true,
			"sys-cpu":    true,
			"sys-block":  true,
			"cpuinfo":    false,
			"stat":       false,
			"uptime":     false,
			"diskstats":  false,
			"swaps":      false,
			"pressure":   false,
			"sys-node":   false,
		},
	}); err != nil {
		t.Fatal(err)
	}

	if err := unix.Mount(rtRoot, rtRoot, "", unix.MS_BIND, ""); err != nil {
		t.Logf("SKIP_UNSHARE: bind mount unavailable: %v", err)
		return
	}
	defer func() { _ = unix.Unmount(rtRoot, unix.MNT_DETACH) }()
	if err := unix.Mount("", rtRoot, "", unix.MS_SHARED, ""); err != nil {
		t.Logf("SKIP_UNSHARE: MS_SHARED unavailable: %v", err)
		return
	}

	bundle := filepath.Join(dir, "bundle")
	rootfs := filepath.Join(bundle, "rootfs")
	for _, d := range []string{
		filepath.Join(rootfs, "proc"),
		filepath.Join(rootfs, "sys", "devices", "system", "cpu"),
		filepath.Join(rootfs, "sys", "block"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"meminfo", "cpuinfo", "loadavg", "partitions"} {
		if err := os.WriteFile(filepath.Join(rootfs, "proc", f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), []byte(`{"root":{"path":"rootfs"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	stdin := strings.NewReader(fmt.Sprintf(`{"bundle":%q}`, bundle))
	if err := RunOCIHookContainer(stdin, rtRoot, pKey, cKey); err != nil {
		t.Fatalf("RunOCIHookContainer: %v", err)
	}
	defer func() {
		for _, rel := range []string{
			"sys/block/vda/stat",
			"sys/block",
			"sys/devices/system/cpu",
			"proc/partitions",
			"proc/loadavg",
			"proc/meminfo",
		} {
			_ = unix.Unmount(filepath.Join(rootfs, rel), unix.MNT_DETACH)
		}
	}()

	gotMem, err := os.ReadFile(filepath.Join(rootfs, "proc", "meminfo"))
	if err != nil || string(gotMem) != "MemTotal: 2048 kB\n" {
		t.Fatalf("mounted proc/meminfo = %q err=%v", string(gotMem), err)
	}
	gotLoad, err := os.ReadFile(filepath.Join(rootfs, "proc", "loadavg"))
	if err != nil || string(gotLoad) != "0.10 0.05 0.01 1/3 99\n" {
		t.Fatalf("mounted proc/loadavg = %q err=%v", string(gotLoad), err)
	}
	gotCPUInfo, err := os.ReadFile(filepath.Join(rootfs, "proc", "cpuinfo"))
	if err != nil || len(gotCPUInfo) != 0 {
		t.Fatalf("expected disabled proc/cpuinfo to remain unmounted/empty, got %q err=%v", string(gotCPUInfo), err)
	}
	gotOnline, err := os.ReadFile(filepath.Join(rootfs, "sys", "devices", "system", "cpu", "online"))
	if err != nil || string(gotOnline) != "0-1\n" {
		t.Fatalf("mounted sys-cpu/online = %q err=%v", string(gotOnline), err)
	}
	gotStat, err := os.ReadFile(filepath.Join(rootfs, "sys", "block", "vda", "stat"))
	if err != nil || !strings.HasPrefix(string(gotStat), "7 0 14 ") {
		t.Fatalf("mounted sys/block/vda/stat = %q err=%v", string(gotStat), err)
	}

	assertPrivateMount(t, filepath.Join(rootfs, "sys", "block"))
}

func assertPrivateMount(t *testing.T, target string) {
	t.Helper()
	mountinfo, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for line := range strings.SplitSeq(string(mountinfo), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 7 && fields[4] == target {
			found = true
			if !strings.HasPrefix(fields[5], "ro,") && fields[5] != "ro" {
				t.Fatalf("%s mount options = %q, want ro", target, fields[5])
			}
			for _, f := range fields[6:] {
				if f == "-" {
					break
				}
				if strings.HasPrefix(f, "shared:") {
					t.Fatalf("%s mount stayed shared (%s) instead of MS_PRIVATE", target, line)
				}
			}
		}
	}
	if !found {
		t.Fatalf("mounted %s not found in /proc/self/mountinfo", target)
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
