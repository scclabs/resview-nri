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

	validKey := "p-0123456789abcdef"
	// Relative bundle path must be rejected.
	if err := RunOCIHook(strings.NewReader(`{"bundle":"relative/bundle"}`), dir, validKey); err == nil {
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

func runBindMountNamespaceChild(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Create an isolated user+mount namespace so tests work unprivileged as well as root.
	uid := os.Getuid()
	gid := os.Getgid()
	if err := unix.Unshare(unix.CLONE_NEWUSER | unix.CLONE_NEWNS); err != nil {
		if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
			t.Logf("SKIP_UNSHARE: %v", err)
			return
		}
	} else {
		_ = os.WriteFile("/proc/self/setgroups", []byte("deny"), 0o644)
		_ = os.WriteFile("/proc/self/uid_map", []byte("0 "+itoa(uid)+" 1\n"), 0o644)
		_ = os.WriteFile("/proc/self/gid_map", []byte("0 "+itoa(gid)+" 1\n"), 0o644)
	}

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

	// Verify /proc/self/mountinfo shows ro and NO shared: peer group on sys/block.
	mountinfo, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	sysBlockTarget := filepath.Join(rootfs, "sys", "block")
	foundSysBlock := false
	for line := range strings.SplitSeq(string(mountinfo), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 7 && fields[4] == sysBlockTarget {
			foundSysBlock = true
			if !strings.HasPrefix(fields[5], "ro,") && fields[5] != "ro" {
				t.Fatalf("sys/block mount options = %q, want ro", fields[5])
			}
			for _, f := range fields[6:] {
				if f == "-" {
					break
				}
				if strings.HasPrefix(f, "shared:") {
					t.Fatalf("sys/block mount stayed shared (%s) instead of MS_PRIVATE", line)
				}
			}
		}
	}
	if !foundSysBlock {
		t.Fatalf("mounted %s not found in /proc/self/mountinfo", sysBlockTarget)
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
