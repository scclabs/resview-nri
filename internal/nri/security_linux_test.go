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

	"github.com/scclabs/resview-nri/internal/fusefs"
)

var (
	testCtrKey = fusefs.ContainerKey("hook-test-container")
	testPodKey = podKeyFromRaw("hook-test-pod")
)

func TestSecurityOCIHookBlocksTraversalAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	stdin := func() *strings.Reader { return strings.NewReader(`{"bundle":"/tmp/b"}`) }

	// Unsafe keys must be rejected before reading stdin or touching the filesystem.
	for _, key := range []string{"", "../../etc", "c-1234", "c-GGGGGGGGGGGGGGGG", testPodKey, testCtrKey + "/.."} {
		if err := RunOCIHook(stdin(), HookArgs{RuntimeRoot: dir, ContainerKey: key}); err == nil {
			t.Fatalf("RunOCIHook accepted unsafe container key %q", key)
		}
	}
	for _, key := range []string{"../../etc", "p-1234", testCtrKey} {
		if err := RunOCIHook(stdin(), HookArgs{RuntimeRoot: dir, ContainerKey: testCtrKey, LegacyPodKey: key}); err == nil {
			t.Fatalf("RunOCIHook accepted unsafe legacy pod key %q", key)
		}
	}
	if err := RunOCIHook(strings.NewReader(`{"bundle":"relative/bundle"}`), HookArgs{RuntimeRoot: dir, ContainerKey: testCtrKey}); err == nil {
		t.Fatal("RunOCIHook accepted a relative bundle path")
	}

	// Bundle config.json escaping the bundle must be rejected, as must a symlinked config.json.
	bundle := filepath.Join(dir, "bundle")
	if err := os.MkdirAll(bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), []byte(`{"root":{"path":"../../escape"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveBundleRootfs(bundle); err == nil {
		t.Fatal("resolveBundleRootfs accepted an escaping relative root.path")
	}
	linked := filepath.Join(dir, "linked")
	if err := os.MkdirAll(linked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(bundle, "config.json"), filepath.Join(linked, "config.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveBundleRootfs(linked); err == nil {
		t.Fatal("resolveBundleRootfs followed a symlinked config.json")
	}

	// Bundle root.path pointing at "/" or resolving to the host rootfs inode
	// must be rejected so --oci-hook can never bind-mount over host /proc or /sys.
	hostRootBundle := filepath.Join(dir, "host-root-bundle")
	if err := os.MkdirAll(hostRootBundle, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostRootBundle, "config.json"), []byte(`{"root":{"path":"/"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveBundleRootfs(hostRootBundle); err == nil {
		t.Fatal("resolveBundleRootfs accepted root.path == \"/\"")
	}
	if err := os.Symlink("/", filepath.Join(hostRootBundle, "rootfs")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostRootBundle, "config.json"), []byte(`{"root":{"path":"rootfs"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveBundleRootfs(hostRootBundle); err == nil {
		t.Fatal("resolveBundleRootfs accepted rootfs symlinked to host \"/\"")
	}

	// Symlinks planted in the container rootfs (final or intermediate
	// component) must never be followed, via openat2 or the fallback walk.
	rootfs := filepath.Join(dir, "rootfs")
	if err := os.MkdirAll(filepath.Join(rootfs, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(rootfs, "proc", "meminfo")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(rootfs, "sys")); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"proc/meminfo", "sys/block", "../etc", "proc/../../etc"} {
		if fd, err := openBeneath(rootfs, rel); err == nil {
			_ = unix.Close(fd)
			t.Fatalf("openBeneath(%q) followed a symlink or escaped", rel)
		}
		rootFD, err := unix.Open(rootfs, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		fd, err := openNoFollowWalk(rootFD, filepath.Clean(rel))
		_ = unix.Close(rootFD)
		if err == nil {
			_ = unix.Close(fd)
			t.Fatalf("openNoFollowWalk(%q) followed a symlink or escaped", rel)
		}
	}
	if _, err := openBeneath(rootfs, "proc/meminfo"); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("openBeneath on symlink err = %v, want ELOOP", err)
	}
}

func TestSecurityOCIHookBindMountReadOnlyAndPrivate(t *testing.T) {
	runInMountNamespace(t, "TestSecurityOCIHookBindMountReadOnlyAndPrivate", runBindMountNamespaceChild)
}

func TestOCIHookMountsFUSEViews(t *testing.T) {
	runInMountNamespace(t, "TestOCIHookMountsFUSEViews", func(t *testing.T) { runHookChild(t, false) })
}

func TestOCIHookLegacyPodKeyFallback(t *testing.T) {
	runInMountNamespace(t, "TestOCIHookLegacyPodKeyFallback", func(t *testing.T) { runHookChild(t, true) })
}

// runInMountNamespace re-executes the test binary so child can unshare a
// private user+mount namespace.
func runInMountNamespace(t *testing.T, name string, child func(t *testing.T)) {
	t.Helper()
	if os.Getenv("RESVIEW_MOUNT_TEST_CHILD") == name {
		child(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+name+"$", "-test.v")
	cmd.Env = append(os.Environ(), "RESVIEW_MOUNT_TEST_CHILD="+name)
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), "SKIP_UNSHARE") {
		t.Skipf("user/mount namespace unshare unavailable in this sandbox: %s", out)
	}
	if err != nil {
		t.Fatalf("mount namespace child failed: %v\n%s", err, out)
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

	if err := bindMountBeneath(rootfs, hookMount{src: sysBlockSrc, dst: "sys/block", makePrivate: true}); err != nil {
		t.Fatalf("bindMountBeneath(sys/block): %v", err)
	}
	defer func() { _ = unix.Unmount(filepath.Join(rootfs, "sys", "block"), unix.MNT_DETACH) }()
	if err := bindMountBeneath(rootfs, hookMount{src: fileSrc, dst: "proc/meminfo"}); err != nil {
		t.Fatalf("bindMountBeneath(proc/meminfo): %v", err)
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

func runHookChild(t *testing.T, legacy bool) {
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

	rtRoot := filepath.Join(dir, "runtime")
	fuseDir := filepath.Join(rtRoot, "fuse")
	viewDir := filepath.Join(fuseDir, "c", testCtrKey)
	if legacy {
		viewDir = filepath.Join(rtRoot, "pods", testPodKey, testCtrKey)
	}
	for _, d := range []string{fuseDir, filepath.Join(viewDir, "sys-cpu"), filepath.Join(viewDir, "sys-block", "vda")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, content string) {
		if err := os.WriteFile(p, []byte(content), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(fuseDir, "meminfo"), "MemTotal: 2048 kB\n")
	write(filepath.Join(fuseDir, "cpuinfo"), "processor\t: 0\n")
	write(filepath.Join(fuseDir, "loadavg"), "0.10 0.05 0.01 1/3 99\n")
	for _, f := range []string{"stat", "uptime", "diskstats", "swaps"} {
		write(filepath.Join(fuseDir, f), f+"\n")
	}
	write(filepath.Join(viewDir, "partitions"), "major minor  #blocks  name\n\n")
	write(filepath.Join(viewDir, "sys-cpu", "online"), "0-1\n")
	if legacy {
		write(filepath.Join(fuseDir, "blockstat-vda"), "7 0 14 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")
		write(filepath.Join(viewDir, "sys-block", "vda", "stat"), "0\n")
	} else {
		write(filepath.Join(viewDir, "sys-block", "vda", "stat"), "7 0 14 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")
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
	for _, f := range []string{"meminfo", "cpuinfo", "loadavg", "partitions", "stat", "uptime", "diskstats", "swaps"} {
		if err := os.WriteFile(filepath.Join(rootfs, "proc", f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), []byte(`{"root":{"path":"rootfs"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	args := HookArgs{RuntimeRoot: rtRoot, ContainerKey: testCtrKey}
	if legacy {
		args.LegacyPodKey = testPodKey
	} else {
		args.Modules = fusefs.ModMeminfo | fusefs.ModLoadAvg | fusefs.ModPartitions | fusefs.ModSysCPU | fusefs.ModSysBlock
		args.HasModules = true
	}
	stdin := strings.NewReader(fmt.Sprintf(`{"bundle":%q}`, bundle))
	if err := RunOCIHook(stdin, args); err != nil {
		t.Fatalf("RunOCIHook: %v", err)
	}
	defer func() {
		for _, rel := range []string{"sys/block/vda/stat", "sys/block", "sys/devices/system/cpu", "proc/partitions", "proc/loadavg", "proc/meminfo", "proc/cpuinfo", "proc/stat", "proc/uptime", "proc/diskstats", "proc/swaps"} {
			_ = unix.Unmount(filepath.Join(rootfs, rel), unix.MNT_DETACH)
		}
	}()

	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(rootfs, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(b)
	}
	if got := read("proc/meminfo"); got != "MemTotal: 2048 kB\n" {
		t.Fatalf("proc/meminfo = %q", got)
	}
	if got := read("proc/loadavg"); got != "0.10 0.05 0.01 1/3 99\n" {
		t.Fatalf("proc/loadavg = %q", got)
	}
	wantCPUInfo := ""
	if legacy {
		wantCPUInfo = "processor\t: 0\n" // legacy hooks enable every module
	}
	if got := read("proc/cpuinfo"); got != wantCPUInfo {
		t.Fatalf("proc/cpuinfo = %q, want %q", got, wantCPUInfo)
	}
	if got := read("sys/devices/system/cpu/online"); got != "0-1\n" {
		t.Fatalf("sys-cpu/online = %q", got)
	}
	if got := read("sys/block/vda/stat"); !strings.HasPrefix(got, "7 0 14 ") {
		t.Fatalf("sys/block/vda/stat = %q", got)
	}
	if err := os.WriteFile(filepath.Join(rootfs, "proc", "meminfo"), []byte("x"), 0o644); !errors.Is(err, unix.EROFS) {
		t.Fatalf("expected EROFS writing mounted proc/meminfo, got %v", err)
	}
	if legacy {
		assertPrivateMount(t, filepath.Join(rootfs, "sys", "block"))
	}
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
