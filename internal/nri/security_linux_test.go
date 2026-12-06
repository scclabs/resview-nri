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
	"path/filepath"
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
