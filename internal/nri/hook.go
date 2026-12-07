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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// HookManifest records the enabled virtualization modules for a container's
// OCI CreateContainer hook under <runtimeRoot>/pods/<podKey>/<ctrKey>/hook.json.
type HookManifest struct {
	Modules map[string]bool `json:"modules,omitempty"`
}

// WriteHookManifest atomically writes m to dst.
func WriteHookManifest(dst string, m HookManifest) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir hook manifest dir %s: %w", dir, err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal hook manifest: %w", err)
	}
	tmpFile, err := os.CreateTemp(dir, filepath.Base(dst)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp hook manifest in %s: %w", dir, err)
	}
	tmpName := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmpFile.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("write hook manifest %s: %w", tmpName, err)
	}
	if err := tmpFile.Chmod(0o644); err != nil {
		cleanup()
		return fmt.Errorf("chmod hook manifest %s: %w", tmpName, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close hook manifest %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("commit hook manifest %s: %w", dst, err)
	}
	return nil
}

// ReadHookManifest loads a HookManifest from src, rejecting non-regular files and symlinks.
func ReadHookManifest(src string) (HookManifest, bool) {
	fi, err := os.Lstat(src)
	if err != nil || !fi.Mode().IsRegular() {
		return HookManifest{}, false
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return HookManifest{}, false
	}
	var m HookManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return HookManifest{}, false
	}
	return m, true
}

func isValidPrefixedHexKey(key, prefix string) bool {
	if len(key) != len(prefix)+16 || !strings.HasPrefix(key, prefix) {
		return false
	}
	for i := len(prefix); i < len(key); i++ {
		c := key[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isValidPodKey(podKey string) bool {
	return isValidPrefixedHexKey(podKey, "p-")
}

func isValidContainerKey(ctrKey string) bool {
	return isValidPrefixedHexKey(ctrKey, "c-")
}

// RunOCIHook executes the OCI CreateContainer hook for the Pod-level view dir.
func RunOCIHook(stdin io.Reader, runtimeRoot, podKey string) error {
	return RunOCIHookContainer(stdin, runtimeRoot, podKey, "")
}
