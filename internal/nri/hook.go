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

import "github.com/scclabs/resview-nri/internal/fusefs"

// HookArgs are the OCI CreateContainer hook arguments injected by CreateContainer.
type HookArgs struct {
	RuntimeRoot  string
	ContainerKey string
	// Modules is the enabled module mask (--modules); 0 means "not given"
	// and enables every module.
	Modules    fusefs.Modules
	HasModules bool
	// LegacyPodKey is set by hooks injected by a v0.2 plugin (--pod-key).
	LegacyPodKey string
}

func isValidPrefixedHexKey(key, prefix string) bool {
	if len(key) != len(prefix)+16 || key[:len(prefix)] != prefix {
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

// isValidPodKey validates a legacy (v0.2) "p-<16 hex>" Pod key.
func isValidPodKey(podKey string) bool {
	return isValidPrefixedHexKey(podKey, "p-")
}

// isValidContainerKey validates a "c-<16 hex>" container key.
func isValidContainerKey(ctrKey string) bool {
	return isValidPrefixedHexKey(ctrKey, "c-")
}
