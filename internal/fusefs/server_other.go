//go:build !linux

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

package fusefs

import "errors"

var errFuseLinuxOnly = errors.New("resview-nri FUSE server is supported on Linux only")

// EnsureFuseDaemon is Linux-only.
func EnsureFuseDaemon(string, string, string, FuseOptions, func(string, ...any)) error {
	return errFuseLinuxOnly
}

// RunDetachedFuse is Linux-only.
func RunDetachedFuse(string, string, bool, FuseOptions, func(string, ...any)) error {
	return errFuseLinuxOnly
}

// RunFuseHolder is Linux-only.
func RunFuseHolder(string, func(string, ...any)) error {
	return errFuseLinuxOnly
}

// EnsureSharedDir is Linux-only.
func EnsureSharedDir(string) error {
	return errors.New("resview-nri is supported on Linux only")
}

// PingHandoff is Linux-only.
func PingHandoff(string) (string, bool) {
	return "", false
}

// QueryStatus is Linux-only.
func QueryStatus(string) (*ServerStatus, error) {
	return nil, errFuseLinuxOnly
}

// RequestShutdown is Linux-only.
func RequestShutdown(string) error {
	return errFuseLinuxOnly
}

// RequestEscrow is Linux-only.
func RequestEscrow(string) error {
	return errFuseLinuxOnly
}

// IsFuseMountHealthy is Linux-only.
func IsFuseMountHealthy(string) bool {
	return false
}

// HolderHasFD is Linux-only.
func HolderHasFD(string) bool {
	return false
}

// CleanupRuntime is Linux-only.
func CleanupRuntime(string, string, bool, func(string, ...any)) error {
	return errFuseLinuxOnly
}
