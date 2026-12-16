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

package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/scclabs/resview-nri/internal/fusefs"
)

type cliStatusReport struct {
	Version    string               `json:"version"`
	NRIReady   bool                 `json:"nriReady"`
	NRISocket  bool                 `json:"nriSocket"`
	FUSEAlive  bool                 `json:"fuseAlive"`
	FUSEError  string               `json:"fuseError,omitempty"`
	FUSEStatus *fusefs.ServerStatus `json:"fuseStatus,omitempty"`
}

func TestE2ECLIVersionAndInvalidFlagContracts(t *testing.T) {
	stdout, stderr, code := runBinary(t, "", "--version")
	if code != 0 {
		t.Fatalf("--version exit=%d stderr=%q", code, stderr)
	}
	if strings.TrimSpace(stdout) != testBinaryVersion {
		t.Fatalf("--version stdout=%q, want %q", strings.TrimSpace(stdout), testBinaryVersion)
	}

	invalidCases := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{
			name:     "unknown flag",
			args:     []string{"--no-such-flag"},
			wantCode: 2,
			wantErr:  "flag provided but not defined",
		},
		{
			name:     "traversal disk prefix",
			args:     []string{"--disk-name-prefix=../evil"},
			wantCode: 2,
			wantErr:  "invalid --disk-name-prefix",
		},
		{
			name:     "empty disk prefix",
			args:     []string{"--disk-name-prefix="},
			wantCode: 2,
			wantErr:  "invalid --disk-name-prefix",
		},
		{
			name:     "oversized disk prefix",
			args:     []string{"--disk-name-prefix=abcdefghijklmnop"},
			wantCode: 2,
			wantErr:  "invalid --disk-name-prefix",
		},
		{
			name:     "unknown disabled module",
			args:     []string{"--disabled-modules=meminfo,no_such_module"},
			wantCode: 2,
			wantErr:  "unknown module",
		},
		{
			name:     "malformed pod label selector missing equals",
			args:     []string{"--pod-label-selector=app"},
			wantCode: 2,
			wantErr:  "invalid pod label selector",
		},
		{
			name:     "malformed pod label selector empty key",
			args:     []string{"--pod-label-selector==value"},
			wantCode: 2,
			wantErr:  "invalid pod label selector",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, stderr, code := runBinary(t, "", tc.args...)
			if code != tc.wantCode {
				t.Fatalf("args=%v exit=%d, want %d (stderr=%q)", tc.args, code, tc.wantCode, stderr)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Fatalf("args=%v stderr=%q, want substring %q", tc.args, stderr, tc.wantErr)
			}
		})
	}
}

func TestE2ECLIOCIHookInputValidation(t *testing.T) {
	dir := t.TempDir()
	validKey := fusefs.ContainerKey("cli-validation-ctr")

	cases := []struct {
		name  string
		stdin string
		args  []string
	}{
		{
			name:  "invalid modules non-hex",
			stdin: `{"bundle":"/tmp/bundle"}`,
			args:  []string{"--oci-hook", "--runtime-root=" + dir, "--container-key=" + validKey, "--modules=zz"},
		},
		{
			name:  "invalid modules missing 0x prefix",
			stdin: `{"bundle":"/tmp/bundle"}`,
			args:  []string{"--oci-hook", "--runtime-root=" + dir, "--container-key=" + validKey, "--modules=fff"},
		},
		{
			name:  "invalid modules unknown high bit",
			stdin: `{"bundle":"/tmp/bundle"}`,
			args:  []string{"--oci-hook", "--runtime-root=" + dir, "--container-key=" + validKey, "--modules=0x10000"},
		},
		{
			name:  "invalid container key traversal",
			stdin: `{"bundle":"/tmp/bundle"}`,
			args:  []string{"--oci-hook", "--runtime-root=" + dir, "--container-key=../../etc"},
		},
		{
			name:  "invalid legacy pod key",
			stdin: `{"bundle":"/tmp/bundle"}`,
			args:  []string{"--oci-hook", "--runtime-root=" + dir, "--container-key=" + validKey, "--pod-key=../../etc"},
		},
		{
			name:  "malformed OCI stdin JSON",
			stdin: `{not-json`,
			args:  []string{"--oci-hook", "--runtime-root=" + dir, "--container-key=" + validKey, "--modules=0x3"},
		},
		{
			name:  "relative bundle path",
			stdin: `{"bundle":"relative/path"}`,
			args:  []string{"--oci-hook", "--runtime-root=" + dir, "--container-key=" + validKey, "--modules=0x3"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, stderr, code := runBinary(t, tc.stdin, tc.args...)
			if code != 1 {
				t.Fatalf("expected exit 1 for %s, got %d (stderr=%q)", tc.name, code, stderr)
			}
			if !strings.Contains(stderr, "--oci-hook") {
				t.Fatalf("expected --oci-hook error context in stderr, got %q", stderr)
			}
		})
	}
}

func TestE2ECLIHealthCheckStatusAndCleanupContracts(t *testing.T) {
	dir := shortTempDir(t, "rv-cli-")
	readyFile := filepath.Join(dir, "ready")
	rtRoot := filepath.Join(dir, "rt")
	sockPath := filepath.Join(dir, "nri.sock")

	// 1. Missing ready file -> --health-check fails with exit 1.
	_, stderr, code := runBinary(t, "",
		"--health-check",
		"--socket-path="+sockPath,
		"--ready-file="+readyFile,
		"--runtime-root="+rtRoot,
	)
	if code != 1 || !strings.Contains(stderr, "not ready") {
		t.Fatalf("missing ready file: code=%d stderr=%q", code, stderr)
	}

	// 2. Ready file exists, NRI socket is regular file (not socket) -> exit 1.
	if err := os.WriteFile(readyFile, []byte(testBinaryVersion+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sockPath, []byte("not-a-socket"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = runBinary(t, "",
		"--health-check",
		"--socket-path="+sockPath,
		"--ready-file="+readyFile,
		"--runtime-root="+rtRoot,
	)
	if code != 1 || !strings.Contains(stderr, "not a unix socket") {
		t.Fatalf("regular file socket: code=%d stderr=%q", code, stderr)
	}

	// 3. Real Unix socket exists, FUSE handoff unresponsive -> --health-check fails fast.
	listenDummyUnixSock(t, sockPath)
	_, stderr, code = runBinary(t, "",
		"--health-check",
		"--socket-path="+sockPath,
		"--ready-file="+readyFile,
		"--runtime-root="+rtRoot,
	)
	if code != 1 || !strings.Contains(stderr, "handoff socket unresponsive") {
		t.Fatalf("unresponsive handoff: code=%d stderr=%q", code, stderr)
	}

	// 4. --status outputs valid JSON contract even when FUSE is down (exit 1).
	stdout, _, code := runBinary(t, "",
		"--status",
		"--socket-path="+sockPath,
		"--ready-file="+readyFile,
		"--runtime-root="+rtRoot,
	)
	if code != 1 {
		t.Fatalf("--status when FUSE down: exit=%d, want 1 (stdout=%q)", code, stdout)
	}
	var rep cliStatusReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("decode --status JSON: %v\n%s", err, stdout)
	}
	if rep.Version != testBinaryVersion || !rep.NRIReady || !rep.NRISocket || rep.FUSEAlive || rep.FUSEError == "" {
		t.Fatalf("unexpected --status report: %+v", rep)
	}

	// 5. --cleanup refuses unsafe runtime roots ("/", ".", "").
	for _, badRoot := range []string{"/", ".", ""} {
		_, _, code := runBinary(t, "", "--cleanup", "--runtime-root="+badRoot)
		if code == 0 {
			t.Fatalf("--cleanup accepted unsafe --runtime-root=%q", badRoot)
		}
	}

	// 6. On Linux, --cleanup on a non-mounted temp directory removes all runtime files cleanly.
	if runtime.GOOS == "linux" {
		cleanDir := filepath.Join(dir, "clean-rt")
		optDir := filepath.Join(dir, "clean-opt")
		binFile := filepath.Join(optDir, "bin", "resview-nri")
		for _, sub := range []string{"fuse", "pods", "state"} {
			if err := os.MkdirAll(filepath.Join(cleanDir, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Dir(binFile), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"handoff.sock", fusefs.HolderSockName, "fused.log", "fused.log.1", fusefs.SlabFileName, "hook.json"} {
			if err := os.WriteFile(filepath.Join(cleanDir, f), []byte("stale"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(binFile, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}

		_, stderr, code := runBinary(t, "",
			"--cleanup",
			"--cleanup-binary",
			"--runtime-root="+cleanDir,
			"--opt-dir="+optDir,
		)
		if code != 0 {
			t.Fatalf("--cleanup failed: code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(cleanDir); !os.IsNotExist(err) {
			t.Fatalf("expected runtime root %s removed by --cleanup, stat err=%v", cleanDir, err)
		}
		if _, err := os.Stat(binFile); !os.IsNotExist(err) {
			t.Fatalf("expected host binary %s removed by --cleanup --cleanup-binary, stat err=%v", binFile, err)
		}
	}
}

func TestE2EHelmChartSecurityAndRenderContract(t *testing.T) {
	helmPath, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm binary not in PATH; skipping Helm chart E2E contract check")
	}
	chartDir := filepath.Join(repoRootDir, "charts", "resview-nri")

	lintOut, err := exec.Command(helmPath, "lint", chartDir).CombinedOutput()
	if err != nil {
		t.Fatalf("helm lint failed: %v\n%s", err, string(lintOut))
	}

	// Default render: verifies security posture and zero-port defaults.
	defaultOut, err := exec.Command(helmPath, "template", "resview-nri", chartDir).CombinedOutput()
	if err != nil {
		t.Fatalf("helm template default failed: %v\n%s", err, string(defaultOut))
	}
	defStr := string(defaultOut)
	for _, want := range []string{
		"kind: DaemonSet",
		"hostPID: true",
		"hostNetwork: false",
		"automountServiceAccountToken: false",
		"enableServiceLinks: false",
		"readOnlyRootFilesystem: true",
		"mountPropagation: Bidirectional",
		"--health-check",
		"GOMEMLIMIT",
	} {
		if !strings.Contains(defStr, want) {
			t.Fatalf("default helm template missing %q", want)
		}
	}
	for _, forbid := range []string{"kind: Service\n", "kind: ServiceMonitor", "kind: ValidatingAdmissionPolicy", "--metrics-addr="} {
		if strings.Contains(defStr, forbid) {
			t.Fatalf("default helm template unexpectedly rendered %q", forbid)
		}
	}

	// Full-featured render: metrics + ServiceMonitor + ValidatingAdmissionPolicy.
	fullOut, err := exec.Command(helmPath, "template", "resview-nri", chartDir,
		"--set", "metrics.addr=:9402",
		"--set", "metrics.serviceMonitor.enabled=true",
		"--set", "admissionPolicy.enabled=true",
		"--set", "admissionPolicy.exemptServiceAccounts={kube-system/controller}",
		"--set", "policy.defaultEnabled=true",
		"--set", "policy.podLabelSelector.resview=enabled",
		"--set", "policy.disabledModules={loadavg,swaps}",
		"--set", "blockDevices.priorityMounts={/mnt/data}",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("helm template full failed: %v\n%s", err, string(fullOut))
	}
	fullStr := string(fullOut)
	for _, want := range []string{
		"kind: Service",
		"kind: ServiceMonitor",
		"kind: ValidatingAdmissionPolicy",
		"kind: ValidatingAdmissionPolicyBinding",
		"system:serviceaccount:kube-system:controller",
		"--metrics-addr=:9402",
		"--default-enabled",
		"--pod-label-selector=resview=enabled",
		"--disabled-modules=loadavg,swaps",
		"--priority-mounts=/mnt/data",
	} {
		if !strings.Contains(fullStr, want) {
			t.Fatalf("full helm template missing %q", want)
		}
	}
}
