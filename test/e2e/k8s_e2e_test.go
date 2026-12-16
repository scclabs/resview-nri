//go:build e2e_k8s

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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func k8sTestImage() string {
	if img := strings.TrimSpace(os.Getenv("RESVIEW_K8S_TEST_IMAGE")); img != "" {
		return img
	}
	return "alpine:3.20"
}

func kubectlRun(t testing.TB, stdin string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	fullArgs := make([]string, 0, len(args)+2)
	if kubeCtx := strings.TrimSpace(os.Getenv("RESVIEW_K8S_CONTEXT")); kubeCtx != "" {
		fullArgs = append(fullArgs, "--context="+kubeCtx)
	}
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "kubectl", fullArgs...)
	if stdin != "" {
		cmd.Stdin = bytes.NewBufferString(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustKubectl(t testing.TB, stdin string, args ...string) string {
	t.Helper()
	out, err := kubectlRun(t, stdin, args...)
	if err != nil {
		t.Fatalf("kubectl %v failed: %v\n%s", args, err, out)
	}
	return out
}

func requireK8sClusterWithResview(t testing.TB) {
	t.Helper()
	if _, err := exec.LookPath("kubectl"); err != nil {
		t.Skip("kubectl not in PATH")
	}
	out, err := kubectlRun(t, "", "-n", "kube-system", "get", "ds", "resview-nri", "-o", "name")
	if err != nil || !strings.Contains(out, "resview-nri") {
		t.Skipf("resview-nri DaemonSet not present in current cluster: %v (%s)", err, strings.TrimSpace(out))
	}
}

func createEphemeralPSABaselineNamespace(t testing.TB, suffix string) string {
	t.Helper()
	ns := fmt.Sprintf("resview-e2e-%s-%d", suffix, time.Now().UnixNano()%1_000_000)
	return createNamedPSABaselineNamespace(t, ns)
}

func createNamedPSABaselineNamespace(t testing.TB, ns string) string {
	t.Helper()
	manifest := fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %s
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/warn: baseline
    app.kubernetes.io/part-of: resview-nri-e2e
`, ns)
	mustKubectl(t, manifest, "apply", "-f", "-")
	t.Cleanup(func() {
		_, _ = kubectlRun(t, "", "delete", "ns", ns, "--wait=true", "--timeout=90s", "--ignore-not-found=true")
		waitUntil(t, 60*time.Second, "namespace "+ns+" deletion", func() bool {
			_, err := kubectlRun(t, "", "get", "ns", ns)
			return err != nil
		})
	})
	return ns
}

func waitForPodReady(t testing.TB, ns, pod string) {
	t.Helper()
	out, err := kubectlRun(t, "", "-n", ns, "wait", "--for=condition=Ready", "pod/"+pod, "--timeout=90s")
	if err != nil {
		desc, _ := kubectlRun(t, "", "-n", ns, "describe", "pod", pod)
		t.Fatalf("pod %s/%s not ready: %v\nwait out: %s\ndescribe:\n%s", ns, pod, err, out, desc)
	}
}

func podExec(t testing.TB, ns, pod, container, script string) string {
	t.Helper()
	args := []string{"-n", ns, "exec", pod}
	if container != "" {
		args = append(args, "-c", container)
	}
	args = append(args, "--", "sh", "-eu", "-c", script)
	return mustKubectl(t, "", args...)
}

func parseK8sMeminfoKB(content, key string) int64 {
	for line := range strings.SplitSeq(content, "\n") {
		if rest, ok := strings.CutPrefix(line, key+":"); ok {
			fields := strings.Fields(rest)
			if len(fields) >= 1 {
				v, _ := strconv.ParseInt(fields[0], 10, 64)
				return v
			}
		}
	}
	return -1
}

func TestE2EK8sDaemonSetHealthStatusAndHardening(t *testing.T) {
	requireK8sClusterWithResview(t)

	// 1. Verify DaemonSet security posture.
	dsJSON := mustKubectl(t, "", "-n", "kube-system", "get", "ds", "resview-nri", "-o", "json")
	var ds struct {
		Spec struct {
			Template struct {
				Spec struct {
					HostPID                      bool  `json:"hostPID"`
					HostNetwork                  bool  `json:"hostNetwork"`
					AutomountServiceAccountToken *bool `json:"automountServiceAccountToken"`
					Containers                   []struct {
						SecurityContext struct {
							ReadOnlyRootFilesystem bool `json:"readOnlyRootFilesystem"`
						} `json:"securityContext"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(dsJSON), &ds); err != nil {
		t.Fatalf("parse DaemonSet JSON: %v", err)
	}
	spec := ds.Spec.Template.Spec
	if !spec.HostPID || spec.HostNetwork || (spec.AutomountServiceAccountToken != nil && *spec.AutomountServiceAccountToken) {
		t.Fatalf("unexpected DaemonSet pod security spec: hostPID=%v hostNetwork=%v automountSA=%v",
			spec.HostPID, spec.HostNetwork, spec.AutomountServiceAccountToken)
	}
	if len(spec.Containers) == 0 || !spec.Containers[0].SecurityContext.ReadOnlyRootFilesystem {
		t.Fatalf("expected DaemonSet container readOnlyRootFilesystem=true")
	}

	// 2. Verify every resview-nri DaemonSet Pod passes --health-check and --status with capabilitiesDropped=true.
	podsRaw := strings.TrimSpace(mustKubectl(t, "", "-n", "kube-system", "get", "pods",
		"-l", "app.kubernetes.io/name=resview-nri",
		"-o", "jsonpath={.items[*].metadata.name}",
	))
	podNames := strings.Fields(podsRaw)
	if len(podNames) == 0 {
		t.Fatal("no resview-nri DaemonSet pods found")
	}
	for _, podName := range podNames {
		mustKubectl(t, "", "-n", "kube-system", "exec", podName, "--",
			"/resview-nri", "--health-check",
			"--socket-path=/var/run/nri/nri.sock",
			"--runtime-root=/run/resview-nri",
		)
		statusOut := mustKubectl(t, "", "-n", "kube-system", "exec", podName, "--",
			"/resview-nri", "--status",
			"--socket-path=/var/run/nri/nri.sock",
			"--runtime-root=/run/resview-nri",
		)
		var rep cliStatusReport
		if err := json.Unmarshal([]byte(statusOut), &rep); err != nil {
			t.Fatalf("pod %s --status invalid JSON: %v\n%s", podName, err, statusOut)
		}
		if !rep.NRIReady || !rep.NRISocket || !rep.FUSEAlive || rep.FUSEStatus == nil || !rep.FUSEStatus.CapabilitiesDropped {
			t.Fatalf("pod %s unhealthy status: %+v", podName, rep)
		}
	}
}

func checkResviewAnnotationsAllowed(t testing.TB, ns string) (bool, string) {
	t.Helper()
	probe := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: vap-probe
  namespace: %s
  annotations:
    resview.nri.scclabs.dev/enable: "true"
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: %s
      command: ["true"]
`, ns, k8sTestImage())
	out, err := kubectlRun(t, probe, "apply", "--dry-run=server", "-f", "-")
	if err == nil {
		return true, ""
	}
	if strings.Contains(out, "ValidatingAdmissionPolicy") || strings.Contains(out, "is forbidden") {
		return false, strings.TrimSpace(out)
	}
	t.Fatalf("unexpected server dry-run error probing resview annotations: %v\n%s", err, out)
	return false, ""
}

func TestE2EK8sPSABaselinePositiveViewsMultiContainerAndInvalidAnnotations(t *testing.T) {
	requireK8sClusterWithResview(t)

	ns := createEphemeralPSABaselineNamespace(t, "core")
	img := k8sTestImage()

	// Always verify an unannotated opt-out Pod runs cleanly under PSA baseline and sees host memory.
	var hostOnline string
	t.Run("optout_psa_baseline", func(t *testing.T) {
		optOutManifest := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: optout-pod
  namespace: %s
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: %s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "100m", memory: "64Mi" }
        limits: { cpu: "1", memory: "256Mi" }
`, ns, img)
		mustKubectl(t, optOutManifest, "apply", "-f", "-")
		waitForPodReady(t, ns, "optout-pod")
		optoutMem := parseK8sMeminfoKB(podExec(t, ns, "optout-pod", "app", "cat /proc/meminfo"), "MemTotal")
		if optoutMem <= 2*1024*1024 {
			t.Fatalf("optout-pod unexpectedly virtualized: MemTotal = %d kB", optoutMem)
		}
		hostOnline = strings.TrimSpace(podExec(t, ns, "optout-pod", "app", "cat /sys/devices/system/cpu/online"))
	})

	t.Run("opted_in_views_and_multi_container", func(t *testing.T) {
		if allowed, reason := checkResviewAnnotationsAllowed(t, ns); !allowed {
			t.Skipf("cluster admission policy restricts resview.nri.scclabs.dev/* annotations for current kubeconfig identity (VAP enforcement verified): %s", reason)
		}

		manifests := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: optin-pod
  namespace: %[1]s
  annotations:
    resview.nri.scclabs.dev/enable: "true"
    resview.nri.scclabs.dev/scope: "container"
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: %[2]s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "500m", memory: "128Mi" }
        limits: { cpu: "2", memory: "512Mi" }
---
apiVersion: v1
kind: Pod
metadata:
  name: multi-ctr-pod
  namespace: %[1]s
  annotations:
    resview.nri.scclabs.dev/enable: "true"
    resview.nri.scclabs.dev/scope.app: "container"
    resview.nri.scclabs.dev/cpu-override.app: "3"
    resview.nri.scclabs.dev/mem-override.app: "1Gi"
    resview.nri.scclabs.dev/single-process-oom.app: "true"
    resview.nri.scclabs.dev/scope.sidecar: "container"
    resview.nri.scclabs.dev/modules.sidecar: "meminfo,cpuinfo"
    resview.nri.scclabs.dev/enable.optout: "false"
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: %[2]s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "200m", memory: "128Mi" }
        limits: { cpu: "2", memory: "512Mi" }
    - name: sidecar
      image: %[2]s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "100m", memory: "64Mi" }
        limits: { cpu: "1", memory: "256Mi" }
    - name: optout
      image: %[2]s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "100m", memory: "64Mi" }
        limits: { cpu: "1", memory: "256Mi" }
---
apiVersion: v1
kind: Pod
metadata:
  name: invalid-ann-pod
  namespace: %[1]s
  annotations:
    resview.nri.scclabs.dev/enable: "true"
    resview.nri.scclabs.dev/scope: "container"
    resview.nri.scclabs.dev/mem-override: "99999999999999999999Ti"
    resview.nri.scclabs.dev/cpu-override: "-5"
    resview.nri.scclabs.dev/cpu-rounding: "bogus"
    resview.nri.scclabs.dev/modules: "-swaps,bogus_mod"
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: %[2]s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "100m", memory: "64Mi" }
        limits: { cpu: "1", memory: "384Mi" }
`, ns, img)

		mustKubectl(t, manifests, "apply", "-f", "-")
		for _, pod := range []string{"optin-pod", "multi-ctr-pod", "invalid-ann-pod"} {
			waitForPodReady(t, ns, pod)
		}

		// 1. Validate optin-pod: all virtualized /proc & /sys views + read-only enforcement.
		memOut := podExec(t, ns, "optin-pod", "app", "cat /proc/meminfo")
		if got := parseK8sMeminfoKB(memOut, "MemTotal"); got != 512*1024 {
			t.Fatalf("optin-pod MemTotal = %d kB, want %d kB", got, 512*1024)
		}
		if got := parseK8sMeminfoKB(memOut, "HugePages_Total"); got != 0 {
			t.Fatalf("optin-pod HugePages_Total = %d, want 0", got)
		}
		cpuInfo := podExec(t, ns, "optin-pod", "app", "cat /proc/cpuinfo")
		if cnt := strings.Count(cpuInfo, "processor\t:"); cnt != 2 {
			t.Fatalf("optin-pod /proc/cpuinfo processor count = %d, want 2", cnt)
		}
		if online := strings.TrimSpace(podExec(t, ns, "optin-pod", "app", "cat /sys/devices/system/cpu/online")); online != "0-1" {
			t.Fatalf("optin-pod sys/cpu/online = %q, want 0-1", online)
		}
		if kmax := strings.TrimSpace(podExec(t, ns, "optin-pod", "app", "cat /sys/devices/system/cpu/kernel_max")); kmax != "1" {
			t.Fatalf("optin-pod sys/cpu/kernel_max = %q, want 1", kmax)
		}
		nodeMem := podExec(t, ns, "optin-pod", "app", "cat /sys/devices/system/node/node0/meminfo")
		if !strings.Contains(nodeMem, "524288 kB") {
			t.Fatalf("optin-pod node0/meminfo missing 524288 kB:\n%s", nodeMem)
		}
		statOut := podExec(t, ns, "optin-pod", "app", "cat /proc/stat")
		if !strings.Contains(statOut, "\ncpu0 ") || !strings.Contains(statOut, "\ncpu1 ") || strings.Contains(statOut, "\ncpu2 ") {
			t.Fatalf("optin-pod /proc/stat mismatch:\n%s", statOut)
		}
		upFields := strings.Fields(podExec(t, ns, "optin-pod", "app", "cat /proc/uptime"))
		if len(upFields) != 2 {
			t.Fatalf("optin-pod /proc/uptime invalid: %v", upFields)
		}
		if upSec, err := strconv.ParseFloat(upFields[0], 64); err != nil || upSec < 0 || upSec > 600 {
			t.Fatalf("optin-pod uptime = %q (expected short container uptime)", upFields[0])
		}
		laFields := strings.Fields(podExec(t, ns, "optin-pod", "app", "cat /proc/loadavg"))
		if len(laFields) != 5 {
			t.Fatalf("optin-pod /proc/loadavg invalid: %v", laFields)
		}
		if lastPID, err := strconv.Atoi(laFields[4]); err != nil || lastPID <= 0 || lastPID > 1000 {
			t.Fatalf("optin-pod /proc/loadavg last_pid = %q (expected inner container PID, not host PID)", laFields[4])
		}
		swapsOut := podExec(t, ns, "optin-pod", "app", "cat /proc/swaps")
		if !strings.HasPrefix(swapsOut, "Filename\t") {
			t.Fatalf("optin-pod /proc/swaps unexpected: %q", swapsOut)
		}
		for _, p := range []string{"/proc/pressure/cpu", "/proc/pressure/memory", "/proc/pressure/io"} {
			prOut := podExec(t, ns, "optin-pod", "app", "cat "+p)
			if !strings.Contains(prOut, "some avg10=") {
				t.Fatalf("optin-pod %s unexpected: %q", p, prOut)
			}
		}
		if ds := strings.TrimSpace(podExec(t, ns, "optin-pod", "app", "cat /proc/diskstats")); ds != "" {
			t.Fatalf("optin-pod /proc/diskstats leaked host disks: %q", ds)
		}
		if blk := strings.TrimSpace(podExec(t, ns, "optin-pod", "app", "ls -A /sys/block")); blk != "" {
			t.Fatalf("optin-pod /sys/block leaked host disks: %q", blk)
		}
		roCheck := strings.TrimSpace(podExec(t, ns, "optin-pod", "app",
			"(sh -c 'echo x > /proc/meminfo' 2>/dev/null && echo WRITABLE) || echo READONLY",
		))
		if roCheck != "READONLY" {
			t.Fatalf("expected /proc/meminfo read-only, got %q", roCheck)
		}

		// 2. Validate multi-ctr-pod per-container annotations & isolation.
		appMem := parseK8sMeminfoKB(podExec(t, ns, "multi-ctr-pod", "app", "cat /proc/meminfo"), "MemTotal")
		if appMem != 1024*1024 {
			t.Fatalf("multi-ctr-pod/app MemTotal = %d kB, want 1GiB override", appMem)
		}
		if appCPUs := strings.Count(podExec(t, ns, "multi-ctr-pod", "app", "cat /proc/cpuinfo"), "processor\t:"); appCPUs != 3 {
			t.Fatalf("multi-ctr-pod/app cpuinfo count = %d, want 3 (cpu-override)", appCPUs)
		}
		if appOnline := strings.TrimSpace(podExec(t, ns, "multi-ctr-pod", "app", "cat /sys/devices/system/cpu/online")); appOnline != "0-2" {
			t.Fatalf("multi-ctr-pod/app sys/cpu/online = %q, want 0-2", appOnline)
		}
		if oomGrp := strings.TrimSpace(podExec(t, ns, "multi-ctr-pod", "app", "cat /sys/fs/cgroup/memory.oom.group")); oomGrp != "0" {
			t.Fatalf("multi-ctr-pod/app memory.oom.group = %q, want 0 (single-process-oom)", oomGrp)
		}

		sideMem := parseK8sMeminfoKB(podExec(t, ns, "multi-ctr-pod", "sidecar", "cat /proc/meminfo"), "MemTotal")
		if sideMem != 256*1024 {
			t.Fatalf("multi-ctr-pod/sidecar MemTotal = %d kB, want 256MiB", sideMem)
		}
		sideCPU := strings.Count(podExec(t, ns, "multi-ctr-pod", "sidecar", "cat /proc/cpuinfo"), "processor\t:")
		if sideCPU != 1 {
			t.Fatalf("multi-ctr-pod/sidecar cpuinfo count = %d, want 1", sideCPU)
		}
		sideOnline := strings.TrimSpace(podExec(t, ns, "multi-ctr-pod", "sidecar", "cat /sys/devices/system/cpu/online"))
		if sideOnline != hostOnline {
			t.Fatalf("multi-ctr-pod/sidecar sys-cpu should be unvirtualized (modules=meminfo,cpuinfo): got %q, want host %q", sideOnline, hostOnline)
		}

		optoutCtrMem := parseK8sMeminfoKB(podExec(t, ns, "multi-ctr-pod", "optout", "cat /proc/meminfo"), "MemTotal")
		if optoutCtrMem <= 2*1024*1024 {
			t.Fatalf("multi-ctr-pod/optout should not be virtualized, got MemTotal = %d kB", optoutCtrMem)
		}

		// 3. Validate invalid-ann-pod fell back safely to container limits (384Mi, 1 CPU).
		invMem := parseK8sMeminfoKB(podExec(t, ns, "invalid-ann-pod", "app", "cat /proc/meminfo"), "MemTotal")
		if invMem != 384*1024 {
			t.Fatalf("invalid-ann-pod MemTotal = %d kB, want 384MiB fallback", invMem)
		}
		if invCPUs := strings.Count(podExec(t, ns, "invalid-ann-pod", "app", "cat /proc/cpuinfo"), "processor\t:"); invCPUs != 1 {
			t.Fatalf("invalid-ann-pod cpuinfo count = %d, want 1", invCPUs)
		}
		if invOnline := strings.TrimSpace(podExec(t, ns, "invalid-ann-pod", "app", "cat /sys/devices/system/cpu/online")); invOnline != "0" {
			t.Fatalf("invalid-ann-pod sys/cpu/online = %q, want 0", invOnline)
		}
	})
}

// TestE2EK8sPolicyDrivenPSABaselineViews tests real opted-in non-privileged
// PSA baseline Pods using DaemonSet policy selectors (--default-enabled +
// --include-namespaces + --pod-label-selector), which requires zero Pod
// annotations and works seamlessly on VAP-protected clusters.
// Set RESVIEW_K8S_POLICY_NS and RESVIEW_K8S_POLICY_LABEL (key=value) to run.
func TestE2EK8sPolicyDrivenPSABaselineViews(t *testing.T) {
	requireK8sClusterWithResview(t)

	policyNS := strings.TrimSpace(os.Getenv("RESVIEW_K8S_POLICY_NS"))
	policyLabel := strings.TrimSpace(os.Getenv("RESVIEW_K8S_POLICY_LABEL"))
	if policyNS == "" || policyLabel == "" {
		t.Skip("set RESVIEW_K8S_POLICY_NS and RESVIEW_K8S_POLICY_LABEL (key=value) to run policy-driven live Pod E2E")
	}
	labelKey, labelVal, ok := strings.Cut(policyLabel, "=")
	if !ok || strings.TrimSpace(labelKey) == "" {
		t.Fatalf("invalid RESVIEW_K8S_POLICY_LABEL %q (expected key=value)", policyLabel)
	}
	labelKey, labelVal = strings.TrimSpace(labelKey), strings.TrimSpace(labelVal)

	ns := createNamedPSABaselineNamespace(t, policyNS)
	img := k8sTestImage()

	manifests := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: policy-optin-pod
  namespace: %[1]s
  labels:
    %[3]s: %[4]q
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: %[2]s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "500m", memory: "128Mi" }
        limits: { cpu: "2", memory: "512Mi" }
---
apiVersion: v1
kind: Pod
metadata:
  name: policy-optout-pod
  namespace: %[1]s
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: %[2]s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "100m", memory: "64Mi" }
        limits: { cpu: "1", memory: "256Mi" }
---
apiVersion: v1
kind: Pod
metadata:
  name: policy-iso-a
  namespace: %[1]s
  labels:
    %[3]s: %[4]q
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: %[2]s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "100m", memory: "64Mi" }
        limits: { cpu: "1", memory: "256Mi" }
---
apiVersion: v1
kind: Pod
metadata:
  name: policy-iso-b
  namespace: %[1]s
  labels:
    %[3]s: %[4]q
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: %[2]s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "200m", memory: "128Mi" }
        limits: { cpu: "2", memory: "640Mi" }
`, ns, img, labelKey, labelVal)

	mustKubectl(t, manifests, "apply", "-f", "-")
	for _, pod := range []string{"policy-optin-pod", "policy-optout-pod", "policy-iso-a", "policy-iso-b"} {
		waitForPodReady(t, ns, pod)
	}

	// 1. Validate policy-optin-pod: full virtualized /proc & /sys views + read-only enforcement.
	memOut := podExec(t, ns, "policy-optin-pod", "app", "cat /proc/meminfo")
	if got := parseK8sMeminfoKB(memOut, "MemTotal"); got != 512*1024 {
		t.Fatalf("policy-optin-pod MemTotal = %d kB, want %d kB", got, 512*1024)
	}
	if got := parseK8sMeminfoKB(memOut, "HugePages_Total"); got != 0 {
		t.Fatalf("policy-optin-pod HugePages_Total = %d, want 0", got)
	}
	cpuInfo := podExec(t, ns, "policy-optin-pod", "app", "cat /proc/cpuinfo")
	if cnt := strings.Count(cpuInfo, "processor\t:"); cnt != 2 {
		t.Fatalf("policy-optin-pod /proc/cpuinfo processor count = %d, want 2", cnt)
	}
	if online := strings.TrimSpace(podExec(t, ns, "policy-optin-pod", "app", "cat /sys/devices/system/cpu/online")); online != "0-1" {
		t.Fatalf("policy-optin-pod sys/cpu/online = %q, want 0-1", online)
	}
	if kmax := strings.TrimSpace(podExec(t, ns, "policy-optin-pod", "app", "cat /sys/devices/system/cpu/kernel_max")); kmax != "1" {
		t.Fatalf("policy-optin-pod sys/cpu/kernel_max = %q, want 1", kmax)
	}
	if memAvail := parseK8sMeminfoKB(memOut, "MemAvailable"); memAvail <= 0 || memAvail > 512*1024 {
		t.Fatalf("policy-optin-pod MemAvailable = %d kB, want within (0, 524288]", memAvail)
	}
	nodeMem := podExec(t, ns, "policy-optin-pod", "app", "cat /sys/devices/system/node/node0/meminfo")
	if !strings.Contains(nodeMem, "524288 kB") {
		t.Fatalf("policy-optin-pod node0/meminfo missing 524288 kB:\n%s", nodeMem)
	}
	statOut := podExec(t, ns, "policy-optin-pod", "app", "cat /proc/stat")
	if !strings.Contains(statOut, "\ncpu0 ") || !strings.Contains(statOut, "\ncpu1 ") || strings.Contains(statOut, "\ncpu2 ") {
		t.Fatalf("policy-optin-pod /proc/stat mismatch:\n%s", statOut)
	}
	upFields := strings.Fields(podExec(t, ns, "policy-optin-pod", "app", "cat /proc/uptime"))
	if len(upFields) != 2 {
		t.Fatalf("policy-optin-pod /proc/uptime invalid: %v", upFields)
	}
	if upSec, err := strconv.ParseFloat(upFields[0], 64); err != nil || upSec < 0 || upSec > 600 {
		t.Fatalf("policy-optin-pod uptime = %q (expected short container uptime)", upFields[0])
	}
	laFields := strings.Fields(podExec(t, ns, "policy-optin-pod", "app", "cat /proc/loadavg"))
	if len(laFields) != 5 {
		t.Fatalf("policy-optin-pod /proc/loadavg invalid: %v", laFields)
	}
	if lastPID, err := strconv.Atoi(laFields[4]); err != nil || lastPID <= 0 || lastPID > 1000 {
		t.Fatalf("policy-optin-pod /proc/loadavg last_pid = %q (expected inner container PID)", laFields[4])
	}
	swapsOut := podExec(t, ns, "policy-optin-pod", "app", "cat /proc/swaps")
	if !strings.HasPrefix(swapsOut, "Filename\t") {
		t.Fatalf("policy-optin-pod /proc/swaps unexpected: %q", swapsOut)
	}
	for _, p := range []string{"/proc/pressure/cpu", "/proc/pressure/memory", "/proc/pressure/io"} {
		prOut := podExec(t, ns, "policy-optin-pod", "app", "cat "+p)
		if !strings.Contains(prOut, "some avg10=") {
			t.Fatalf("policy-optin-pod %s unexpected: %q", p, prOut)
		}
	}
	if ds := strings.TrimSpace(podExec(t, ns, "policy-optin-pod", "app", "cat /proc/diskstats")); ds != "" {
		t.Fatalf("policy-optin-pod /proc/diskstats leaked host disks: %q", ds)
	}
	if blk := strings.TrimSpace(podExec(t, ns, "policy-optin-pod", "app", "ls -A /sys/block")); blk != "" {
		t.Fatalf("policy-optin-pod /sys/block leaked host disks: %q", blk)
	}
	roCheck := strings.TrimSpace(podExec(t, ns, "policy-optin-pod", "app",
		"(sh -c 'echo x > /proc/meminfo' 2>/dev/null && echo WRITABLE) || echo READONLY",
	))
	if roCheck != "READONLY" {
		t.Fatalf("expected /proc/meminfo read-only, got %q", roCheck)
	}

	// 2. Validate policy-optout-pod (no matching label) sees host memory (> 2 GiB).
	optoutMem := parseK8sMeminfoKB(podExec(t, ns, "policy-optout-pod", "app", "cat /proc/meminfo"), "MemTotal")
	if optoutMem <= 2*1024*1024 {
		t.Fatalf("policy-optout-pod unexpectedly virtualized: MemTotal = %d kB", optoutMem)
	}

	// 3. Validate concurrent multi-Pod isolation (policy-iso-a = 1CPU/256Mi vs policy-iso-b = 2CPU/640Mi).
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for _, tc := range []struct {
		name       string
		cpus       int
		wantOnline string
		memMiB     int64
	}{
		{"policy-iso-a", 1, "0", 256},
		{"policy-iso-b", 2, "0-1", 640},
	} {
		wg.Add(1)
		go func(name string, cpus int, wantOnline string, memMiB int64) {
			defer wg.Done()
			out, err := kubectlRun(t, "", "-n", ns, "exec", name, "--", "sh", "-eu", "-c",
				"cat /sys/devices/system/cpu/online && echo '---CPU---' && cat /proc/cpuinfo && echo '---MEM---' && cat /proc/meminfo",
			)
			if err != nil {
				errCh <- fmt.Errorf("%s exec: %v (%s)", name, err, out)
				return
			}
			p1, rest, ok1 := strings.Cut(out, "---CPU---\n")
			p2, p3, ok2 := strings.Cut(rest, "---MEM---\n")
			if !ok1 || !ok2 {
				errCh <- fmt.Errorf("%s unexpected output:\n%s", name, out)
				return
			}
			if gotOnline := strings.TrimSpace(p1); gotOnline != wantOnline {
				errCh <- fmt.Errorf("%s sys/cpu/online = %q, want %q", name, gotOnline, wantOnline)
				return
			}
			if gotCPUs := strings.Count(p2, "processor\t:"); gotCPUs != cpus {
				errCh <- fmt.Errorf("%s cpuinfo count = %d, want %d", name, gotCPUs, cpus)
				return
			}
			if got := parseK8sMeminfoKB(p3, "MemTotal"); got != memMiB*1024 {
				errCh <- fmt.Errorf("%s MemTotal = %d kB, want %d kB", name, got, memMiB*1024)
				return
			}
		}(tc.name, tc.cpus, tc.wantOnline, tc.memMiB)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestE2EK8sConcurrentMultiPodIsolationAndCleanTeardown(t *testing.T) {
	requireK8sClusterWithResview(t)

	ns := createEphemeralPSABaselineNamespace(t, "conc")
	if allowed, reason := checkResviewAnnotationsAllowed(t, ns); !allowed {
		t.Skipf("cluster admission policy restricts resview.nri.scclabs.dev/* annotations for current kubeconfig identity: %s", reason)
	}
	img := k8sTestImage()

	type podSpec struct {
		name   string
		cpus   string
		memMiB int64
	}
	specs := []podSpec{
		{"iso-0", "1", 256},
		{"iso-1", "2", 512},
		{"iso-2", "1", 384},
		{"iso-3", "2", 640},
	}

	var sb strings.Builder
	for i, sp := range specs {
		if i > 0 {
			sb.WriteString("---\n")
		}
		fmt.Fprintf(&sb, `apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s
  annotations:
    resview.nri.scclabs.dev/enable: "true"
    resview.nri.scclabs.dev/scope: "container"
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: %s
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      resources:
        requests: { cpu: "100m", memory: "64Mi" }
        limits: { cpu: %q, memory: "%dMi" }
`, sp.name, ns, img, sp.cpus, sp.memMiB)
	}
	mustKubectl(t, sb.String(), "apply", "-f", "-")

	var wg sync.WaitGroup
	errCh := make(chan error, len(specs))
	for _, sp := range specs {
		wg.Add(1)
		go func(sp podSpec) {
			defer wg.Done()
			if out, err := kubectlRun(t, "", "-n", ns, "wait", "--for=condition=Ready", "pod/"+sp.name, "--timeout=90s"); err != nil {
				errCh <- fmt.Errorf("%s not ready: %v (%s)", sp.name, err, out)
				return
			}
			out, err := kubectlRun(t, "", "-n", ns, "exec", sp.name, "--", "sh", "-eu", "-c",
				"cat /sys/devices/system/cpu/online && echo '---CPU---' && cat /proc/cpuinfo && echo '---MEM---' && cat /proc/meminfo",
			)
			if err != nil {
				errCh <- fmt.Errorf("%s exec failed: %v (%s)", sp.name, err, out)
				return
			}
			p1, rest, ok1 := strings.Cut(out, "---CPU---\n")
			p2, p3, ok2 := strings.Cut(rest, "---MEM---\n")
			if !ok1 || !ok2 {
				errCh <- fmt.Errorf("%s unexpected exec output:\n%s", sp.name, out)
				return
			}
			wantCPUs, _ := strconv.Atoi(sp.cpus)
			wantOnline := "0"
			if wantCPUs > 1 {
				wantOnline = fmt.Sprintf("0-%d", wantCPUs-1)
			}
			if gotOnline := strings.TrimSpace(p1); gotOnline != wantOnline {
				errCh <- fmt.Errorf("%s sys/cpu/online = %q, want %q", sp.name, gotOnline, wantOnline)
				return
			}
			if gotCPUs := strings.Count(p2, "processor\t:"); gotCPUs != wantCPUs {
				errCh <- fmt.Errorf("%s cpuinfo count = %d, want %d", sp.name, gotCPUs, wantCPUs)
				return
			}
			if got := parseK8sMeminfoKB(p3, "MemTotal"); got != sp.memMiB*1024 {
				errCh <- fmt.Errorf("%s MemTotal = %d kB, want %d kB", sp.name, got, sp.memMiB*1024)
				return
			}
		}(sp)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
