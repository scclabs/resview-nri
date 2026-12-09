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

import (
	"strings"
	"testing"
)

func TestParseCPURoundingAndViewScope(t *testing.T) {
	if got := ParseCPURounding("ceil"); got != CPURoundingCeil {
		t.Fatalf("ParseCPURounding(ceil) = %q", got)
	}
	if got := ParseCPURounding(" ROUND "); got != CPURoundingRound {
		t.Fatalf("ParseCPURounding(ROUND) = %q", got)
	}
	if got := ParseCPURounding("floor"); got != CPURoundingFloor {
		t.Fatalf("ParseCPURounding(floor) = %q", got)
	}
	if got := ParseCPURounding("unknown"); got != CPURoundingCeil {
		t.Fatalf("ParseCPURounding(unknown) = %q", got)
	}

	if got := ParseViewScope("container"); got != ViewScopeContainer {
		t.Fatalf("ParseViewScope(container) = %q", got)
	}
	if got := ParseViewScope(" POD "); got != ViewScopePod {
		t.Fatalf("ParseViewScope(POD) = %q", got)
	}
	if got := ParseViewScope("bad"); got != ViewScopeContainer {
		t.Fatalf("ParseViewScope(bad) = %q", got)
	}
}

func TestIsValidContainerID(t *testing.T) {
	valid := []string{
		"a",
		"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		"ctr_1.test-name",
		strings.Repeat("x", 128),
	}
	for _, id := range valid {
		if !IsValidContainerID(id) {
			t.Errorf("IsValidContainerID(%q) = false, want true", id)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"foo..bar",
		"a/b",
		"a b",
		strings.Repeat("x", 129),
	}
	for _, id := range invalid {
		if IsValidContainerID(id) {
			t.Errorf("IsValidContainerID(%q) = true, want false", id)
		}
	}
}

func TestExtractContainerIDFromCgroup(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{
			in:   "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-abcdef0123456789.scope",
			want: "abcdef0123456789",
		},
		{
			in:   "/kubepods/burstable/pod12345678-1234-1234-1234-123456789abc/abcdef0123456789",
			want: "abcdef0123456789",
		},
		{
			in:   "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice/crio-abcdef0123456789.scope",
			want: "abcdef0123456789",
		},
		{
			in:   "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice/crio-conmon-abcdef0123456789.scope",
			want: "",
		},
		{
			in:   "/kubepods/pod12345678-1234-1234-1234-123456789abc/crio-abcdef0123456789",
			want: "abcdef0123456789",
		},
		{
			in:   "/kubepods/pod12345678-1234-1234-1234-123456789abc/crio-conmon-abcdef0123456789",
			want: "",
		},
		{
			// Anti-spoofing: nested container inside outer container resolves to outer ID.
			in:   "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-outerctr123.scope/kubepods.slice/kubepods-pod99999999_9999_9999_9999_999999999999.slice/cri-containerd-spoofctr999.scope",
			want: "outerctr123",
		},
		{
			// DinD / systemd child slice inside container still resolves to outer container ID.
			in:   "/kubepods/burstable/pod12345678-1234-1234-1234-123456789abc/outerdind/docker/innerctr",
			want: "outerdind",
		},
		{
			// docker-nri sibling cgroup beneath Pod slice skips container ID so FUSE falls back to Pod lookup.
			in:   "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_123456789abc.slice/docker/0123456789abcdef0123456789abcdef",
			want: "",
		},
		{
			in:   "/kubepods/burstable/pod12345678-1234-1234-1234-123456789abc/docker-daemon",
			want: "",
		},
		{
			in:   "/kubepods.slice/kubepods-pod12345678_1234_1234_1234_123456789abc.slice",
			want: "",
		},
		{
			in:   "/system.slice/cri-containerd-abcdef0123456789.scope",
			want: "",
		},
		{
			in:   "/kubepods/pod12345678-1234-1234-1234-123456789abc/bad..id",
			want: "",
		},
	}
	for _, tc := range cases {
		if got := ExtractContainerIDFromCgroup(tc.in); got != tc.want {
			t.Errorf("ExtractContainerIDFromCgroup(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestStatusMatchesConfig(t *testing.T) {
	baseOpts := FuseOptions{Workers: 4, DisableLoadAvg: false, DefaultScope: ViewScopePod}
	matching := &ServerStatus{
		Version:        "1.0.0",
		Workers:        4,
		LoadAvgEnabled: true,
		DefaultScope:   ViewScopePod,
	}
	if !StatusMatchesConfig(matching, "1.0.0", baseOpts) {
		t.Fatal("expected matching status to return true")
	}
	// Normalization: Workers <= 0 defaults to 4 and empty scope defaults to container.
	normOpts := FuseOptions{Workers: 0, DisableLoadAvg: false, DefaultScope: ""}
	normStatus := &ServerStatus{Version: "1.0.0", Workers: 4, LoadAvgEnabled: true, DefaultScope: ViewScopeContainer}
	if !StatusMatchesConfig(normStatus, "1.0.0", normOpts) {
		t.Fatal("expected normalized opts to match")
	}
	if StatusMatchesConfig(nil, "1.0.0", baseOpts) {
		t.Fatal("expected nil status to return false")
	}
	cases := []struct {
		name string
		mod  func(*ServerStatus)
	}{
		{"version", func(s *ServerStatus) { s.Version = "1.0.1" }},
		{"workers", func(s *ServerStatus) { s.Workers = 8 }},
		{"loadavg", func(s *ServerStatus) { s.LoadAvgEnabled = false }},
		{"scope_pod_vs_container", func(s *ServerStatus) { s.DefaultScope = ViewScopeContainer }},
		{"scope_empty", func(s *ServerStatus) { s.DefaultScope = "" }},
	}
	for _, tc := range cases {
		st := *matching
		tc.mod(&st)
		if StatusMatchesConfig(&st, "1.0.0", baseOpts) {
			t.Errorf("%s mismatch unexpectedly returned true", tc.name)
		}
	}
}
