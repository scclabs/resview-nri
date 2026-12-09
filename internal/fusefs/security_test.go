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

func TestSecurityBoundsAndFailClosedRenders(t *testing.T) {
	// Malformed huge cpuset / quota must be clamped to MaxVirtualCPUs without OOM.
	if got := ParseCPUSetCount([]byte("0-999999999")); got != MaxVirtualCPUs {
		t.Fatalf("ParseCPUSetCount huge range = %d, want %d", got, MaxVirtualCPUs)
	}
	if got := ParseCPUSetCount([]byte("-5-10")); got != 0 {
		t.Fatalf("ParseCPUSetCount negative = %d, want 0", got)
	}
	if got := ParseCPUMaxWithRounding([]byte("9999999999999 100"), CPURoundingCeil); got != MaxVirtualCPUs {
		t.Fatalf("ParseCPUMax huge = %d, want %d", got, MaxVirtualCPUs)
	}

	// Fail-closed: zero CPU count or zero MemTotal must not echo host templates.
	hostCPU := []byte("processor\t: 0\nmodel name\t: HostSecretCPU\n\n")
	if got := RenderCPUInfo(hostCPU, 0); got != nil {
		t.Fatalf("RenderCPUInfo(0) leaked host data: %q", string(got))
	}
	if got := RenderMeminfoFromTemplate(ParseMeminfoTemplate([]byte("Buffers: 100 kB\n")), 0, 0, MemStatCounters{}, 0, 0); got != nil {
		t.Fatalf("RenderMeminfo with MemTotal=0 leaked host data: %q", string(got))
	}

	// Procfs line injection via forged device name must be ignored.
	forged := []BlockDevice{
		{Name: "vda\n259 0 sda 999 0 0 0", Major: 252, Minor: 0},
		{Name: "../../etc/passwd", Major: 252, Minor: 1},
	}
	if out := RenderDiskstatsDirect(forged, nil, nil); len(out) != 0 {
		t.Fatalf("RenderDiskstats emitted forged device names: %q", string(out))
	}
}

func TestSecurityCgroupUIDSpoofingBlocked(t *testing.T) {
	// Container creating a nested sub-cgroup named pod<victim> must resolve to outer Pod UID.
	outer := "11111111-1111-1111-1111-111111111111"
	inner := "22222222-2222-2222-2222-222222222222"
	cg := "/kubepods.slice/kubepods-pod11111111_1111_1111_1111_111111111111.slice/cri-containerd-abc.scope/pod" + inner
	if got := ExtractPodUIDFromCgroup(cg); got != outer {
		t.Fatalf("ExtractPodUIDFromCgroup = %q, want outer %q", got, outer)
	}
	// Non-hex forged UID must be rejected.
	if got := ExtractPodUIDFromCgroup("/kubepods/podzzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz/ctr"); got != "" {
		t.Fatalf("ExtractPodUIDFromCgroup accepted non-hex UID: %q", got)
	}
}

func TestRenderDiskstatsDirectMatchesIdleDeviceGating(t *testing.T) {
	devs := []BlockDevice{
		{Name: "vda", Major: 252, Minor: 96, Sectors: 104857600, HwSectorSize: 512, Exclusive: true},
		{Name: "vdb", Major: 252, Minor: 112, Sectors: 104857600, HwSectorSize: 512, Exclusive: true},
	}
	ioRaw := []byte("252:96 rbytes=1048576 wbytes=0 rios=12 wios=0 dbytes=0 dios=0\n")
	hostRaw := []byte("252 96 rbd6 12 0 2048 15 0 0 0 0 0 50 57 0 0 0 0 0 0\n252 112 rbd7 99 0 4096 88 77 0 2048 66 3 99 154 0 0 0 0 0 0\n")

	got := RenderDiskstatsDirect(devs, ioRaw, hostRaw)
	if !strings.Contains(string(got), " 252      96 vda 12 0 2048 15 0 0 0 0 0 50 57 0 0 0 0 0 0\n") {
		t.Fatalf("active exclusive device lost host timing:\n%s", string(got))
	}
	// Idle exclusive vdb (252:112) must remain all-zeros.
	if !strings.Contains(string(got), "252     112 vdb 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n") {
		t.Fatalf("idle exclusive device leaked host timing:\n%s", string(got))
	}
}

func TestMaxCPUOverrideForHost(t *testing.T) {
	if got := MaxCPUOverrideForHost(0); got != 2 {
		t.Fatalf("MaxCPUOverrideForHost(0) = %d, want 2", got)
	}
	if got := MaxCPUOverrideForHost(8); got != 16 {
		t.Fatalf("MaxCPUOverrideForHost(8) = %d, want 16", got)
	}
	if got := MaxCPUOverrideForHost(600); got != 1024 {
		t.Fatalf("MaxCPUOverrideForHost(600) = %d, want 1024", got)
	}
}

func TestParseNSpidLast(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want uint32
	}{
		{
			name: "container_pid_ns",
			raw:  "Name:\tbash\nPid:\t41234\nNSpid:\t41234\t42\nUid:\t0\n",
			want: 42,
		},
		{
			name: "nested_docker_pid_ns",
			raw:  "Name:\tapp\nNSpid:\t99999\t500\t7\n",
			want: 7,
		},
		{
			name: "host_pid_ns_only_never_leaks",
			raw:  "Name:\tsystemd\nNSpid:\t12345\n",
			want: 0,
		},
		{
			name: "missing_field",
			raw:  "Name:\tfoo\nPid:\t123\n",
			want: 0,
		},
		{
			name: "malformed",
			raw:  "NSpid:\t123\tabc\n",
			want: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseNSpidLast([]byte(tc.raw)); got != tc.want {
				t.Fatalf("ParseNSpidLast(%q) = %d, want %d", tc.raw, got, tc.want)
			}
		})
	}
}
