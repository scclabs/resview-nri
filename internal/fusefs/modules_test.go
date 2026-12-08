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

func TestModuleBitsAreStableABI(t *testing.T) {
	// These positions are part of the OCI hook and slab ABI.
	want := map[string]Modules{
		"meminfo": 1 << 0, "cpuinfo": 1 << 1, "stat": 1 << 2, "uptime": 1 << 3,
		"loadavg": 1 << 4, "diskstats": 1 << 5, "swaps": 1 << 6, "pressure": 1 << 7,
		"sys-cpu": 1 << 8, "sys-node": 1 << 9, "sys-block": 1 << 10, "partitions": 1 << 11,
	}
	for name, bit := range want {
		got, ok := ModuleByName(strings.ToUpper(name))
		if !ok || got != bit {
			t.Fatalf("ModuleByName(%q) = %#x,%v want %#x", name, got, ok, bit)
		}
	}
	if len(ModuleNames()) != len(want) {
		t.Fatalf("ModuleNames = %v", ModuleNames())
	}
}

func TestApplyModuleSpec(t *testing.T) {
	cases := []struct {
		base Modules
		spec string
		want Modules
	}{
		{ModAll, "", ModAll},
		{ModAll, " , ", ModAll},
		{ModAll, "meminfo,cpuinfo", ModMeminfo | ModCPUInfo},
		{ModAll, "-loadavg", ModAll &^ ModLoadAvg},
		{ModMeminfo, "+sys-block,-meminfo", ModSysBlock},
		{ModAll, "-loadavg,+bogus", ModAll &^ ModLoadAvg},
		{ModAll, "bogus", 0},
	}
	for _, c := range cases {
		if got := ApplyModuleSpec(c.base, c.spec); got != c.want {
			t.Fatalf("ApplyModuleSpec(%s, %q) = %s, want %s", c.base, c.spec, got, c.want)
		}
	}
	if got := DisableModules(ModAll, []string{"loadavg", "sys-node", "nope"}); got != ModAll&^(ModLoadAvg|ModSysNode) {
		t.Fatalf("DisableModules = %s", got)
	}
}

func TestModulesHexRoundTrip(t *testing.T) {
	for _, m := range []Modules{0, ModMeminfo, ModAll, ModAll &^ ModLoadAvg} {
		got, ok := ParseModulesHex(m.Hex())
		if !ok || got != m {
			t.Fatalf("hex roundtrip %s: %#x %v", m.Hex(), got, ok)
		}
	}
	for _, bad := range []string{"", "0x", "ff", "0xzz", "0x100000000", "0x" + strings.Repeat("f", 9), "0x1000"} {
		if _, ok := ParseModulesHex(bad); ok {
			t.Fatalf("ParseModulesHex(%q) accepted", bad)
		}
	}
	if s := (ModMeminfo | ModSwaps).String(); s != "meminfo,swaps" {
		t.Fatalf("String = %q", s)
	}
}

func FuzzParseModulesHex(f *testing.F) {
	for _, s := range []string{"0x0", "0xfff", "0x1000", "0x", "zz"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m, ok := ParseModulesHex(s)
		if ok && m&^ModAll != 0 {
			t.Fatalf("accepted unknown bits %#x", m)
		}
	})
}

func FuzzParseContainerKey(f *testing.F) {
	f.Add(ContainerKey("abc"))
	f.Add("c-0000000000000000")
	f.Add("c-ABCDEF0123456789")
	f.Fuzz(func(t *testing.T, s string) {
		k, ok := ParseContainerKey(s)
		if !ok {
			return
		}
		if k == 0 || len(s) != 18 || !strings.HasPrefix(s, "c-") {
			t.Fatalf("ParseContainerKey(%q) = %#x", s, k)
		}
	})
}

func FuzzCgroupParsers(f *testing.F) {
	f.Add("/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-0123456789abcdef.scope")
	f.Add("/kubepods/besteffort/pod12345678-1234-1234-1234-123456789abc/0123456789abcdef")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		if uid := ExtractPodUIDFromCgroup(s); uid != "" && !IsValidPodUID(uid) {
			t.Fatalf("invalid pod uid %q from %q", uid, s)
		}
		if id := ExtractContainerIDFromCgroup(s); id != "" && !IsValidContainerID(id) {
			t.Fatalf("invalid container id %q from %q", id, s)
		}
	})
}

func FuzzParseCPUSetList(f *testing.F) {
	for _, s := range []string{"0-3,8", "0-999999999", "", "5-1", ",,", "0-1,0-1"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		ids := ParseCPUSetList(raw)
		if len(ids) > MaxVirtualCPUs*64 {
			t.Fatalf("unbounded cpuset: %d ids", len(ids))
		}
		if n := ParseCPUSetCount(raw); n < 0 || n > MaxVirtualCPUs {
			t.Fatalf("ParseCPUSetCount = %d", n)
		}
		_ = AppendCPUList(nil, ids)
	})
}

func FuzzParseIOStatAndDiskstats(f *testing.F) {
	f.Add([]byte("252:16 rbytes=1 wbytes=2 rios=3 wios=4 dbytes=0 dios=0\n"), []byte(" 252 16 vdb 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17\n"))
	f.Fuzz(func(t *testing.T, io, ds []byte) {
		devs := []BlockDevice{{Name: "vda", Major: 252, Minor: 16, Exclusive: true}, {Name: "vdb", Major: 8, Minor: 0}}
		_ = RenderDiskstatsDirect(devs, io, ds)
		_ = RenderBlockStatLineDirect(devs[0], io, ds)
	})
}

func FuzzParseMeminfoTemplate(f *testing.F) {
	f.Add([]byte("MemTotal: 1000 kB\nMemFree: 10 kB\nSwapTotal: 0 kB\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		tmpl := ParseMeminfoTemplate(raw)
		if tmpl == nil {
			return
		}
		_ = RenderMeminfoFromTemplate(tmpl, 1<<30, 1<<29, ParseMemStatCounters([]byte("anon 1\nfile 2\n")), 0, 0)
	})
}
