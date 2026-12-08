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
	"strconv"
	"strings"
)

// Modules is a bitmask of enabled resource-view modules. The bit positions are
// part of the OCI hook ABI (--modules=0x...) and the state.slab layout, so new
// modules must only ever be appended.
type Modules uint32

const (
	ModMeminfo Modules = 1 << iota
	ModCPUInfo
	ModStat
	ModUptime
	ModLoadAvg
	ModDiskstats
	ModSwaps
	ModPressure
	ModSysCPU
	ModSysNode
	ModSysBlock
	ModPartitions

	// ModAll enables every module.
	ModAll = ModMeminfo | ModCPUInfo | ModStat | ModUptime | ModLoadAvg | ModDiskstats |
		ModSwaps | ModPressure | ModSysCPU | ModSysNode | ModSysBlock | ModPartitions
)

var moduleNames = [...]string{
	"meminfo",
	"cpuinfo",
	"stat",
	"uptime",
	"loadavg",
	"diskstats",
	"swaps",
	"pressure",
	"sys-cpu",
	"sys-node",
	"sys-block",
	"partitions",
}

// ModuleNames returns every module name in bit order.
func ModuleNames() []string {
	out := make([]string, len(moduleNames))
	copy(out, moduleNames[:])
	return out
}

// ModuleByName returns the bit for a module name (case-insensitive).
func ModuleByName(name string) (Modules, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for i, n := range moduleNames {
		if n == name {
			return Modules(1) << i, true
		}
	}
	return 0, false
}

// Has reports whether every bit in m2 is set in m.
func (m Modules) Has(m2 Modules) bool { return m&m2 == m2 }

// String renders the enabled module names as a comma-separated list.
func (m Modules) String() string {
	var b strings.Builder
	for i, n := range moduleNames {
		if m&(Modules(1)<<i) != 0 {
			if b.Len() > 0 {
				b.WriteByte(',')
			}
			b.WriteString(n)
		}
	}
	return b.String()
}

// Hex renders the mask as 0x-prefixed hexadecimal (OCI hook argument form).
func (m Modules) Hex() string {
	return "0x" + strconv.FormatUint(uint64(m), 16)
}

// ParseModulesHex parses a 0x-prefixed hexadecimal mask, rejecting unknown bits.
func ParseModulesHex(s string) (Modules, bool) {
	s = strings.TrimSpace(s)
	raw, ok := strings.CutPrefix(s, "0x")
	if !ok || raw == "" || len(raw) > 8 {
		return 0, false
	}
	v, err := strconv.ParseUint(raw, 16, 32)
	if err != nil || Modules(v)&^ModAll != 0 {
		return 0, false
	}
	return Modules(v), true
}

// ApplyModuleSpec applies a module annotation value to base:
//   - whitelist mode ("meminfo,cpuinfo") enables exactly the listed modules;
//   - toggle mode ("-loadavg,+sys-block") starts from base and flips modules.
//
// Unknown module names are ignored. An empty spec returns base unchanged.
func ApplyModuleSpec(base Modules, spec string) Modules {
	tokens := strings.Split(spec, ",")
	toggle := false
	any := false
	for _, t := range tokens {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		any = true
		if t[0] == '+' || t[0] == '-' {
			toggle = true
		}
	}
	if !any {
		return base
	}
	out := base
	if !toggle {
		out = 0
	}
	for _, t := range tokens {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		switch t[0] {
		case '-':
			if bit, ok := ModuleByName(t[1:]); ok {
				out &^= bit
			}
		case '+':
			if bit, ok := ModuleByName(t[1:]); ok {
				out |= bit
			}
		default:
			if bit, ok := ModuleByName(t); ok {
				out |= bit
			}
		}
	}
	return out
}

// DisableModules clears every named module from base, ignoring unknown names.
func DisableModules(base Modules, names []string) Modules {
	for _, n := range names {
		if bit, ok := ModuleByName(n); ok {
			base &^= bit
		}
	}
	return base
}
