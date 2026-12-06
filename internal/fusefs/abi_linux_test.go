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

package fusefs

import (
	"testing"
	"unsafe"
)

func TestFuseKernelABISizes(t *testing.T) {
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"fuseInHeader", unsafe.Sizeof(fuseInHeader{}), 40},
		{"fuseOutHeader", unsafe.Sizeof(fuseOutHeader{}), 16},
		{"fuseInitIn", unsafe.Sizeof(fuseInitIn{}), 16},
		{"fuseInitOut", unsafe.Sizeof(fuseInitOut{}), 64},
		{"fuseAttr", unsafe.Sizeof(fuseAttr{}), 88},
		{"fuseAttrOut", unsafe.Sizeof(fuseAttrOut{}), 104},
		{"fuseEntryOut", unsafe.Sizeof(fuseEntryOut{}), 128},
		{"fuseOpenOut", unsafe.Sizeof(fuseOpenOut{}), 16},
		{"fuseReadIn", unsafe.Sizeof(fuseReadIn{}), 40},
		{"fuseReleaseIn", unsafe.Sizeof(fuseReleaseIn{}), 24},
		{"fuseStatfsOut", unsafe.Sizeof(fuseStatfsOut{}), 80},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s size = %d, want %d (kernel fuse.h ABI)", c.name, c.got, c.want)
		}
	}
}
