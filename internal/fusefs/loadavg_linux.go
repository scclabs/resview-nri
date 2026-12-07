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
	"bytes"
	"math"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

const (
	maxCgroupWalkDepth = 3
	maxSampledTIDs     = 4096
)

// SampleCgroupProcesses recursively walks cgDir up to depth 3 to collect TIDs
// from cgroup.threads (falling back to cgroup.procs), bounded at 4096 TIDs,
// and inspects /proc/<tid>/stat to count running ('R'), blocked ('D'), total
// tasks, and the highest observed TID.
func SampleCgroupProcesses(cgDir string) (running, blocked, total uint64, lastPID uint32, ok bool) {
	return sampleCgroupProcessesWithProc(cgDir, "/proc")
}

func sampleCgroupProcessesWithProc(cgDir, procRoot string) (running, blocked, total uint64, lastPID uint32, ok bool) {
	if cgDir == "" {
		return 0, 0, 0, 0, false
	}
	fi, err := os.Stat(cgDir)
	if err != nil || !fi.IsDir() {
		return 0, 0, 0, 0, false
	}

	seen := make(map[uint32]struct{}, 64)
	readAny := false
	collectCgroupTIDs(cgDir, 0, seen, &readAny)
	if !readAny {
		return 0, 0, 0, 0, false
	}

	var statBuf [1024]byte
	for tid := range seen {
		if tid > lastPID {
			lastPID = tid
		}
		statPath := filepath.Join(procRoot, strconv.FormatUint(uint64(tid), 10), "stat")
		raw, readOK := readSmallFileBuf(statPath, statBuf[:])
		if !readOK {
			continue
		}
		state, stateOK := parseProcStatState(raw)
		if !stateOK {
			continue
		}
		total++
		switch state {
		case 'R':
			running++
		case 'D':
			blocked++
		}
	}
	return running, blocked, total, lastPID, true
}

func collectCgroupTIDs(dir string, depth int, seen map[uint32]struct{}, readAny *bool) {
	if len(seen) >= maxSampledTIDs {
		return
	}
	raw, err := os.ReadFile(filepath.Join(dir, "cgroup.threads"))
	if err != nil {
		raw, err = os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	}
	if err == nil {
		*readAny = true
		rem := raw
		for len(rem) > 0 && len(seen) < maxSampledTIDs {
			var line []byte
			if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
				line = rem[:nl]
				rem = rem[nl+1:]
			} else {
				line = rem
				rem = nil
			}
			line = trimSpaceBytes(line)
			if len(line) == 0 {
				continue
			}
			v, ok := parseUint64Bytes(line)
			if !ok || v == 0 || v > math.MaxUint32 {
				continue
			}
			seen[uint32(v)] = struct{}{}
		}
	}

	if depth >= maxCgroupWalkDepth || len(seen) >= maxSampledTIDs {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		collectCgroupTIDs(filepath.Join(dir, e.Name()), depth+1, seen, readAny)
		if len(seen) >= maxSampledTIDs {
			return
		}
	}
}

func readSmallFileBuf(filePath string, buf []byte) ([]byte, bool) {
	fd, err := unix.Open(filePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	n, rerr := unix.Read(fd, buf)
	_ = unix.Close(fd)
	if rerr != nil || n < 0 {
		return nil, false
	}
	return buf[:n], true
}

func parseProcStatState(raw []byte) (byte, bool) {
	rparen := bytes.LastIndexByte(raw, ')')
	if rparen < 0 {
		return 0, false
	}
	i := rparen + 1
	for i < len(raw) && isSpaceByte(raw[i]) {
		i++
	}
	if i >= len(raw) {
		return 0, false
	}
	return raw[i], true
}
