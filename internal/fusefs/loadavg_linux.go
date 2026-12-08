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
	"sync"

	"golang.org/x/sys/unix"
)

const (
	maxCgroupWalkDepth = 3
	maxSampledTIDs     = 16384
	tidListBufSize     = 192 * 1024 // fits maxSampledTIDs decimal TIDs
)

// tidSampler holds reusable buffers for one sampling pass.
type tidSampler struct {
	seen    map[uint32]struct{}
	listBuf []byte
	statBuf [1024]byte
	evBuf   [512]byte
	path    []byte
}

var tidSamplerPool = sync.Pool{New: func() any {
	return &tidSampler{seen: make(map[uint32]struct{}, 256), listBuf: make([]byte, tidListBufSize)}
}}

// SampleCgroupProcesses recursively walks cgDir up to depth 3 to collect TIDs
// from cgroup.threads (falling back to cgroup.procs), bounded at 16384 TIDs,
// and inspects /proc/<tid>/stat to count running ('R'), blocked ('D'), total
// tasks, and the highest observed TID. Unpopulated cgroups (cgroup.events
// "populated 0") are skipped without reading any task list.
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
	ts := tidSamplerPool.Get().(*tidSampler)
	defer func() {
		clear(ts.seen)
		tidSamplerPool.Put(ts)
	}()
	if !ts.populated(cgDir) {
		return 0, 0, 0, 0, true
	}
	readAny := false
	ts.collect(cgDir, 0, &readAny)
	if !readAny {
		return 0, 0, 0, 0, false
	}
	for tid := range ts.seen {
		lastPID = max(lastPID, tid)
		ts.path = append(ts.path[:0], procRoot...)
		ts.path = append(ts.path, '/')
		ts.path = strconv.AppendUint(ts.path, uint64(tid), 10)
		ts.path = append(ts.path, "/stat"...)
		raw, readOK := readSmallFileBuf(string(ts.path), ts.statBuf[:])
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

// populated reports false only when cgroup.events positively says the cgroup
// subtree has no live tasks.
func (ts *tidSampler) populated(dir string) bool {
	raw, ok := readSmallFileBuf(filepath.Join(dir, "cgroup.events"), ts.evBuf[:])
	if !ok {
		return true
	}
	for rem := raw; len(rem) > 0; {
		var line []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			line, rem = rem[:nl], rem[nl+1:]
		} else {
			line, rem = rem, nil
		}
		if v, ok := bytes.CutPrefix(line, []byte("populated ")); ok {
			return !bytes.Equal(trimSpaceBytes(v), []byte("0"))
		}
	}
	return true
}

func readFileInto(filePath string, buf []byte) ([]byte, bool) {
	fd, err := unix.Open(filePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	defer func() { _ = unix.Close(fd) }()
	return readFD(fd, buf)
}

func (ts *tidSampler) collect(dir string, depth int, readAny *bool) {
	if len(ts.seen) >= maxSampledTIDs {
		return
	}
	raw, ok := readFileInto(filepath.Join(dir, "cgroup.threads"), ts.listBuf)
	if !ok {
		raw, ok = readFileInto(filepath.Join(dir, "cgroup.procs"), ts.listBuf)
	}
	if ok {
		*readAny = true
		for rem := raw; len(rem) > 0 && len(ts.seen) < maxSampledTIDs; {
			var line []byte
			if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
				line, rem = rem[:nl], rem[nl+1:]
			} else {
				line, rem = rem, nil
			}
			line = trimSpaceBytes(line)
			if len(line) == 0 {
				continue
			}
			v, ok := parseUint64Bytes(line)
			if !ok || v == 0 || v > math.MaxUint32 {
				continue
			}
			ts.seen[uint32(v)] = struct{}{}
		}
	}
	if depth >= maxCgroupWalkDepth || len(ts.seen) >= maxSampledTIDs {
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
		sub := filepath.Join(dir, e.Name())
		if !ts.populated(sub) {
			continue
		}
		ts.collect(sub, depth+1, readAny)
		if len(ts.seen) >= maxSampledTIDs {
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
