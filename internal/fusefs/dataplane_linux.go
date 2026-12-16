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
	"errors"
	"hash/maphash"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	handleShards        = 64
	maxOpenHandles      = 65536
	maxHandlesPerCgroup = 512
	maxHandlesPerPod    = 1024
	maxBytesPerPod      = 8 * 1024 * 1024 // 8 MiB pinned openHandle.data per Pod

	renderCacheTTL      = 50 * time.Millisecond
	renderCacheShards   = 16
	renderCacheShardMax = 1024
	hostDiskstatsTTL    = 50 * time.Millisecond
	dirfdCacheMax       = 1024
	viewCacheMax        = 4096

	rootEntryTTL = 60 // seconds
	dynEntryTTL  = 1  // seconds
)

// callerIdentity is the caller's cgroup identity, resolved once at OPEN and
// frozen in the file handle so a handle passed to (or inherited by) another
// process keeps rendering the opener's view.
type callerIdentity struct {
	ctrCg  string
	podCg  string
	podUID string
	ctrID  string
}

type openHandle struct {
	nodeID      uint64
	id          callerIdentity
	pid         uint32
	quotaKey    string
	podKey      string
	pinnedBytes int64
	size        uint64
	eofKnown    bool
	data        []byte
}

type handleShard struct {
	mu sync.Mutex
	m  map[uint64]*openHandle
}

type renderKey struct {
	node  uint64
	ctrCg string
	slot  uint32
	seq   uint64
	exact bool
}

type renderEntry struct {
	data []byte
	at   int64
}

type renderShard struct {
	mu sync.Mutex
	m  map[renderKey]renderEntry
}

type dirfdEntry struct {
	fd   int
	refs int
	used int64
	dead bool
}

// dirfdCache keeps O_PATH directory fds for hot cgroup directories so reads
// are a single openat(dirfd, "memory.stat") instead of a full path walk.
type dirfdCache struct {
	mu sync.Mutex
	m  map[string]*dirfdEntry
}

func (c *dirfdCache) acquire(dir string) (*dirfdEntry, error) {
	now := time.Now().UnixNano()
	c.mu.Lock()
	if e, ok := c.m[dir]; ok {
		e.refs++
		e.used = now
		c.mu.Unlock()
		return e, nil
	}
	c.mu.Unlock()
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[dir]; ok { // lost a race: use the winner
		_ = unix.Close(fd)
		e.refs++
		e.used = now
		return e, nil
	}
	if c.m == nil {
		c.m = make(map[string]*dirfdEntry)
	}
	if len(c.m) >= dirfdCacheMax {
		c.evictLocked()
	}
	e := &dirfdEntry{fd: fd, refs: 1, used: now}
	c.m[dir] = e
	return e, nil
}

// evictLocked drops the least recently used eighth of the cache.
func (c *dirfdCache) evictLocked() {
	n := max(len(c.m)/8, 1)
	for ; n > 0; n-- {
		var oldKey string
		var old *dirfdEntry
		for k, e := range c.m {
			if old == nil || e.used < old.used {
				oldKey, old = k, e
			}
		}
		if old == nil {
			return
		}
		delete(c.m, oldKey)
		c.retireLocked(old)
	}
}

func (c *dirfdCache) retireLocked(e *dirfdEntry) {
	e.dead = true
	if e.refs == 0 && e.fd >= 0 {
		_ = unix.Close(e.fd)
		e.fd = -1
	}
}

func (c *dirfdCache) release(e *dirfdEntry) {
	c.mu.Lock()
	e.refs--
	if e.dead && e.refs == 0 && e.fd >= 0 {
		_ = unix.Close(e.fd)
		e.fd = -1
	}
	c.mu.Unlock()
}

func (c *dirfdCache) invalidate(dir string, e *dirfdEntry) {
	c.mu.Lock()
	if cur, ok := c.m[dir]; ok && cur == e {
		delete(c.m, dir)
		c.retireLocked(e)
	}
	c.mu.Unlock()
}

func (c *dirfdCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

func (c *dirfdCache) closeAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.m {
		delete(c.m, k)
		c.retireLocked(e)
	}
}

func readFD(fd int, buf []byte) ([]byte, bool) {
	n := 0
	for n < len(buf) {
		r, err := unix.Read(fd, buf[n:])
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, false
		}
		if r == 0 {
			break
		}
		n += r
	}
	return buf[:n], true
}

// readCgroupFile reads dir/name into buf via the dirfd cache. Files larger
// than buf are truncated (callers use buffers sized for the file kind).
func (s *Server) readCgroupFile(dir, name string, buf []byte) ([]byte, bool) {
	if dir == "" {
		return nil, false
	}
	for attempt := 0; attempt < 2; attempt++ {
		e, err := s.dirfds.acquire(dir)
		if err != nil {
			return nil, false
		}
		fd, err := unix.Openat(e.fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			s.dirfds.release(e)
			if attempt == 0 && (errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV)) {
				// The cgroup may have been removed and recreated: retry with a fresh dirfd.
				s.dirfds.invalidate(dir, e)
				continue
			}
			return nil, false
		}
		out, ok := readFD(fd, buf)
		_ = unix.Close(fd)
		s.dirfds.release(e)
		return out, ok
	}
	return nil, false
}

// readCgroupFileLarge reads files that may exceed the scratch buffer (io.stat
// on nodes with many devices), bounded at 1 MiB.
func (s *Server) readCgroupFileLarge(dir, name string, scratch *[8192]byte) []byte {
	raw, ok := s.readCgroupFile(dir, name, scratch[:])
	if !ok {
		return nil
	}
	if len(raw) < len(scratch) {
		return append([]byte(nil), raw...)
	}
	big, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || len(big) > 1<<20 {
		return nil
	}
	return big
}

func (s *Server) initHandleShards() {
	for i := range s.handles {
		s.handles[i].m = make(map[uint64]*openHandle)
	}
}

func (s *Server) shard(fh uint64) *handleShard { return &s.handles[fh&(handleShards-1)] }

func podQuotaKey(id callerIdentity) string {
	if id.podUID != "" {
		return id.podUID
	}
	return id.podCg
}

// acquireQuota reserves one handle slot for cgKey/podKey, enforcing global,
// per-cgroup, and per-Pod limits so nested containers in one Pod cannot exhaust
// the server's global handle pool.
func (s *Server) acquireQuota(cgKey, podKey string) bool {
	if s.openCount.Add(1) > maxOpenHandles {
		s.openCount.Add(-1)
		return false
	}
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	if s.cgHandles[cgKey] >= maxHandlesPerCgroup {
		s.openCount.Add(-1)
		return false
	}
	if podKey != "" && s.podHandles[podKey] >= maxHandlesPerPod {
		s.openCount.Add(-1)
		return false
	}
	s.cgHandles[cgKey]++
	if podKey != "" {
		s.podHandles[podKey]++
	}
	return true
}

func (s *Server) releaseQuota(cgKey, podKey string, pinnedBytes int64) {
	s.openCount.Add(-1)
	s.quotaMu.Lock()
	if n := s.cgHandles[cgKey] - 1; n <= 0 {
		delete(s.cgHandles, cgKey)
	} else {
		s.cgHandles[cgKey] = n
	}
	if podKey != "" {
		if n := s.podHandles[podKey] - 1; n <= 0 {
			delete(s.podHandles, podKey)
		} else {
			s.podHandles[podKey] = n
		}
		if pinnedBytes > 0 {
			if rem := s.podBytes[podKey] - pinnedBytes; rem <= 0 {
				delete(s.podBytes, podKey)
			} else {
				s.podBytes[podKey] = rem
			}
		}
	}
	s.quotaMu.Unlock()
}

// adjustPodBytes updates the per-Pod pinned openHandle.data byte counter.
// Positive deltas are rejected (returning false) if they would exceed maxBytesPerPod.
func (s *Server) adjustPodBytes(podKey string, delta int64) bool {
	if podKey == "" || delta == 0 {
		return true
	}
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	if delta > 0 && s.podBytes[podKey]+delta > maxBytesPerPod {
		return false
	}
	next := s.podBytes[podKey] + delta
	if next <= 0 {
		delete(s.podBytes, podKey)
	} else {
		s.podBytes[podKey] = next
	}
	return true
}

func (s *Server) openHandles() int { return int(s.openCount.Load()) }

var renderSeed = maphash.MakeSeed()

func (s *Server) renderShardFor(k *renderKey) *renderShard {
	h := maphash.String(renderSeed, k.ctrCg) ^ k.node ^ uint64(k.slot)<<20
	return &s.renders[h%renderCacheShards]
}

func (s *Server) renderCached(k *renderKey, now int64) ([]byte, bool) {
	sh := s.renderShardFor(k)
	sh.mu.Lock()
	e, ok := sh.m[*k]
	sh.mu.Unlock()
	if ok && now-e.at < int64(renderCacheTTL) {
		s.renderHits.Add(1)
		return e.data, true
	}
	return nil, false
}

func (s *Server) renderStore(k *renderKey, data []byte, now int64) {
	sh := s.renderShardFor(k)
	sh.mu.Lock()
	if sh.m == nil {
		sh.m = make(map[renderKey]renderEntry)
	}
	if len(sh.m) >= renderCacheShardMax {
		for key, e := range sh.m {
			if now-e.at >= int64(renderCacheTTL) {
				delete(sh.m, key)
			}
		}
		if len(sh.m) >= renderCacheShardMax {
			clear(sh.m)
		}
	}
	sh.m[*k] = renderEntry{data: data, at: now}
	sh.mu.Unlock()
}

// hostDiskstats returns host /proc/diskstats, refreshed at most every 50ms;
// concurrent callers wait for the single in-flight read.
func (s *Server) hostDiskstats() []byte {
	s.dsMu.Lock()
	defer s.dsMu.Unlock()
	now := time.Now().UnixNano()
	if s.dsRaw != nil && now-s.dsAt < int64(hostDiskstatsTTL) {
		return s.dsRaw
	}
	raw, err := os.ReadFile(filepath.Join(s.procDir(), "diskstats"))
	if err != nil {
		return nil
	}
	s.dsRaw, s.dsAt = raw, now
	return raw
}

// view returns the (cached) CPU/NUMA/block view of a slab record.
func (s *Server) view(sr *SlotRecord) *slotView {
	s.viewMu.Lock()
	if v, ok := s.views[sr.Slot]; ok && v.sr.Seq == sr.Seq && v.sr.Key == sr.Key {
		s.viewMu.Unlock()
		return v
	}
	s.viewMu.Unlock()
	v := &slotView{sr: sr, cpu: buildCPUView(s.host, &sr.Rec, s.hostCPUs)}
	s.viewMu.Lock()
	if len(s.views) >= viewCacheMax {
		clear(s.views)
	}
	s.views[sr.Slot] = v
	s.viewMu.Unlock()
	return v
}

// resolveDyn validates a dynamic node against the live slab record.
func (s *Server) resolveDyn(id uint64) (*slotView, dynNode, bool) {
	d, ok := decodeDyn(id)
	if !ok {
		return nil, d, false
	}
	sr, ok := s.slab.Record(d.slot)
	if !ok || uint8(sr.Gen) != d.gen8 {
		return nil, d, false
	}
	v := s.view(sr)
	if !v.validNode(d) {
		return nil, d, false
	}
	return v, d, true
}

// resolveCaller maps a FUSE caller PID to its cgroup identity.
func (s *Server) resolveCaller(pid uint32, scratch *[8192]byte) callerIdentity {
	ctr, pod, podUID, ctrID := s.resolveCallerCgroups(pid, scratch)
	return callerIdentity{ctrCg: ctr, podCg: pod, podUID: podUID, ctrID: ctrID}
}

func (s *Server) resolveCallerCgroups(pid uint32, scratch *[8192]byte) (ctrDir, podDir, podUID, ctrID string) {
	if pid == 0 {
		return "", "", "", ""
	}
	var cgPath string
	if s.procRoot == "" {
		var pbuf [32]byte
		pb := append(pbuf[:0], "/proc/"...)
		pb = strconv.AppendUint(pb, uint64(pid), 10)
		pb = append(pb, "/cgroup"...)
		cgPath = string(pb)
	} else {
		cgPath = filepath.Join(s.procRoot, strconv.FormatUint(uint64(pid), 10), "cgroup")
	}
	raw, ok := readSmallFileBuf(cgPath, scratch[:])
	if !ok {
		return "", "", "", ""
	}
	var relBytes []byte
	for rem := raw; len(rem) > 0; {
		var line []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			line, rem = rem[:nl], rem[nl+1:]
		} else {
			line, rem = rem, nil
		}
		line = trimSpaceBytes(line)
		if bytes.HasPrefix(line, []byte("0::")) {
			relBytes = line[3:]
			break
		}
	}
	rel := string(relBytes)
	if rel == "" || rel == "/" {
		return "", "", "", ""
	}
	relClean := path.Clean("/" + rel)
	if relClean == "/" || relClean == "." {
		return "", "", "", ""
	}
	cleanRoot := filepath.Clean(s.CgroupRoot)
	ctrDir = filepath.Join(cleanRoot, strings.TrimPrefix(relClean, "/"))
	if !strings.HasPrefix(ctrDir, cleanRoot+"/") {
		return "", "", "", ""
	}
	podUID = ExtractPodUIDFromCgroup(relClean)
	if podUID == "" {
		// Fail closed: host processes and non-Kubernetes containers (no Pod
		// UID in their cgroup path) never get a rendered view.
		return "", "", "", ""
	}
	ctrID = ExtractContainerIDFromCgroup(relClean)
	// Walk top-down so a container with a delegated cgroupns cannot spoof
	// a deeper sub-cgroup carrying another pod UID segment.
	for i := 1; i <= len(relClean); i++ {
		if i < len(relClean) && relClean[i] != '/' {
			continue
		}
		prefix := relClean[:i]
		if ExtractPodUIDFromCgroup(prefix) == podUID {
			if cand := filepath.Join(cleanRoot, strings.TrimPrefix(prefix, "/")); strings.HasPrefix(cand, cleanRoot+"/") {
				podDir = cand
			}
			break
		}
	}
	return ctrDir, podDir, podUID, ctrID
}

// lookupRecord finds the caller's slab record: its own registration (exact)
// or, for unregistered sibling/nested containers, any record of its Pod.
func (s *Server) lookupRecord(id *callerIdentity) (sr *SlotRecord, exact bool) {
	if id.ctrID != "" {
		if sr, ok := s.slab.LookupContainer(id.ctrID); ok && (id.podUID == "" || sr.Rec.PodUID == "" || sr.Rec.PodUID == id.podUID) {
			return sr, true
		}
	}
	if id.podUID != "" {
		if sr, ok := s.slab.LookupPod(id.podUID); ok {
			return sr, false
		}
	}
	return nil, false
}

// ---- FUSE request handlers ----

func (s *Server) entryFor(id uint64, dir bool, proc bool, ttl uint64) fuseEntryOut {
	return fuseEntryOut{
		NodeID:     id,
		Generation: 1,
		EntryValid: ttl,
		AttrValid:  ttl,
		Attr:       makeAttr(id, dir, proc),
	}
}

func makeAttr(id uint64, dir, proc bool) fuseAttr {
	now := uint64(time.Now().Unix())
	a := fuseAttr{Ino: id, Atime: now, Mtime: now, Ctime: now, Blksize: 4096}
	if dir {
		a.Mode = unix.S_IFDIR | 0o555
		a.Nlink = 2
		return a
	}
	a.Mode = unix.S_IFREG | 0o444
	a.Nlink = 1
	if !proc {
		a.Size = 4096 // sysfs attribute files report one page
	}
	return a
}

func (s *Server) handleLookup(hdr fuseInHeader, body []byte) {
	if nul := bytes.IndexByte(body, 0); nul >= 0 {
		body = body[:nul]
	}
	name := string(body)
	switch hdr.NodeID {
	case nodeRoot:
		id, ok := lookupRootName(name)
		if !ok {
			s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
			return
		}
		e := s.entryFor(id, id == nodeCtrRoot, true, rootEntryTTL)
		e.AttrValid = 0
		if id == nodeCtrRoot {
			e.AttrValid = rootEntryTTL
		}
		s.replyStruct(hdr.Unique, e)
		return
	case nodeCtrRoot:
		key, ok := ParseContainerKey(name)
		if !ok {
			s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
			return
		}
		sr, ok := s.slab.LookupKey(key)
		if !ok {
			s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
			return
		}
		s.replyStruct(hdr.Unique, s.entryFor(encodeDyn(sr.Slot, sr.Gen, 0, tCtrDir, 0), true, false, dynEntryTTL))
		return
	}
	v, d, ok := s.resolveDyn(hdr.NodeID)
	if !ok || !isDirTemplate(d.tmpl) {
		s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
		return
	}
	e, ok := v.lookup(d, name)
	if !ok {
		s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
		return
	}
	cd, _ := decodeDyn(e.id)
	s.replyStruct(hdr.Unique, s.entryFor(e.id, e.dir, isProcTemplate(cd.tmpl), dynEntryTTL))
}

func (s *Server) handleGetattr(hdr fuseInHeader) {
	switch {
	case hdr.NodeID == nodeRoot || hdr.NodeID == nodeCtrRoot:
		s.replyStruct(hdr.Unique, fuseAttrOut{AttrValid: rootEntryTTL, Attr: makeAttr(hdr.NodeID, true, true)})
		return
	case isRootFile(hdr.NodeID):
		s.replyStruct(hdr.Unique, fuseAttrOut{AttrValid: 0, Attr: makeAttr(hdr.NodeID, false, true)})
		return
	}
	_, d, ok := s.resolveDyn(hdr.NodeID)
	if !ok {
		s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
		return
	}
	s.replyStruct(hdr.Unique, fuseAttrOut{AttrValid: dynEntryTTL, Attr: makeAttr(hdr.NodeID, isDirTemplate(d.tmpl), isProcTemplate(d.tmpl))})
}

func (s *Server) handleOpendir(hdr fuseInHeader) {
	if hdr.NodeID == nodeRoot || hdr.NodeID == nodeCtrRoot {
		s.replyStruct(hdr.Unique, fuseOpenOut{})
		return
	}
	if isRootFile(hdr.NodeID) {
		s.replyStatus(hdr.Unique, -int32(unix.ENOTDIR))
		return
	}
	_, d, ok := s.resolveDyn(hdr.NodeID)
	switch {
	case !ok:
		s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
	case !isDirTemplate(d.tmpl):
		s.replyStatus(hdr.Unique, -int32(unix.ENOTDIR))
	default:
		s.replyStruct(hdr.Unique, fuseOpenOut{})
	}
}

func (s *Server) handleReaddir(hdr fuseInHeader, body []byte) {
	if len(body) < int(unsafe.Sizeof(fuseReadIn{})) {
		s.replyStatus(hdr.Unique, -int32(unix.EINVAL))
		return
	}
	in := *(*fuseReadIn)(unsafe.Pointer(&body[0]))
	parent := uint64(nodeRoot)
	var entries []vfsEntry
	switch {
	case hdr.NodeID == nodeRoot:
		for _, f := range rootFiles {
			entries = append(entries, vfsEntry{name: f.name, id: f.id})
		}
		entries = append(entries, vfsEntry{name: "c", id: nodeCtrRoot, dir: true})
	case hdr.NodeID == nodeCtrRoot:
		// Container keys are never enumerable: they are only reachable by
		// exact name, so containers cannot discover each other.
		parent = nodeCtrRoot
	case isRootFile(hdr.NodeID):
		s.replyStatus(hdr.Unique, -int32(unix.ENOTDIR))
		return
	default:
		v, d, ok := s.resolveDyn(hdr.NodeID)
		if !ok {
			s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
			return
		}
		if !isDirTemplate(d.tmpl) {
			s.replyStatus(hdr.Unique, -int32(unix.ENOTDIR))
			return
		}
		parent = hdr.NodeID
		entries = v.list(d)
	}
	limit := min(in.Size, uint32(maxFuseIOSize))
	out := make([]byte, 0, min(int(limit), 4096))
	total := uint64(len(entries) + 2)
	for idx := in.Offset; idx < total; idx++ {
		var dirent []byte
		switch idx {
		case 0:
			dirent = encodeDirent(hdr.NodeID, 1, ".", unix.DT_DIR)
		case 1:
			dirent = encodeDirent(parent, 2, "..", unix.DT_DIR)
		default:
			e := entries[idx-2]
			typ := uint32(unix.DT_REG)
			if e.dir {
				typ = unix.DT_DIR
			}
			dirent = encodeDirent(e.id, idx+1, e.name, typ)
		}
		if uint32(len(out)+len(dirent)) > limit {
			break
		}
		out = append(out, dirent...)
	}
	s.replyBytes(hdr.Unique, out)
}

func (s *Server) handleOpen(hdr fuseInHeader, scratch *[8192]byte) {
	needsCaller := isRootFile(hdr.NodeID)
	if !needsCaller {
		_, d, ok := s.resolveDyn(hdr.NodeID)
		if !ok {
			s.replyStatus(hdr.Unique, -int32(unix.ENOENT))
			return
		}
		if isDirTemplate(d.tmpl) {
			s.replyStatus(hdr.Unique, -int32(unix.EISDIR))
			return
		}
		needsCaller = isDynamicTemplate(d.tmpl)
	}
	id := s.resolveCaller(hdr.Pid, scratch)
	if needsCaller && id.ctrCg == "" {
		// Fail closed: never expose host-wide data to callers whose cgroup
		// cannot be resolved (host processes, exited PIDs).
		s.replyStatus(hdr.Unique, -int32(unix.EACCES))
		return
	}
	pKey := podQuotaKey(id)
	if !s.acquireQuota(id.ctrCg, pKey) {
		s.replyStatus(hdr.Unique, -int32(unix.EMFILE))
		return
	}
	fh := s.fhSeq.Add(1)
	sh := s.shard(fh)
	sh.mu.Lock()
	sh.m[fh] = &openHandle{nodeID: hdr.NodeID, id: id, pid: hdr.Pid, quotaKey: id.ctrCg, podKey: pKey}
	sh.mu.Unlock()
	s.replyStruct(hdr.Unique, fuseOpenOut{Fh: fh, OpenFlags: fuseOpenDirectIO})
}

func (s *Server) handleRelease(hdr fuseInHeader, body []byte) {
	if len(body) >= int(unsafe.Sizeof(fuseReleaseIn{})) {
		in := *(*fuseReleaseIn)(unsafe.Pointer(&body[0]))
		sh := s.shard(in.Fh)
		sh.mu.Lock()
		h, ok := sh.m[in.Fh]
		delete(sh.m, in.Fh)
		sh.mu.Unlock()
		if ok {
			s.releaseQuota(h.quotaKey, h.podKey, h.pinnedBytes)
		}
	}
	s.replyStatus(hdr.Unique, 0)
}

func (s *Server) handleRead(hdr fuseInHeader, body []byte, scratch *[8192]byte) {
	if len(body) < int(unsafe.Sizeof(fuseReadIn{})) {
		s.replyStatus(hdr.Unique, -int32(unix.EINVAL))
		return
	}
	in := *(*fuseReadIn)(unsafe.Pointer(&body[0]))
	sh := s.shard(in.Fh)
	sh.mu.Lock()
	h := sh.m[in.Fh]
	if h == nil || h.nodeID != hdr.NodeID {
		sh.mu.Unlock()
		s.replyStatus(hdr.Unique, -int32(unix.EBADF))
		return
	}
	if in.Offset > 0 && h.eofKnown && in.Offset >= h.size {
		sh.mu.Unlock()
		s.replyBytes(hdr.Unique, nil)
		return
	}
	var data []byte
	if in.Offset > 0 && h.data != nil {
		data = h.data
	}
	id := h.id
	pid := h.pid
	sh.mu.Unlock()

	if data == nil {
		// Regenerate a fresh snapshot at offset 0 (procfs seq_file semantics,
		// so `top` / `iostat 1` / `free -s 1` see live deltas).
		var errno int32
		data, errno = s.renderNode(hdr.NodeID, &id, pid, scratch)
		if errno != 0 {
			s.replyStatus(hdr.Unique, errno)
			return
		}
	}

	dataLen := uint64(len(data))
	end := min(in.Offset+uint64(min(in.Size, uint32(maxFuseIOSize))), dataLen)
	sh.mu.Lock()
	if cur, ok := sh.m[in.Fh]; ok {
		cur.size = dataLen
		cur.eofKnown = true
		if end >= dataLen {
			if cur.pinnedBytes > 0 {
				s.adjustPodBytes(cur.podKey, -cur.pinnedBytes)
				cur.pinnedBytes = 0
			}
			cur.data = nil // release the buffered payload after the final chunk
		} else {
			newBytes := int64(len(data))
			delta := newBytes - cur.pinnedBytes
			if s.adjustPodBytes(cur.podKey, delta) {
				cur.data = data
				cur.pinnedBytes = newBytes
			} else {
				// Pod exceeded its pinned buffer cap; drop cached payload and
				// re-render on subsequent reads rather than growing RSS unboundedly.
				if cur.pinnedBytes > 0 {
					s.adjustPodBytes(cur.podKey, -cur.pinnedBytes)
					cur.pinnedBytes = 0
				}
				cur.data = nil
			}
		}
	}
	sh.mu.Unlock()
	if in.Offset >= dataLen {
		s.replyBytes(hdr.Unique, nil)
		return
	}
	s.replyBytes(hdr.Unique, data[in.Offset:end])
}

func (s *Server) recordNodeRequest(nodeID uint64) {
	switch {
	case nodeID >= nodeMeminfo && nodeID <= nodeSwaps:
		s.nodeCounters[nodeID].Add(1)
	case nodeID >= nodeBlockStatBase && nodeID < nodeBlockStatBase+legacyBlockStats:
		s.legacyBlockReqs.Add(1)
	default:
		s.dynReqs.Add(1)
	}
}

// renderNodeForPID resolves pid's identity and renders nodeID (test helper
// mirroring OPEN + READ).
func (s *Server) renderNodeForPID(nodeID uint64, pid uint32) ([]byte, int32) {
	var scratch [8192]byte
	id := s.resolveCaller(pid, &scratch)
	if isRootFile(nodeID) && id.ctrCg == "" {
		return nil, -int32(unix.EACCES)
	}
	return s.renderNode(nodeID, &id, pid, &scratch)
}

// renderNode renders nodeID for a frozen caller identity.
func (s *Server) renderNode(nodeID uint64, id *callerIdentity, pid uint32, scratch *[8192]byte) ([]byte, int32) {
	s.recordNodeRequest(nodeID)
	if !isRootFile(nodeID) {
		v, d, ok := s.resolveDyn(nodeID)
		if !ok {
			return nil, -int32(unix.ENOENT)
		}
		if d.tmpl == tBlkStat {
			if id.ctrCg == "" {
				return nil, -int32(unix.EACCES)
			}
			dev, _ := v.disk(d.item)
			statsCg := s.statsCgroup(id, &v.sr.Rec)
			ioRaw := s.readIOStat(statsCg, id.ctrCg, scratch)
			var hostRaw []byte
			if dev.Exclusive {
				hostRaw = s.hostDiskstats()
			}
			return RenderBlockStatLineDirect(dev, ioRaw, hostRaw), 0
		}
		if d.tmpl == tNodeMeminfo {
			if id.ctrCg == "" {
				return nil, -int32(unix.EACCES)
			}
			sr, exact := s.lookupRecord(id)
			seq := v.sr.Seq
			if sr != nil && exact && sr.Slot != v.sr.Slot {
				seq ^= sr.Seq * 0x9e3779b97f4a7c15
			}
			key := renderKey{node: nodeID, ctrCg: id.ctrCg, slot: v.sr.Slot, seq: seq, exact: exact}
			now := time.Now().UnixNano()
			if data, ok := s.renderCached(&key, now); ok {
				return data, 0
			}
			tmpl := s.getMeminfoTemplate()
			if tmpl == nil {
				return nil, -int32(unix.EIO)
			}
			var ownRec *ContainerRecord
			if sr != nil && exact {
				ownRec = &sr.Rec
			}
			in := s.memInputs(id.ctrCg, id.podCg, s.statsCgroup(id, ownRec), ownRec, scratch)
			share, total := v.nodeShare(d.item)
			out := RenderNodeMeminfo(d.item, tmpl.HostMemTotalKB, in, share, total)
			if out == nil {
				return nil, -int32(unix.EACCES)
			}
			s.renderStore(&key, out, now)
			return out, 0
		}
		if d.tmpl == tCPUOnline || d.tmpl == tCPUOnline+3 || d.tmpl == tCPUOnlineN {
			if id.ctrCg == "" {
				return nil, -int32(unix.EACCES)
			}
			_, exact := s.lookupRecord(id)
			if !exact {
				onlineN := clampInt(s.callerCPUs(id, &v.sr.Rec, false, scratch), 1, v.cpu.n)
				if onlineN < v.cpu.n {
					switch d.tmpl {
					case tCPUOnline:
						return append(AppendCPUList(nil, seqInts(onlineN)), '\n'), 0
					case tCPUOnline + 3:
						off := make([]int, v.cpu.n-onlineN)
						for i := range off {
							off[i] = onlineN + i
						}
						return append(AppendCPUList(nil, off), '\n'), 0
					case tCPUOnlineN:
						if d.item < onlineN {
							return []byte("1\n"), 0
						}
						return []byte("0\n"), 0
					}
				}
			}
		}
		return v.render(d), 0
	}
	if id.ctrCg == "" {
		return nil, -int32(unix.EACCES)
	}
	sr, exact := s.lookupRecord(id)
	key := renderKey{node: nodeID, ctrCg: id.ctrCg, exact: exact}
	if sr != nil {
		key.slot, key.seq = sr.Slot, sr.Seq
	} else {
		key.slot = ^uint32(0)
	}
	now := time.Now().UnixNano()
	if nodeID != nodeLoadavg { // loadavg echoes the caller PID; never share it
		if data, ok := s.renderCached(&key, now); ok {
			return data, 0
		}
	}
	data, errno := s.renderRoot(nodeID, id, sr, exact, pid, scratch)
	if errno == 0 && nodeID != nodeLoadavg {
		s.renderStore(&key, data, now)
	}
	return data, errno
}

func (s *Server) statsCgroup(id *callerIdentity, rec *ContainerRecord) string {
	scope := s.defaultScope
	if rec != nil && rec.Scope != "" {
		scope = rec.Scope
	}
	if scope == ViewScopePod && id.podCg != "" && id.podUID != "" {
		return id.podCg
	}
	return id.ctrCg
}

// memInputs reads the cgroup memory values behind /proc/meminfo and the
// per-NUMA-node meminfo files.
func (s *Server) memInputs(ctrCg, podCg, statsCg string, ownRec *ContainerRecord, scratch *[8192]byte) MemInputs {
	memMax := minPositive64(s.readCgroupLimit(ctrCg, "memory.max", scratch), s.readCgroupLimit(podCg, "memory.max", scratch))
	if ownRec != nil && ownRec.MemOverrideBytes > 0 {
		memMax = ownRec.MemOverrideBytes
	}
	return MemInputs{
		MemMax:     memMax,
		MemCurrent: s.readCgroupLimit(statsCg, "memory.current", scratch),
		Stat:       s.readCgroupMemStat(statsCg, scratch),
		SwapMax:    s.effectiveSwapMax(ctrCg, podCg, scratch),
		SwapCur:    s.readCgroupLimit(statsCg, "memory.swap.current", scratch),
	}
}

func (s *Server) renderRoot(nodeID uint64, id *callerIdentity, sr *SlotRecord, exact bool, pid uint32, scratch *[8192]byte) ([]byte, int32) {
	// rec carries pod-level facts (disks, rounding) for every caller; ownRec
	// is set only for the container's own registration, whose start time,
	// per-container overrides, and scope must not leak to unregistered siblings.
	var rec, ownRec *ContainerRecord
	if sr != nil {
		rec = &sr.Rec
		if exact {
			ownRec = rec
		}
	}
	ctrCg, podCg := id.ctrCg, id.podCg
	statsCg := s.statsCgroup(id, ownRec)

	switch nodeID {
	case nodeMeminfo:
		tmpl := s.getMeminfoTemplate()
		if tmpl == nil {
			return nil, -int32(unix.EIO)
		}
		in := s.memInputs(ctrCg, podCg, statsCg, ownRec, scratch)
		out := RenderMeminfoFromTemplate(tmpl, in.MemMax, in.MemCurrent, in.Stat, in.SwapMax, in.SwapCur)
		if out == nil {
			return nil, -int32(unix.EACCES)
		}
		return out, 0

	case nodeCPUInfo:
		if exact && rec.HostTopology() {
			if out := s.renderHostCPUInfo(sr); out != nil {
				return out, 0
			}
		}
		out := s.getRenderedCPUInfo(s.callerCPUs(id, rec, exact, scratch))
		if out == nil {
			return nil, -int32(unix.EIO)
		}
		return out, 0

	case nodeStat, nodeUptime:
		numCPUs := s.callerCPUs(id, rec, exact, scratch)
		cpuStat := s.readCgroupCPUStat(statsCg, scratch)
		startNS := cgroupStartTimeNS(ctrCg, ownRec)
		uptimeSec := time.Since(time.Unix(0, startNS)).Seconds()
		if nodeID == nodeStat {
			procs := s.sampleProcCounts(statsCg, scratch)
			return RenderStatCountersWithProcs(numCPUs, cpuStat, uptimeSec, startNS/1e9, procs), 0
		}
		return RenderUptime(uptimeSec, numCPUs, cpuStat.UsageUsec), 0

	case nodeLoadavg:
		if s.loadTracker != nil {
			if snap, ok := s.loadTracker.Read(statsCg); ok {
				running := max(snap.Running, uint64(1))
				total := snap.Total
				if total == 0 {
					total = uint64(max(s.readCgroupLimit(statsCg, "pids.current", scratch), 0))
				}
				total = max(total, running)
				lastPID := s.translateToInnerPID(snap.LastPID, pid, scratch)
				return RenderLoadAvg(snap.Load1, snap.Load5, snap.Load15, running, total, lastPID), 0
			}
		}
		pidsCur := uint64(max(s.readCgroupLimit(statsCg, "pids.current", scratch), 0))
		lastPID := s.translateToInnerPID(pid, pid, scratch)
		return RenderLoadAvg(0, 0, 0, 1, max(pidsCur, 1), lastPID), 0

	case nodePressureCPU:
		raw, _ := s.readCgroupPressure(statsCg, ctrCg, "cpu.pressure", scratch)
		return RenderPressure(raw, true), 0
	case nodePressureMemory:
		raw, _ := s.readCgroupPressure(statsCg, ctrCg, "memory.pressure", scratch)
		return RenderPressure(raw, false), 0
	case nodePressureIO:
		raw, _ := s.readCgroupPressure(statsCg, ctrCg, "io.pressure", scratch)
		return RenderPressure(raw, false), 0

	case nodeSwaps:
		swapMax := s.effectiveSwapMax(ctrCg, podCg, scratch)
		swapCur := s.readCgroupLimit(statsCg, "memory.swap.current", scratch)
		return RenderSwaps(swapMax, swapCur), 0

	case nodeDiskstats:
		if rec == nil || len(rec.BlockDevices) == 0 {
			// Never leak host physical disks when no block devices were registered.
			return nil, 0
		}
		ioRaw := s.readIOStat(statsCg, ctrCg, scratch)
		var hostRaw []byte
		for i := range rec.BlockDevices {
			if rec.BlockDevices[i].Exclusive {
				hostRaw = s.hostDiskstats()
				break
			}
		}
		return RenderDiskstatsDirect(rec.BlockDevices, ioRaw, hostRaw), 0
	}

	if nodeID >= nodeBlockStatBase && nodeID < nodeBlockStatBase+legacyBlockStats {
		idx := int(nodeID - nodeBlockStatBase)
		if rec == nil || idx >= len(rec.BlockDevices) {
			return []byte("0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"), 0
		}
		dev := rec.BlockDevices[idx]
		ioRaw := s.readIOStat(statsCg, ctrCg, scratch)
		var hostRaw []byte
		if dev.Exclusive {
			hostRaw = s.hostDiskstats()
		}
		return RenderBlockStatLineDirect(dev, ioRaw, hostRaw), 0
	}
	return nil, -int32(unix.ENOENT)
}

// renderHostCPUInfo renders /proc/cpuinfo consistent with the host-topology
// sysfs view of the record.
func (s *Server) renderHostCPUInfo(sr *SlotRecord) []byte {
	raw := s.getHostCPUInfo()
	if raw == nil {
		return nil
	}
	cv := s.view(sr).cpu
	if !cv.host {
		return RenderCPUInfo(raw, cv.n)
	}
	l := &CPUInfoLayout{
		HostIDs:  cv.hostIDs,
		PhysID:   make([]string, cv.n),
		CoreID:   make([]string, cv.n),
		Siblings: make([]int, cv.n),
		Cores:    make([]int, cv.n),
	}
	cores := make(map[string]map[string]struct{})
	for i := range cv.cpus {
		c := &cv.cpus[i]
		if cores[c.pkg] == nil {
			cores[c.pkg] = make(map[string]struct{})
		}
		cores[c.pkg][c.die+":"+c.core] = struct{}{}
	}
	for i := range cv.cpus {
		c := &cv.cpus[i]
		l.PhysID[i], l.CoreID[i] = c.pkg, c.core
		l.Siblings[i] = len(c.pkgCPUs)
		l.Cores[i] = len(cores[c.pkg])
	}
	return RenderCPUInfoHost(raw, l)
}

// callerCPUs returns the virtual CPU count for /proc/{cpuinfo,stat,uptime}.
// A caller with its own record uses the record's count so procfs and the
// sys-cpu view always agree; others use live cgroup limits.
func (s *Server) callerCPUs(id *callerIdentity, rec *ContainerRecord, exact bool, scratch *[8192]byte) int {
	if exact {
		if n := rec.VirtualCPUs(); n > 0 {
			return n
		}
		return s.effectiveCPUs(id.ctrCg, id.podCg, rec, scratch)
	}
	if rec != nil {
		shared := ContainerRecord{CPURounding: rec.CPURounding, CPULimit: rec.CPULimit}
		cpus := s.effectiveCPUs(id.ctrCg, id.podCg, &shared, scratch)
		if capCPUs := rec.VirtualCPUs(); capCPUs > 0 && cpus > capCPUs {
			cpus = capCPUs
		}
		return cpus
	}
	return s.effectiveCPUs(id.ctrCg, id.podCg, nil, scratch)
}

func (s *Server) procDir() string {
	if s.procRoot != "" {
		return s.procRoot
	}
	return "/proc"
}

func (s *Server) sampleProcCounts(statsCg string, scratch *[8192]byte) ProcCounts {
	var procs ProcCounts
	if s.loadTracker != nil {
		if snap, ok := s.loadTracker.Read(statsCg); ok {
			procs.ProcsRunning = snap.Running
			procs.ProcsBlocked = snap.Blocked
			procs.Processes = snap.Total
		}
	}
	if procs.Processes == 0 {
		// Without the loadavg sampler, avoid a per-read /proc task walk and
		// use the cgroup's pids.current.
		if pidsCur := s.readCgroupLimit(statsCg, "pids.current", scratch); pidsCur > 0 {
			procs.Processes = uint64(pidsCur)
		}
	}
	procs.ProcsRunning = max(procs.ProcsRunning, 1)
	procs.Processes = max(procs.Processes, procs.ProcsRunning)
	return procs
}

func (s *Server) getMeminfoTemplate() *MeminfoTemplate {
	now := time.Now()
	s.cacheMu.Lock()
	if s.memTmpl != nil && now.Sub(s.memTmplAt) < hostMeminfoTTL {
		t := s.memTmpl
		s.cacheMu.Unlock()
		return t
	}
	s.cacheMu.Unlock()
	raw, err := os.ReadFile(filepath.Join(s.procDir(), "meminfo"))
	if err != nil {
		return nil
	}
	t := ParseMeminfoTemplate(raw)
	s.cacheMu.Lock()
	s.memTmpl, s.memTmplAt = t, now
	s.cacheMu.Unlock()
	return t
}

func (s *Server) getHostCPUInfo() []byte {
	now := time.Now()
	s.cacheMu.Lock()
	if s.rawCPUInfo != nil && now.Sub(s.cpuInfoAt) < hostCPUInfoTTL {
		raw := s.rawCPUInfo
		s.cacheMu.Unlock()
		return raw
	}
	s.cacheMu.Unlock()
	raw, err := os.ReadFile(filepath.Join(s.procDir(), "cpuinfo"))
	if err != nil {
		return nil
	}
	s.cacheMu.Lock()
	s.rawCPUInfo, s.cpuInfoAt = raw, now
	clear(s.cpuInfoByNum)
	s.cacheMu.Unlock()
	return raw
}

func (s *Server) getRenderedCPUInfo(numCPUs int) []byte {
	numCPUs = clampInt(numCPUs, 1, MaxVirtualCPUs)
	raw := s.getHostCPUInfo()
	if raw == nil {
		return nil
	}
	s.cacheMu.Lock()
	if cached, ok := s.cpuInfoByNum[numCPUs]; ok {
		s.cacheMu.Unlock()
		return cached
	}
	s.cacheMu.Unlock()
	rendered := RenderCPUInfo(raw, numCPUs)
	if rendered != nil {
		s.cacheMu.Lock()
		if len(s.cpuInfoByNum) >= 256 {
			clear(s.cpuInfoByNum)
		}
		s.cpuInfoByNum[numCPUs] = rendered
		s.cacheMu.Unlock()
	}
	return rendered
}

func (s *Server) readIOStat(statsCg, ctrCg string, scratch *[8192]byte) []byte {
	raw := s.readCgroupFileLarge(statsCg, "io.stat", scratch)
	if len(raw) == 0 && ctrCg != "" && ctrCg != statsCg {
		raw = s.readCgroupFileLarge(ctrCg, "io.stat", scratch)
	}
	return raw
}

func (s *Server) readCgroupPressure(statsCg, ctrCg, name string, scratch *[8192]byte) ([]byte, bool) {
	if raw, ok := s.readCgroupFile(statsCg, name, scratch[:]); ok && len(raw) > 0 {
		return raw, true
	}
	if ctrCg != statsCg {
		if raw, ok := s.readCgroupFile(ctrCg, name, scratch[:]); ok && len(raw) > 0 {
			return raw, true
		}
	}
	return nil, false
}

func (s *Server) readCgroupLimit(dir, name string, scratch *[8192]byte) int64 {
	raw, ok := s.readCgroupFile(dir, name, scratch[:])
	if !ok {
		return 0
	}
	return ParseLimitInt64(raw)
}

func (s *Server) readCgroupSwapMax(dir string, scratch *[8192]byte) (val int64, limited bool) {
	raw, ok := s.readCgroupFile(dir, "memory.swap.max", scratch[:])
	if !ok {
		return 0, false
	}
	tok := trimSpaceBytes(raw)
	if len(tok) == 0 || bytes.Equal(tok, []byte("max")) {
		return 0, false
	}
	v, ok := parseInt64Bytes(tok)
	if !ok || v < 0 {
		return 0, false
	}
	return v, true
}

func (s *Server) effectiveSwapMax(ctrCg, podCg string, scratch *[8192]byte) int64 {
	ctrVal, ctrLim := s.readCgroupSwapMax(ctrCg, scratch)
	podVal, podLim := s.readCgroupSwapMax(podCg, scratch)
	switch {
	case ctrLim && podLim:
		return min(ctrVal, podVal)
	case ctrLim:
		return ctrVal
	case podLim:
		return podVal
	default:
		return 0
	}
}

func (s *Server) readCgroupMemStat(dir string, scratch *[8192]byte) MemStatCounters {
	raw, ok := s.readCgroupFile(dir, "memory.stat", scratch[:])
	if !ok {
		return MemStatCounters{}
	}
	return ParseMemStatCounters(raw)
}

func (s *Server) readCgroupCPUStat(dir string, scratch *[8192]byte) CPUStatCounters {
	raw, ok := s.readCgroupFile(dir, "cpu.stat", scratch[:])
	if !ok {
		return CPUStatCounters{}
	}
	return ParseCPUStatCounters(raw)
}

func (s *Server) effectiveCPUs(ctrCg, podCg string, rec *ContainerRecord, scratch *[8192]byte) int {
	if rec != nil && rec.CPUOverride > 0 {
		return min(rec.CPUOverride, MaxCPUOverrideForHost(s.hostCPUs))
	}
	rounding := CPURoundingCeil
	if rec != nil && rec.CPURounding != "" {
		rounding = rec.CPURounding
	}
	n := minPositiveInt(
		s.readCgroupCPUMax(ctrCg, rounding, scratch),
		s.readCgroupCPUMax(podCg, rounding, scratch),
		s.readCgroupCPUSet(ctrCg, scratch),
		s.readCgroupCPUSet(podCg, scratch),
	)
	if n > 0 {
		return n
	}
	if rec != nil && rec.CPULimit > 0 {
		return min(rec.CPULimit, MaxVirtualCPUs)
	}
	return s.hostCPUs
}

func cgroupStartTimeNS(ctrCg string, rec *ContainerRecord) int64 {
	if rec != nil && rec.StartTimeNS > 0 {
		return rec.StartTimeNS
	}
	if ctrCg != "" {
		var st unix.Stat_t
		if err := unix.Stat(ctrCg, &st); err == nil && st.Ctim.Sec > 0 {
			return st.Ctim.Sec*1e9 + st.Ctim.Nsec
		}
	}
	return time.Now().UnixNano()
}

func (s *Server) readCgroupCPUMax(dir string, rounding CPURounding, scratch *[8192]byte) int {
	raw, ok := s.readCgroupFile(dir, "cpu.max", scratch[:])
	if !ok {
		return 0
	}
	return ParseCPUMaxWithRounding(raw, rounding)
}

func (s *Server) readCgroupCPUSet(dir string, scratch *[8192]byte) int {
	if raw, ok := s.readCgroupFile(dir, "cpuset.cpus", scratch[:]); ok {
		if n := ParseCPUSetCount(raw); n > 0 {
			return n
		}
	}
	raw, ok := s.readCgroupFile(dir, "cpuset.cpus.effective", scratch[:])
	if !ok {
		return 0
	}
	if n := ParseCPUSetCount(raw); n > 0 && n < s.hostCPUs {
		return n
	}
	return 0
}

// translateToInnerPID resolves a host PID to its innermost (container-local)
// PID via /proc/<pid>/status NSpid so /proc/loadavg never leaks host PIDs.
// Falls back to translating callerPID and finally to 1.
func (s *Server) translateToInnerPID(hostPID, callerPID uint32, scratch *[8192]byte) uint32 {
	proc := s.procDir()
	if hostPID > 0 {
		if inner := readInnerPID(proc, hostPID, scratch); inner > 0 {
			return inner
		}
	}
	if callerPID > 0 && callerPID != hostPID {
		if inner := readInnerPID(proc, callerPID, scratch); inner > 0 {
			return inner
		}
	}
	return 1
}

func readInnerPID(procRoot string, hostPID uint32, scratch *[8192]byte) uint32 {
	p := filepath.Join(procRoot, strconv.FormatUint(uint64(hostPID), 10), "status")
	raw, ok := readSmallFileBuf(p, scratch[:])
	if !ok {
		return 0
	}
	return ParseNSpidLast(raw)
}

// detectHostCPUs counts online host CPUs from sysfs (independent of this
// process's own affinity mask), falling back to the scheduler view.
func detectHostCPUs(sysRoot string) int {
	raw, err := os.ReadFile(filepath.Join(sysRoot, "devices", "system", "cpu", "online"))
	if err == nil {
		if n := ParseCPUSetCount(raw); n > 0 {
			return n
		}
	}
	var set unix.CPUSet
	if unix.SchedGetaffinity(0, &set) == nil && set.Count() > 0 {
		return min(set.Count(), MaxVirtualCPUs)
	}
	return 1
}
