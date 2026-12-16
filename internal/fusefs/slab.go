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
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// state.slab is a fixed-layout, memory-mapped container registry shared by the
// NRI plugin (single writer, flock-protected) and the FUSE server (lock-free
// seqlock readers). It replaces per-Pod JSON files: registering, updating, or
// removing a container is a handful of atomic 64-bit stores, and resolving a
// caller is a hash lookup plus a seqlock-validated copy.
//
// Layout (little endian, every field is an 8-byte-aligned uint64 word accessed
// atomically so concurrent cross-process readers never observe torn words):
//
//	header (4096 B): magic, version, slotSize, capacity, changeCounter, active
//	slot i at 4096 + i*slabSlotSize:
//	  w0 seq (odd while being written)   w1 key (sha256(ctrID)[:8], 0 = free)
//	  w2 gen | modules<<32               w3 startTimeNS
//	  w4 memOverrideBytes                w5 cpuLimit | cpuOverride<<32
//	  w6 meta (counts, enums, lengths)   w7 reserved
//	  w8..w15 podUID[64]                 w16..w31 containerID[128]
//	  w32..w33 diskPrefix[16]            w34..w65 cpuset ranges (64 x lo16,hi16)
//	  w66..w209 disks (48 x {major|minor<<32, sectors, hwSector|flags<<32})
const (
	slabMagic        = 0x31304241_4c535652 // "RVSLAB01" little endian
	slabVersion      = 1
	slabHeaderSize   = 4096
	slabSlotSize     = 2048
	slabInitialSlots = 1024
	slabMaxSlots     = 1 << 23 // bounded by the 23-bit slot field in FUSE node IDs

	hdrMagic   = 0
	hdrVersion = 1
	hdrSlot    = 2
	hdrCap     = 3
	hdrChange  = 4
	hdrActive  = 5

	wSeq     = 0
	wKey     = 1
	wGenMods = 2
	wStart   = 3
	wMem     = 4
	wCPU     = 5
	wMeta    = 6
	wPod     = 8
	wCtr     = 16
	wPrefix  = 32
	wRanges  = 34
	wDisks   = 66
	wEnd     = wDisks + MaxSlotDisks*3

	podUIDMax  = 64
	ctrIDMax   = 128
	prefixMax  = 16
	seqRetries = 64
)

// SlabFileName is the state.slab file name under the runtime root.
const SlabFileName = "state.slab"

var _ = [slabSlotSize - wEnd*8]struct{}{} // compile-time: slot layout fits

func wordAt(mem []byte, off int) *uint64 {
	return (*uint64)(unsafe.Pointer(&mem[off]))
}

func slotOff(slot uint32) int {
	return slabHeaderSize + int(slot)*slabSlotSize
}

func loadWord(mem []byte, off int) uint64 { return atomic.LoadUint64(wordAt(mem, off)) }

func storeWord(mem []byte, off int, v uint64) { atomic.StoreUint64(wordAt(mem, off), v) }

// slotWords is a private copy of one slot taken under the seqlock.
type slotWords [wEnd]uint64

func readSlotWords(mem []byte, slot uint32, dst *slotWords) (seq uint64, ok bool) {
	base := slotOff(slot)
	for range seqRetries {
		s1 := loadWord(mem, base)
		if s1&1 != 0 {
			runtime.Gosched()
			continue
		}
		for i := 1; i < wEnd; i++ {
			dst[i] = loadWord(mem, base+i*8)
		}
		if loadWord(mem, base) == s1 {
			dst[wSeq] = s1
			return s1, true
		}
		runtime.Gosched()
	}
	return 0, false
}

func packBytes(dst []uint64, s string) {
	var buf [8]byte
	for i := range dst {
		clear(buf[:])
		if lo := i * 8; lo < len(s) {
			copy(buf[:], s[lo:])
		}
		dst[i] = binary.LittleEndian.Uint64(buf[:])
	}
}

func unpackBytes(src []uint64, n int) string {
	if n <= 0 {
		return ""
	}
	buf := make([]byte, len(src)*8)
	for i, w := range src {
		binary.LittleEndian.PutUint64(buf[i*8:], w)
	}
	return string(buf[:min(n, len(buf))])
}

func encodeCPUSetRanges(ids []int) (ranges [][2]uint16) {
	for _, id := range ids {
		if id < 0 || id > 0xffff {
			continue
		}
		v := uint16(id)
		if n := len(ranges); n > 0 && ranges[n-1][1]+1 == v {
			ranges[n-1][1] = v
			continue
		}
		if len(ranges) >= MaxSlotCPURanges {
			break
		}
		ranges = append(ranges, [2]uint16{v, v})
	}
	return ranges
}

func scopeCode(s ViewScope) uint64 {
	if s == ViewScopePod {
		return 1
	}
	return 0
}

func roundingCode(r CPURounding) uint64 {
	switch r {
	case CPURoundingRound:
		return 1
	case CPURoundingFloor:
		return 2
	default:
		return 0
	}
}

func topoCode(t TopologyMode) uint64 {
	if t == TopologyHost {
		return 1
	}
	return 0
}

// encodeRecord normalizes rec into slot words (excluding seq/key/gen).
func encodeRecord(rec *ContainerRecord, gen uint32, w *slotWords) {
	clear(w[:])
	w[wKey] = containerKeyWord(rec.ContainerID)
	w[wGenMods] = uint64(gen) | uint64(rec.Modules&ModAll)<<32
	w[wStart] = uint64(rec.StartTimeNS)
	w[wMem] = uint64(max(rec.MemOverrideBytes, 0))
	nRanges := encodeCPUWords(w, rec.CPULimit, rec.CPUOverride, rec.CPUSet)

	nDisks := min(len(rec.BlockDevices), MaxSlotDisks)
	for i := range nDisks {
		d := rec.BlockDevices[i]
		base := wDisks + i*3
		w[base] = uint64(d.Major) | uint64(d.Minor)<<32
		w[base+1] = d.Sectors
		hw := d.HwSectorSize
		if hw == 0 {
			hw = 512
		}
		var flags uint64
		if d.Exclusive {
			flags = 1
		}
		w[base+2] = uint64(hw) | flags<<32
	}

	prefix := rec.DiskPrefix
	if !IsSafeDiskPrefix(prefix) {
		prefix = "vd"
	}
	pod := rec.PodUID
	if len(pod) > podUIDMax {
		pod = pod[:podUIDMax]
	}
	ctr := rec.ContainerID
	if len(ctr) > ctrIDMax {
		ctr = ctr[:ctrIDMax]
	}
	packBytes(w[wPod:wPod+8], pod)
	packBytes(w[wCtr:wCtr+16], ctr)
	packBytes(w[wPrefix:wPrefix+2], prefix)
	w[wMeta] = uint64(nDisks) |
		uint64(nRanges)<<8 |
		scopeCode(rec.Scope)<<16 |
		roundingCode(rec.CPURounding)<<24 |
		topoCode(rec.TopologyMode)<<32 |
		uint64(len(pod))<<40 |
		uint64(len(ctr))<<48 |
		uint64(len(prefix))<<56
}

// encodeCPUWords writes the CPU limit/override and cpuset range words and
// returns the number of ranges stored.
func encodeCPUWords(w *slotWords, limit, override int, cpuSet []int) int {
	w[wCPU] = uint64(uint32(clampInt(limit, 0, MaxVirtualCPUs))) |
		uint64(uint32(clampInt(override, 0, MaxVirtualCPUs)))<<32
	clear(w[wRanges:wDisks])
	ids := cpuSet
	strict := true
	for i := 1; i < len(ids) && strict; i++ {
		strict = ids[i-1] < ids[i]
	}
	if !strict { // never mutate the caller's slice
		ids = slices.Clone(ids)
		slices.Sort(ids)
		ids = slices.Compact(ids)
	}
	ranges := encodeCPUSetRanges(ids)
	for i, r := range ranges {
		shift := uint(i%2) * 32
		w[wRanges+i/2] |= (uint64(r[0]) | uint64(r[1])<<16) << shift
	}
	return len(ranges)
}

// CPUUpdate carries the fields UpdateContainer may change.
type CPUUpdate struct {
	CPULimit     int
	CPUOverride  int
	CPURounding  CPURounding
	TopologyMode TopologyMode
	CPUSet       []int
}

// UpdateCPU rewrites only the CPU fields of containerID's slot in place
// (keeping slot and generation) and reports whether it was registered.
func (w *SlabWriter) UpdateCPU(containerID string, u CPUUpdate) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	slot, ok := w.index[containerKeyWord(containerID)]
	if !ok {
		return false
	}
	var words slotWords
	if _, ok := readSlotWords(w.mem, slot, &words); !ok {
		return false
	}
	n := encodeCPUWords(&words, u.CPULimit, u.CPUOverride, u.CPUSet)
	const keep = ^(uint64(0xff)<<8 | uint64(0xff)<<24 | uint64(0xff)<<32)
	words[wMeta] = words[wMeta]&keep |
		uint64(n)<<8 |
		roundingCode(u.CPURounding)<<24 |
		topoCode(u.TopologyMode)<<32
	w.writeSlotLocked(slot, &words)
	return true
}

func clampInt(v, lo, hi int) int {
	return max(lo, min(v, hi))
}

func metaField(meta uint64, shift uint) int { return int((meta >> shift) & 0xff) }

// decodeRecord builds a ContainerRecord from slot words.
func decodeRecord(w *slotWords) ContainerRecord {
	meta := w[wMeta]
	rec := ContainerRecord{
		StartTimeNS:      int64(w[wStart]),
		MemOverrideBytes: int64(w[wMem]),
		CPULimit:         int(uint32(w[wCPU])),
		CPUOverride:      int(uint32(w[wCPU] >> 32)),
		Modules:          Modules(uint32(w[wGenMods]>>32)) & ModAll,
		Scope:            ViewScopeContainer,
		CPURounding:      CPURoundingCeil,
		TopologyMode:     TopologyVirtual,
	}
	if metaField(meta, 16) == 1 {
		rec.Scope = ViewScopePod
	}
	switch metaField(meta, 24) {
	case 1:
		rec.CPURounding = CPURoundingRound
	case 2:
		rec.CPURounding = CPURoundingFloor
	}
	if metaField(meta, 32) == 1 {
		rec.TopologyMode = TopologyHost
	}
	rec.PodUID = unpackBytes(w[wPod:wPod+8], min(metaField(meta, 40), podUIDMax))
	rec.ContainerID = unpackBytes(w[wCtr:wCtr+16], min(metaField(meta, 48), ctrIDMax))
	rec.DiskPrefix = unpackBytes(w[wPrefix:wPrefix+2], min(metaField(meta, 56), prefixMax))
	if !IsSafeDiskPrefix(rec.DiskPrefix) {
		rec.DiskPrefix = "vd"
	}

	nRanges := min(metaField(meta, 8), MaxSlotCPURanges)
	for i := range nRanges {
		v := w[wRanges+i/2] >> (uint(i%2) * 32)
		lo, hi := int(uint16(v)), int(uint16(v>>16))
		for id := lo; id <= hi && len(rec.CPUSet) < MaxVirtualCPUs; id++ {
			rec.CPUSet = append(rec.CPUSet, id)
		}
	}
	nDisks := min(metaField(meta, 0), MaxSlotDisks)
	if nDisks > 0 {
		rec.BlockDevices = make([]BlockDevice, nDisks)
		for i := range nDisks {
			base := wDisks + i*3
			rec.BlockDevices[i] = BlockDevice{
				Name:         VirtualDiskName(rec.DiskPrefix, i),
				Major:        uint32(w[base]),
				Minor:        uint32(w[base] >> 32),
				Sectors:      w[base+1],
				HwSectorSize: uint32(w[base+2]),
				Exclusive:    (w[base+2]>>32)&1 != 0,
			}
		}
	}
	return rec
}

func openSlabFile(path string, flags int) (*os.File, error) {
	fd, err := unix.Open(path, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}

func validSlabHeader(mem []byte) bool {
	return len(mem) >= slabHeaderSize &&
		loadWord(mem, hdrMagic*8) == slabMagic &&
		loadWord(mem, hdrVersion*8) == slabVersion &&
		loadWord(mem, hdrSlot*8) == slabSlotSize
}

func slabFileSize(capacity int) int64 {
	return int64(slabHeaderSize) + int64(capacity)*slabSlotSize
}

// SlabWriter is the single-writer side of state.slab (used by the NRI plugin).
type SlabWriter struct {
	mu       sync.Mutex
	path     string
	f        *os.File
	mem      []byte
	capacity int
	index    map[uint64]uint32   // key -> slot
	pods     map[string][]uint32 // pod UID -> slots (DeletePod in O(containers of the pod))
	slotPod  []string            // per-slot pod UID mirror
	freeIdx  [][]uint32          // recycled pods slices (allocation-free churn)
	free     []uint32            // free slot stack (lowest index on top)
	gens     []uint32            // per-slot generation mirror
}

// slabPodKey truncates podUID exactly like the slot encoding does.
func slabPodKey(podUID string) string {
	if len(podUID) > podUIDMax {
		return podUID[:podUIDMax]
	}
	return podUID
}

func (w *SlabWriter) indexPodLocked(slot uint32, podUID string) {
	if w.slotPod[slot] == podUID {
		return
	}
	w.unindexPodLocked(slot)
	w.slotPod[slot] = podUID
	if podUID == "" {
		return
	}
	slots, ok := w.pods[podUID]
	if !ok && len(w.freeIdx) > 0 {
		slots = w.freeIdx[len(w.freeIdx)-1]
		w.freeIdx = w.freeIdx[:len(w.freeIdx)-1]
	}
	w.pods[podUID] = append(slots, slot)
}

// maxFreePodIdx bounds the recycled pod-index slices kept for reuse.
const maxFreePodIdx = 256

func (w *SlabWriter) unindexPodLocked(slot uint32) {
	old := w.slotPod[slot]
	if old == "" {
		return
	}
	w.slotPod[slot] = ""
	slots := w.pods[old]
	if i := slices.Index(slots, slot); i >= 0 {
		slots = slices.Delete(slots, i, i+1)
	}
	if len(slots) == 0 {
		delete(w.pods, old)
		if len(w.freeIdx) < maxFreePodIdx {
			w.freeIdx = append(w.freeIdx, slots[:0])
		}
	} else {
		w.pods[old] = slots
	}
}

// OpenSlabWriter opens (creating or re-initializing as needed) the slab at path
// and takes an exclusive flock, retrying for up to lockTimeout so an old plugin
// instance can finish during a rolling upgrade.
func OpenSlabWriter(path string, lockTimeout time.Duration) (*SlabWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := openSlabFile(path, unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		return nil, fmt.Errorf("open slab %s: %w", path, err)
	}
	deadline := time.Now().Add(lockTimeout)
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("lock slab %s: %w", path, err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	w := &SlabWriter{path: path, f: f, index: make(map[uint64]uint32)}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if fi.Size() >= slabHeaderSize {
		if err := w.mapFile(int(fi.Size())); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	if w.mem == nil || !validSlabHeader(w.mem) || int64(w.capacityFromHeader()) > (fi.Size()-slabHeaderSize)/slabSlotSize {
		if err := w.reinitialize(); err != nil {
			w.Close()
			return nil, err
		}
	}
	w.capacity = w.capacityFromHeader()
	w.rebuild()
	return w, nil
}

func (w *SlabWriter) capacityFromHeader() int {
	return int(loadWord(w.mem, hdrCap*8))
}

func (w *SlabWriter) mapFile(size int) error {
	if w.mem != nil {
		_ = unix.Munmap(w.mem)
		w.mem = nil
	}
	mem, err := unix.Mmap(int(w.f.Fd()), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap slab %s: %w", w.path, err)
	}
	w.mem = mem
	return nil
}

// reinitialize atomically replaces an invalid or foreign-version slab with a
// fresh file so readers that still map the old inode never fault.
func (w *SlabWriter) reinitialize() error {
	tmp := w.path + ".init"
	_ = os.Remove(tmp)
	nf, err := openSlabFile(tmp, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL)
	if err != nil {
		return fmt.Errorf("create slab %s: %w", tmp, err)
	}
	if err := unix.Flock(int(nf.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = nf.Close()
		return fmt.Errorf("lock slab %s: %w", tmp, err)
	}
	if err := nf.Truncate(slabFileSize(slabInitialSlots)); err != nil {
		_ = nf.Close()
		return err
	}
	old := w.f
	w.f = nf
	if err := w.mapFile(int(slabFileSize(slabInitialSlots))); err != nil {
		_ = nf.Close()
		w.f = old
		return err
	}
	storeWord(w.mem, hdrVersion*8, slabVersion)
	storeWord(w.mem, hdrSlot*8, slabSlotSize)
	storeWord(w.mem, hdrCap*8, slabInitialSlots)
	storeWord(w.mem, hdrMagic*8, slabMagic)
	if err := os.Rename(tmp, w.path); err != nil {
		return fmt.Errorf("commit slab %s: %w", w.path, err)
	}
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (w *SlabWriter) rebuild() {
	w.index = make(map[uint64]uint32)
	w.pods = make(map[string][]uint32)
	w.slotPod = make([]string, w.capacity)
	w.free = w.free[:0]
	w.gens = make([]uint32, w.capacity)
	active := 0
	for s := w.capacity - 1; s >= 0; s-- {
		base := slotOff(uint32(s))
		seq := loadWord(w.mem, base)
		if seq&1 != 0 { // writer crashed mid-update: discard the slot
			storeWord(w.mem, base+wKey*8, 0)
			storeWord(w.mem, base, seq+1)
		}
		w.gens[s] = uint32(loadWord(w.mem, base+wGenMods*8))
		key := loadWord(w.mem, base+wKey*8)
		if _, dup := w.index[key]; key == 0 || dup {
			if key != 0 {
				w.clearSlotLocked(uint32(s))
			}
			w.free = append(w.free, uint32(s))
			continue
		}
		w.index[key] = uint32(s)
		meta := loadWord(w.mem, base+wMeta*8)
		var pod [8]uint64
		for i := range pod {
			pod[i] = loadWord(w.mem, base+(wPod+i)*8)
		}
		w.indexPodLocked(uint32(s), unpackBytes(pod[:], min(metaField(meta, 40), podUIDMax)))
		active++
	}
	storeWord(w.mem, hdrActive*8, uint64(active))
}

func (w *SlabWriter) grow() error {
	newCap := w.capacity * 2
	if newCap > slabMaxSlots {
		return errors.New("state slab is full")
	}
	if err := w.f.Truncate(slabFileSize(newCap)); err != nil {
		return fmt.Errorf("grow slab: %w", err)
	}
	if err := w.mapFile(int(slabFileSize(newCap))); err != nil {
		return err
	}
	for s := newCap - 1; s >= w.capacity; s-- {
		w.free = append(w.free, uint32(s))
	}
	// Keep lowest free slot on top of the stack.
	slices.SortFunc(w.free, func(a, b uint32) int { return int(b) - int(a) })
	w.gens = append(w.gens, make([]uint32, newCap-w.capacity)...)
	w.slotPod = append(w.slotPod, make([]string, newCap-w.capacity)...)
	w.capacity = newCap
	storeWord(w.mem, hdrCap*8, uint64(newCap))
	return nil
}

func (w *SlabWriter) writeSlotLocked(slot uint32, words *slotWords) {
	base := slotOff(slot)
	seq := loadWord(w.mem, base)
	storeWord(w.mem, base, seq|1) // odd: write in progress
	for i := 1; i < wEnd; i++ {
		storeWord(w.mem, base+i*8, words[i])
	}
	storeWord(w.mem, base, (seq|1)+1)
	atomic.AddUint64(wordAt(w.mem, hdrChange*8), 1)
}

func (w *SlabWriter) clearSlotLocked(slot uint32) {
	base := slotOff(slot)
	seq := loadWord(w.mem, base)
	storeWord(w.mem, base, seq|1)
	storeWord(w.mem, base+wKey*8, 0)
	storeWord(w.mem, base, (seq|1)+1)
	atomic.AddUint64(wordAt(w.mem, hdrChange*8), 1)
}

// Upsert registers or updates rec and returns its slot. Existing records keep
// their slot and generation so mounted FUSE node IDs stay valid.
func (w *SlabWriter) Upsert(rec *ContainerRecord) (uint32, error) {
	if rec == nil || !IsValidContainerID(rec.ContainerID) {
		return 0, errors.New("invalid container ID")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	key := containerKeyWord(rec.ContainerID)
	slot, exists := w.index[key]
	if !exists {
		if len(w.free) == 0 {
			if err := w.grow(); err != nil {
				return 0, err
			}
		}
		slot = w.free[len(w.free)-1]
		w.free = w.free[:len(w.free)-1]
		w.gens[slot]++
		if w.gens[slot] == 0 {
			w.gens[slot] = 1
		}
		w.index[key] = slot
		atomic.AddUint64(wordAt(w.mem, hdrActive*8), 1)
	}
	var words slotWords
	encodeRecord(rec, w.gens[slot], &words)
	w.writeSlotLocked(slot, &words)
	w.indexPodLocked(slot, slabPodKey(rec.PodUID))
	return slot, nil
}

// Get returns the record registered for containerID.
func (w *SlabWriter) Get(containerID string) (ContainerRecord, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	slot, ok := w.index[containerKeyWord(containerID)]
	if !ok {
		return ContainerRecord{}, false
	}
	var words slotWords
	if _, ok := readSlotWords(w.mem, slot, &words); !ok {
		return ContainerRecord{}, false
	}
	return decodeRecord(&words), true
}

func (w *SlabWriter) deleteSlotLocked(key uint64, slot uint32) {
	w.clearSlotLocked(slot)
	w.unindexPodLocked(slot)
	delete(w.index, key)
	w.free = append(w.free, slot)
	atomic.AddUint64(wordAt(w.mem, hdrActive*8), ^uint64(0))
}

// Delete unregisters containerID, reporting whether it was registered.
func (w *SlabWriter) Delete(containerID string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	key := containerKeyWord(containerID)
	slot, ok := w.index[key]
	if !ok {
		return false
	}
	w.deleteSlotLocked(key, slot)
	return true
}

// DeletePod unregisters every container of podUID and returns the count.
func (w *SlabWriter) DeletePod(podUID string) int {
	if podUID == "" {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	key := slabPodKey(podUID)
	n := 0
	// Delete from the tail; each delete unindexes the slot, shrinking the slice.
	for slots := w.pods[key]; len(slots) > 0; slots = w.pods[key] {
		slot := slots[len(slots)-1]
		w.deleteSlotLocked(loadWord(w.mem, slotOff(slot)+wKey*8), slot)
		if w.slotPod[slot] != "" { // defensive: never loop forever
			w.unindexPodLocked(slot)
		}
		n++
	}
	return n
}

// Retain deletes every record for which keep returns false.
func (w *SlabWriter) Retain(keep func(rec *ContainerRecord) bool) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	removed := 0
	var words slotWords
	for key, slot := range w.index {
		if _, ok := readSlotWords(w.mem, slot, &words); !ok {
			continue
		}
		rec := decodeRecord(&words)
		if !keep(&rec) {
			w.deleteSlotLocked(key, slot)
			removed++
		}
	}
	return removed
}

// Len returns the number of registered containers.
func (w *SlabWriter) Len() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.index)
}

// Close unmaps the slab and releases the writer lock.
func (w *SlabWriter) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.mem != nil {
		_ = unix.Munmap(w.mem)
		w.mem = nil
	}
	if w.f != nil {
		_ = w.f.Close()
		w.f = nil
	}
}

// SlotRecord is an immutable decoded snapshot of one slab slot.
type SlotRecord struct {
	Slot uint32
	Key  uint64
	Gen  uint32
	Seq  uint64
	Rec  ContainerRecord
}

// SlabReader is the lock-free reader side of state.slab (used by FUSE).
type SlabReader struct {
	path string

	mu       sync.RWMutex // guards f/mem/ino; write-locked only to (re)map
	f        *os.File
	mem      []byte
	mapCap   int
	ino      uint64
	nextOpen atomic.Int64 // unix nanos before which (re)open checks are skipped

	idxMu      sync.Mutex
	keyIdx     map[uint64]uint32
	podIdx     map[string]uint32
	idxCounter uint64
	idxMapGen  uint64
	idxValid   bool
	mapGen     atomic.Uint64 // bumped on every (re)map; invalidates the index

	recMu    sync.RWMutex
	recCache map[uint32]*SlotRecord
}

// NewSlabReader returns a reader for path; the file is opened lazily.
func NewSlabReader(path string) *SlabReader {
	return &SlabReader{path: path, recCache: make(map[uint32]*SlotRecord)}
}

const slabRecheckInterval = time.Second

// refresh (re)maps the slab when it appears, is replaced, or grows.
func (r *SlabReader) refresh() {
	if r.path == "" {
		return
	}
	now := time.Now().UnixNano()
	r.mu.RLock()
	mem := r.mem
	needRemap := mem != nil && (!validSlabHeader(mem) || int(loadWord(mem, hdrCap*8)) > r.mapCap)
	r.mu.RUnlock()
	if mem != nil && !needRemap && now < r.nextOpen.Load() {
		return
	}
	if mem != nil {
		r.nextOpen.Store(now + int64(slabRecheckInterval))
	}

	var st unix.Stat_t
	statErr := unix.Stat(r.path, &st)
	r.mu.Lock()
	defer r.mu.Unlock()
	if statErr != nil {
		return
	}
	if r.mem != nil && st.Ino == r.ino && int(loadWord(r.mem, hdrCap*8)) <= r.mapCap {
		return
	}
	f, err := openSlabFile(r.path, unix.O_RDONLY)
	if err != nil {
		return
	}
	var fst unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &fst); err != nil || fst.Size < slabHeaderSize {
		_ = f.Close()
		return
	}
	nm, err := unix.Mmap(int(f.Fd()), 0, int(fst.Size), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		_ = f.Close()
		return
	}
	if !validSlabHeader(nm) {
		_ = unix.Munmap(nm)
		_ = f.Close()
		return
	}
	capacity := min(int(loadWord(nm, hdrCap*8)), int((fst.Size-slabHeaderSize)/slabSlotSize))
	if r.mem != nil {
		_ = unix.Munmap(r.mem)
	}
	if r.f != nil {
		_ = r.f.Close()
	}
	r.f, r.mem, r.mapCap, r.ino = f, nm, capacity, uint64(fst.Ino)
	r.nextOpen.Store(now + int64(slabRecheckInterval))
	r.mapGen.Add(1)
	r.recMu.Lock()
	clear(r.recCache)
	r.recMu.Unlock()
}

// Record returns the decoded snapshot for slot, reusing the cached decode
// while the slot's seqlock counter is unchanged (zero allocations).
func (r *SlabReader) Record(slot uint32) (*SlotRecord, bool) {
	r.refresh()
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.mem == nil || int(slot) >= r.mapCap {
		return nil, false
	}
	curSeq := loadWord(r.mem, slotOff(slot))
	r.recMu.RLock()
	cached := r.recCache[slot]
	r.recMu.RUnlock()
	if cached != nil && cached.Seq == curSeq {
		if cached.Key == 0 {
			return nil, false
		}
		return cached, true
	}
	var words slotWords
	seq, ok := readSlotWords(r.mem, slot, &words)
	if !ok {
		return nil, false
	}
	sr := &SlotRecord{Slot: slot, Key: words[wKey], Gen: uint32(words[wGenMods]), Seq: seq}
	if sr.Key != 0 {
		sr.Rec = decodeRecord(&words)
	}
	r.recMu.Lock()
	if len(r.recCache) >= max(r.mapCap, 1024) {
		clear(r.recCache)
	}
	r.recCache[slot] = sr
	r.recMu.Unlock()
	if sr.Key == 0 {
		return nil, false
	}
	return sr, true
}

// rebuildIndex rescans every slot when the slab changed since the last scan.
// Lock order: r.mu is never held while acquiring idxMu (refresh holds r.mu
// and only touches atomics), so the scan runs without idxMu held.
func (r *SlabReader) rebuildIndex() bool {
	r.mu.RLock()
	if r.mem == nil {
		r.mu.RUnlock()
		return false
	}
	counter := loadWord(r.mem, hdrChange*8)
	gen := r.mapGen.Load()
	r.mu.RUnlock()

	r.idxMu.Lock()
	current := r.idxValid && counter == r.idxCounter && gen == r.idxMapGen
	hint := len(r.keyIdx)
	r.idxMu.Unlock()
	if current {
		return false
	}

	keyIdx := make(map[uint64]uint32, hint)
	podIdx := make(map[string]uint32, hint)
	var words slotWords
	r.mu.RLock()
	if r.mem == nil {
		r.mu.RUnlock()
		return false
	}
	gen = r.mapGen.Load()
	counter = loadWord(r.mem, hdrChange*8)
	for s := 0; s < r.mapCap; s++ {
		if loadWord(r.mem, slotOff(uint32(s))+wKey*8) == 0 {
			continue
		}
		if _, ok := readSlotWords(r.mem, uint32(s), &words); !ok || words[wKey] == 0 {
			continue
		}
		keyIdx[words[wKey]] = uint32(s)
		pod := unpackBytes(words[wPod:wPod+8], min(metaField(words[wMeta], 40), podUIDMax))
		if _, seen := podIdx[pod]; pod != "" && !seen {
			podIdx[pod] = uint32(s)
		}
	}
	r.mu.RUnlock()

	r.idxMu.Lock()
	if !r.idxValid || gen > r.idxMapGen || (gen == r.idxMapGen && counter >= r.idxCounter) {
		r.keyIdx, r.podIdx, r.idxCounter, r.idxMapGen, r.idxValid = keyIdx, podIdx, counter, gen, true
	}
	r.idxMu.Unlock()
	return true
}

func (r *SlabReader) indexLookup(key uint64, pod string) (uint32, bool) {
	r.idxMu.Lock()
	defer r.idxMu.Unlock()
	if !r.idxValid {
		return 0, false
	}
	if pod != "" {
		s, ok := r.podIdx[pod]
		return s, ok
	}
	s, ok := r.keyIdx[key]
	return s, ok
}

func (r *SlabReader) lookup(key uint64, pod string, match func(*SlotRecord) bool) (*SlotRecord, bool) {
	r.refresh()
	for attempt := 0; attempt < 2; attempt++ {
		if slot, ok := r.indexLookup(key, pod); ok {
			if sr, ok := r.Record(slot); ok && match(sr) {
				return sr, true
			}
		}
		if !r.rebuildIndex() {
			// Index is current (or no slab is mapped): the miss is genuine.
			return nil, false
		}
	}
	return nil, false
}

// LookupContainer finds the record registered for containerID.
func (r *SlabReader) LookupContainer(containerID string) (*SlotRecord, bool) {
	if containerID == "" {
		return nil, false
	}
	key := containerKeyWord(containerID)
	return r.lookup(key, "", func(sr *SlotRecord) bool {
		return sr.Key == key && sr.Rec.ContainerID == containerID
	})
}

// LookupPod finds any record registered for podUID (pod-scope fallback for
// sibling or nested containers without their own registration).
func (r *SlabReader) LookupPod(podUID string) (*SlotRecord, bool) {
	if podUID == "" {
		return nil, false
	}
	return r.lookup(0, podUID, func(sr *SlotRecord) bool { return sr.Rec.PodUID == podUID })
}

// LookupKey finds the record whose container key word equals key.
func (r *SlabReader) LookupKey(key uint64) (*SlotRecord, bool) {
	if key == 0 {
		return nil, false
	}
	return r.lookup(key, "", func(sr *SlotRecord) bool { return sr.Key == key })
}

// Count returns the number of registered containers.
func (r *SlabReader) Count() int {
	r.refresh()
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.mem == nil {
		return 0
	}
	return int(loadWord(r.mem, hdrActive*8))
}

// Capacity returns the mapped slot capacity.
func (r *SlabReader) Capacity() int {
	r.refresh()
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.mapCap
}

// Close unmaps the slab.
func (r *SlabReader) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mem != nil {
		_ = unix.Munmap(r.mem)
		r.mem = nil
	}
	if r.f != nil {
		_ = r.f.Close()
		r.f = nil
	}
	r.mapCap = 0
}
