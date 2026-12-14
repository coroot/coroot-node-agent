package profiling

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/coroot/coroot-node-agent/proc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemRecordCycleSizeFor(t *testing.T) {
	for v, expected := range map[string]uint64{
		"go1.21.8":                   memRecordCycleSizeLegacy,
		"go1.26.11":                  memRecordCycleSizeLegacy,
		"go1.27.4":                   memRecordCycleSizeGo127,
		"go1.27rc1":                  memRecordCycleSizeGo127,
		"go1.30.1 X:nogreenteagc":    memRecordCycleSizeGo127,
		"devel go1.28-0123456789 +x": memRecordCycleSizeGo127,
	} {
		size, err := memRecordCycleSizeFor(v)
		require.NoError(t, err, v)
		assert.Equal(t, expected, size, v)
	}
	_, err := memRecordCycleSizeFor("")
	assert.Error(t, err)
}

// fakeProcMem emulates /proc/<pid>/mem: reads of unmapped addresses fail with EIO,
// a read crossing into an unmapped range returns the mapped prefix and EIO.
type fakeProcMem struct {
	regions []fakeRegion
}

type fakeRegion struct {
	start uint64
	data  []byte
}

func (m *fakeProcMem) region(addr uint64) *fakeRegion {
	for i := range m.regions {
		r := &m.regions[i]
		if addr >= r.start && addr < r.start+uint64(len(r.data)) {
			return r
		}
	}
	return nil
}

func (m *fakeProcMem) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		addr := uint64(off) + uint64(n)
		r := m.region(addr)
		if r == nil {
			return n, syscall.EIO
		}
		n += copy(p[n:], r.data[addr-r.start:])
	}
	return n, nil
}

type fakeBucket struct {
	addr   uint64
	size   uint64
	stk    []uint64
	allocs uint64
	frees  uint64
}

func (m *fakeProcMem) writeBuckets(buckets []fakeBucket, cycleSize uint64) {
	for i, b := range buckets {
		var next uint64
		if i+1 < len(buckets) {
			next = buckets[i+1].addr
		}
		buf := make([]byte, bucketHeaderSize+uint64(len(b.stk))*8+cycleSize)
		binary.LittleEndian.PutUint64(buf[8:], next)
		binary.LittleEndian.PutUint64(buf[16:], memProfileType)
		binary.LittleEndian.PutUint64(buf[32:], b.size)
		binary.LittleEndian.PutUint64(buf[40:], uint64(len(b.stk)))
		off := bucketHeaderSize
		for _, pc := range b.stk {
			binary.LittleEndian.PutUint64(buf[off:], pc)
			off += 8
		}
		binary.LittleEndian.PutUint64(buf[off:], b.allocs)
		binary.LittleEndian.PutUint64(buf[off+8:], b.frees)
		if cycleSize == memRecordCycleSizeLegacy {
			binary.LittleEndian.PutUint64(buf[off+16:], b.allocs*b.size)
			binary.LittleEndian.PutUint64(buf[off+24:], b.frees*b.size)
		}
		r := m.region(b.addr)
		copy(r.data[b.addr-r.start:], buf)
	}
}

func TestReadBucketsWindowNotMapped(t *testing.T) {
	const (
		lowStart  = 0x7f0000100000
		midStart  = 0x7f0000300000
		highStart = 0x7f0000400000
		regionLen = 0x10000
	)
	// The head bucket lies near the start of its mapping, so the 256KB window that starts
	// 128KB below it begins in a hole (EIO). The bucket in the high mapping is preceded by
	// the mid mapping and a hole, so its window starts mapped but ends early (short read).
	buckets := []fakeBucket{
		{addr: midStart + 0x100, size: 16, stk: []uint64{0x401000, 0x402000}, allocs: 10, frees: 4},
		{addr: highStart + 0x40, size: 1024, stk: []uint64{0x403000}, allocs: 3, frees: 1},
		{addr: lowStart + 0x200, size: 64, stk: []uint64{0x401000, 0x404000, 0x405000}, allocs: 7, frees: 7},
		{addr: lowStart + 0x8000, size: 32768, stk: []uint64{0x406000}, allocs: 2, frees: 0},
	}
	for _, cycleSize := range []uint64{memRecordCycleSizeLegacy, memRecordCycleSizeGo127} {
		mem := &fakeProcMem{regions: []fakeRegion{
			{start: lowStart, data: make([]byte, regionLen)},
			{start: midStart, data: make([]byte, regionLen)},
			{start: highStart, data: make([]byte, regionLen)},
		}}
		mem.writeBuckets(buckets, cycleSize)

		r := newMemReader()
		r.reset(mem)
		got, err := readBuckets(r, buckets[0].addr, cycleSize)
		require.NoError(t, err)
		require.Len(t, got, len(buckets))
		for i, b := range buckets {
			assert.Equal(t, b.addr, got[i].addr)
			assert.Equal(t, b.stk, got[i].stk)
			assert.Equal(t, memRecordCycle{Allocs: b.allocs, Frees: b.frees, AllocBytes: b.allocs * b.size, FreeBytes: b.frees * b.size}, got[i].active, "cycle size %d, bucket %d", cycleSize, i)
		}
	}
}

func TestReadBucketsUnreadable(t *testing.T) {
	const start = 0x7f0000100000
	mem := &fakeProcMem{regions: []fakeRegion{{start: start, data: make([]byte, 0x10000)}}}
	mem.writeBuckets([]fakeBucket{
		{addr: start + 0x100, size: 16, stk: []uint64{0x401000}, allocs: 1},
		{addr: start + 0x200, size: 16, stk: []uint64{0x402000}, allocs: 1},
	}, memRecordCycleSizeLegacy)
	// Point the last bucket to an unmapped address: a partial list must not be returned.
	binary.LittleEndian.PutUint64(mem.regions[0].data[0x200+8:], 0x7f0000900000)

	r := newMemReader()
	r.reset(mem)
	got, err := readBuckets(r, start+0x100, memRecordCycleSizeLegacy)
	assert.Error(t, err)
	assert.Nil(t, got)
}

func profileTotals(profiles []goHeapProfile) map[string]int64 {
	res := map[string]int64{}
	for _, p := range profiles {
		for _, s := range p.Prof.Sample {
			res[p.Type] += s.Value[0]
		}
	}
	return res
}

func profileDuration(profiles []goHeapProfile, typ string) time.Duration {
	for _, p := range profiles {
		if p.Type == typ {
			return time.Duration(p.Prof.DurationNanos)
		}
	}
	return 0
}

// A failed collection must keep the previous state, and the next successful one must report
// the alloc deltas accumulated since the last successful collection over that whole period.
func TestCollectHeapProfileAfterFailedCollection(t *testing.T) {
	const (
		start    = 0x7f0000100000
		mbuckets = 0x500000
		interval = time.Minute
	)
	mem := &fakeProcMem{regions: []fakeRegion{
		{start: mbuckets, data: make([]byte, 0x1000)},
		{start: start, data: make([]byte, 0x10000)},
	}}
	binary.LittleEndian.PutUint64(mem.regions[0].data, start+0x100)
	target := goHeapTarget{mbucketsAddr: mbuckets, memRecordCycleSize: memRecordCycleSizeLegacy}
	buckets := []fakeBucket{
		{addr: start + 0x100, size: 64, stk: []uint64{0x401000}, allocs: 1000, frees: 900},
		{addr: start + 0x200, size: 1024, stk: []uint64{0x402000}, allocs: 50, frees: 10},
	}
	t0 := time.Unix(1_800_000_000, 0)
	r := newMemReader()

	mem.writeBuckets(buckets, target.memRecordCycleSize)
	profiles, prev, err := collectHeapProfileFrom(mem, target, t0, interval, nil, goHeapPrevState{}, r)
	require.NoError(t, err)
	assert.Equal(t, map[string]int64{
		profileTypeInuseObjects: 100 + 40,
		profileTypeInuseSpace:   100*64 + 40*1024,
	}, profileTotals(profiles), "the first collection has no alloc deltas")

	// The second bucket becomes unreadable: the collection fails and prev is kept.
	buckets[0].allocs, buckets[1].allocs = 1100, 70
	mem.writeBuckets(buckets, target.memRecordCycleSize)
	binary.LittleEndian.PutUint64(mem.regions[1].data[0x100+8:], 0x7f0000900000)
	_, prevAfterError, err := collectHeapProfileFrom(mem, target, t0.Add(interval), interval, nil, prev, r)
	require.Error(t, err)
	assert.Equal(t, prev, prevAfterError)

	buckets[0].allocs, buckets[1].allocs = 1200, 90
	mem.writeBuckets(buckets, target.memRecordCycleSize)
	t2 := t0.Add(2 * interval)
	profiles, prev, err = collectHeapProfileFrom(mem, target, t2, interval, nil, prevAfterError, r)
	require.NoError(t, err)
	assert.Equal(t, map[string]int64{
		profileTypeAllocObjects: 200 + 40,
		profileTypeAllocSpace:   200*64 + 40*1024,
		profileTypeInuseObjects: 300 + 80,
		profileTypeInuseSpace:   300*64 + 80*1024,
	}, profileTotals(profiles))
	assert.Equal(t, 2*interval, profileDuration(profiles, profileTypeAllocObjects))
	assert.Equal(t, 2*interval, profileDuration(profiles, profileTypeAllocSpace))
	assert.Equal(t, t2, prev.collectedAt)

	profiles, _, err = collectHeapProfileFrom(mem, target, t2.Add(interval), interval, nil, prev, r)
	require.NoError(t, err)
	assert.Equal(t, interval, profileDuration(profiles, profileTypeAllocObjects))
	_, ok := profileTotals(profiles)[profileTypeAllocObjects]
	assert.False(t, ok, "no allocations since the previous collection")
}

// heapTotals is printed by heapTestProgram and computed from the buckets read by the agent.
type heapTotals struct {
	Records    int64
	Allocs     int64
	Frees      int64
	AllocBytes int64
	FreeBytes  int64
}

// heapTestProgram allocates, publishes its memory profile with GC, stops GC so that the
// active profile cycle no longer changes, prints runtime.MemProfile totals and waits.
const heapTestProgram = `package main

import (
	"encoding/json"
	"os"
	"runtime"
	"runtime/debug"
)

var sink [][]byte

//go:noinline
func small(n int) {
	for range n {
		sink = append(sink, make([]byte, 48))
	}
}

//go:noinline
func large(n int) {
	for range n {
		sink = append(sink, make([]byte, 40000))
	}
}

func main() {
	runtime.MemProfileRate = 1
	small(20000)
	large(200)
	sink = sink[:len(sink)/2]
	runtime.GC()
	runtime.GC()
	debug.SetGCPercent(-1)
	var records []runtime.MemProfileRecord
	n, _ := runtime.MemProfile(nil, true)
	for {
		records = make([]runtime.MemProfileRecord, n+100)
		var ok bool
		if n, ok = runtime.MemProfile(records, true); ok {
			records = records[:n]
			break
		}
	}
	var t struct{ Records, Allocs, Frees, AllocBytes, FreeBytes int64 }
	for _, r := range records {
		if r.AllocObjects == 0 && r.AllocBytes == 0 {
			continue
		}
		t.Records++
		t.Allocs += r.AllocObjects
		t.Frees += r.FreeObjects
		t.AllocBytes += r.AllocBytes
		t.FreeBytes += r.FreeBytes
	}
	_ = json.NewEncoder(os.Stdout).Encode(t)
	_, _ = os.Stdin.Read(make([]byte, 1))
}
`

// TestReadBucketsChildProcess reads the memory profile of a Go process built with the same
// toolchain as the test, the way the agent does it, and compares it with runtime.MemProfile
// of that process. It checks the bucket and memRecordCycle layout of that Go version.
func TestReadBucketsChildProcess(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	bin := filepath.Join(dir, "heapapp")
	require.NoError(t, os.WriteFile(src, []byte(heapTestProgram), 0o644))
	build := exec.Command("go", "build", "-o", bin, src)
	build.Dir = dir
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))

	cmd := exec.Command(bin)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	var expected heapTotals
	require.NoError(t, json.NewDecoder(bufio.NewReader(stdout)).Decode(&expected))
	require.Greater(t, expected.Records, int64(0))

	pid := uint32(cmd.Process.Pid)
	target, err := findGoHeapTarget(pid, "enabled")
	require.NoError(t, err)

	mem, err := os.Open(proc.Path(pid, "mem"))
	require.NoError(t, err)
	defer mem.Close()
	head, err := readUint64(mem, target.mbucketsAddr)
	require.NoError(t, err)
	r := newMemReader()
	r.reset(mem)
	buckets, err := readBuckets(r, head, target.memRecordCycleSize)
	require.NoError(t, err)

	var actual heapTotals
	for _, b := range buckets {
		actual.Records++
		actual.Allocs += int64(b.active.Allocs)
		actual.Frees += int64(b.active.Frees)
		actual.AllocBytes += int64(b.active.AllocBytes)
		actual.FreeBytes += int64(b.active.FreeBytes)
	}
	assert.Equal(t, expected, actual)
}
