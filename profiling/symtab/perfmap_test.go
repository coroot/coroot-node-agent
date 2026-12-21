package symtab

import (
	"bufio"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type perfMapStep struct {
	write    string // truncate the file in place and write
	append   string
	recreate string // replace the file with a new one (new inode)
	remove   bool

	expected map[uint64]string // pc -> symbol name, "" means unresolved
}

func TestPerfMapRefresh(t *testing.T) {
	tests := []struct {
		name  string
		steps []perfMapStep
	}{
		{
			name: "missing file",
			steps: []perfMapStep{
				{expected: map[uint64]string{0x10: ""}},
			},
		},
		{
			name: "append",
			steps: []perfMapStep{
				{write: "10 10 a\n", expected: map[uint64]string{0x10: "a", 0x30: ""}},
				{append: "30 10 b\n", expected: map[uint64]string{0x10: "a", 0x30: "b"}},
			},
		},
		{
			name: "append with overlap, later wins",
			steps: []perfMapStep{
				{write: "10 20 a\n50 10 b\n", expected: map[uint64]string{0x10: "a", 0x28: "a", 0x50: "b"}},
				{append: "20 10 c\n", expected: map[uint64]string{0x10: "", 0x20: "c", 0x28: "c", 0x50: "b"}},
				{append: "10 20 d\n", expected: map[uint64]string{0x10: "d", 0x20: "d", 0x50: "b"}},
			},
		},
		{
			name: "partial trailing line",
			steps: []perfMapStep{
				{write: "10 10 a\n30 1", expected: map[uint64]string{0x10: "a", 0x30: ""}},
				{append: "0 b", expected: map[uint64]string{0x10: "a", 0x30: ""}},
				{append: "\n", expected: map[uint64]string{0x10: "a", 0x30: "b"}},
			},
		},
		{
			name: "unchanged",
			steps: []perfMapStep{
				{write: "10 10 a\n", expected: map[uint64]string{0x10: "a"}},
				{expected: map[uint64]string{0x10: "a"}},
			},
		},
		{
			name: "truncated",
			steps: []perfMapStep{
				{write: "10 10 a\n30 10 b\n", expected: map[uint64]string{0x10: "a", 0x30: "b"}},
				{write: "50 10 c\n", expected: map[uint64]string{0x10: "", 0x30: "", 0x50: "c"}},
			},
		},
		{
			name: "recreated with a larger file",
			steps: []perfMapStep{
				{write: "10 10 a\n", expected: map[uint64]string{0x10: "a"}},
				{recreate: "30 10 b\n50 10 c\n", expected: map[uint64]string{0x10: "", 0x30: "b", 0x50: "c"}},
			},
		},
		{
			name: "removed",
			steps: []perfMapStep{
				{write: "10 10 a\n", expected: map[uint64]string{0x10: "a"}},
				{remove: true, expected: map[uint64]string{0x10: ""}},
				{write: "30 10 b\n", expected: map[uint64]string{0x10: "", 0x30: "b"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "perf-1.map")
			pm := newPerfMap(path)
			for i, step := range tt.steps {
				applyPerfMapStep(t, path, step)
				require.NoError(t, pm.Refresh())
				for pc, name := range step.expected {
					require.Equal(t, name, pm.Resolve(pc).Name, "step %d, pc 0x%x", i, pc)
				}
			}
		})
	}
}

func TestPerfMapRefreshInvalidLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "perf-1.map")
	require.NoError(t, os.WriteFile(path, []byte("10 10 a\nfoo\n"), 0644))
	pm := newPerfMap(path)
	require.Error(t, pm.Refresh())
	require.Equal(t, "", pm.Resolve(0x10).Name)
}

// Refreshing after every append must give the same table as parsing the whole file at once.
func TestPerfMapRefreshMatchesFullParse(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	dir := t.TempDir()
	path := filepath.Join(dir, "perf-1.map")
	pm := newPerfMap(path)
	var content strings.Builder
	for i := 0; i < 3000; i++ {
		content.WriteString(fmt.Sprintf("%x %x sym%d\n", rnd.Intn(0x10000), 1+rnd.Intn(0x100), i))
	}
	data := content.String()
	for written := 0; written < len(data); {
		n := min(len(data)-written, 1+rnd.Intn(2000))
		applyPerfMapStep(t, path, perfMapStep{append: data[written : written+n]})
		written += n
		require.NoError(t, pm.Refresh())

		fullPath := filepath.Join(dir, "perf-2.map")
		require.NoError(t, os.WriteFile(fullPath, []byte(data[:written]), 0644))
		full := newPerfMap(fullPath)
		require.NoError(t, full.Refresh())
		require.Equal(t, full.symbols, pm.symbols, "after %d bytes", written)
	}
}

func applyPerfMapStep(t *testing.T, path string, step perfMapStep) {
	switch {
	case step.write != "":
		require.NoError(t, os.WriteFile(path, []byte(step.write), 0644))
	case step.append != "":
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		require.NoError(t, err)
		_, err = f.WriteString(step.append)
		require.NoError(t, err)
		require.NoError(t, f.Close())
	case step.recreate != "":
		tmp := path + ".tmp"
		require.NoError(t, os.WriteFile(tmp, []byte(step.recreate), 0644))
		require.NoError(t, os.Rename(tmp, path))
	case step.remove:
		require.NoError(t, os.Remove(path))
	}
}

func BenchmarkPerfMapRefresh(b *testing.B) {
	path := filepath.Join(b.TempDir(), "perf-1.map")
	writePerfMapLines := func(flag int, from, count int) {
		f, err := os.OpenFile(path, flag|os.O_CREATE|os.O_WRONLY, 0644)
		require.NoError(b, err)
		w := bufio.NewWriter(f)
		for i := from; i < from+count; i++ {
			_, _ = fmt.Fprintf(w, "0x%x %x [OptimizedTier1] Example.Service%d.Handlers.RequestHandler`1[System.__Canon]::Handle%d(System.String,int32)[Optimized]\n", 0x7f0000000000+i*0x200, 0x100+i%0x100, i%100, i)
		}
		require.NoError(b, w.Flush())
		require.NoError(b, f.Close())
	}
	const lines = 14000 // ~1.5 MB
	writePerfMapLines(os.O_TRUNC, 0, lines)

	b.Run("full", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			require.NoError(b, newPerfMap(path).Refresh())
		}
	})
	b.Run("unchanged", func(b *testing.B) {
		pm := newPerfMap(path)
		require.NoError(b, pm.Refresh())
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			require.NoError(b, pm.Refresh())
		}
	})
	b.Run("append 10 lines", func(b *testing.B) {
		var pm *PerfMap
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			if i%100 == 0 { // keep the map close to its initial size
				writePerfMapLines(os.O_TRUNC, 0, lines)
				pm = newPerfMap(path)
				require.NoError(b, pm.Refresh())
			}
			writePerfMapLines(os.O_APPEND, lines+i%100*10, 10)
			b.StartTimer()
			require.NoError(b, pm.Refresh())
		}
	})
}
