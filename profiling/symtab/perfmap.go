package symtab

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
)

// PerfMap holds the symbols of a /tmp/perf-<pid>.map file written by a JIT runtime (Node.js, .NET).
// Runtimes only append to this file, so Refresh parses just the lines added since the previous call.
type PerfMap struct {
	path    string
	stat    Stat
	offset  int64    // size of the complete lines parsed so far
	all     []Symbol // every parsed line, sorted by start and generation
	symbols []Symbol // all without overlaps
}

func NewPerfMap(pid int) *PerfMap {
	return newPerfMap(fmt.Sprintf("/proc/%d/root/tmp/perf-%d.map", pid, getNsPid(pid)))
}

func newPerfMap(path string) *PerfMap {
	return &PerfMap{path: path}
}

func (pm *PerfMap) Refresh() error {
	fi, err := os.Stat(pm.path)
	if err == nil && statFromFileInfo(fi) == pm.stat && fi.Size() == pm.offset {
		return nil
	}
	if err == nil {
		err = pm.refresh()
	}
	if err != nil {
		pm.reset()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	return err
}

func (pm *PerfMap) refresh() error {
	f, err := os.Open(pm.path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if stat := statFromFileInfo(fi); stat != pm.stat || fi.Size() < pm.offset {
		pm.reset()
		pm.stat = stat
	}
	if fi.Size() == pm.offset {
		return nil
	}
	if _, err = f.Seek(pm.offset, io.SeekStart); err != nil {
		return err
	}
	syms, n, err := parsePerfMap(f, len(pm.all))
	if err != nil {
		return err
	}
	pm.offset += n
	if len(syms) == 0 {
		return nil
	}
	pm.all = mergeSymbols(pm.all, syms)
	pm.symbols = removeOverlaps(append(pm.symbols[:0], pm.all...))
	return nil
}

func (pm *PerfMap) reset() {
	*pm = PerfMap{path: pm.path}
}

func (pm *PerfMap) Resolve(pc uint64) Symbol {
	i, ok := slices.BinarySearchFunc(pm.symbols, -1, func(s Symbol, _ int) int {
		if s.Start <= pc {
			if pc < s.Start+s.size {
				return 0
			}
			return -1
		}
		return 1
	})
	if ok {
		return pm.symbols[i]
	}
	return Symbol{}
}

// parsePerfMap parses complete lines only, as the runtime may still be writing the last one.
// It returns the symbols sorted by start, numbering their generations from the given one,
// and the number of bytes parsed.
func parsePerfMap(reader io.Reader, generation int) ([]Symbol, int64, error) {
	var (
		syms []Symbol
		n    int64
		err  error
	)
	scanner := bufio.NewScanner(reader)
	scanner.Split(scanCompleteLines)
	for ; scanner.Scan(); generation++ {
		line := scanner.Text()
		n += int64(len(line)) + 1
		start, rest, ok := strings.Cut(line, " ")
		size, name, ok2 := strings.Cut(rest, " ")
		if !ok || !ok2 {
			return nil, 0, fmt.Errorf("invalid line (does not contain 3 parts): %s", line)
		}
		s := Symbol{
			Name:       name,
			generation: generation,
		}
		s.Start, err = strconv.ParseUint(strings.TrimPrefix(start, "0x"), 16, 64)
		if err != nil {
			return nil, 0, err
		}
		s.size, err = strconv.ParseUint(strings.TrimPrefix(size, "0x"), 16, 64)
		if err != nil {
			return nil, 0, err
		}
		syms = append(syms, s)
	}
	if err := scanner.Err(); err != nil {
		return nil, 0, err
	}
	slices.SortFunc(syms, compareSymbols)
	return syms, n, nil
}

func scanCompleteLines(data []byte, _ bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	return 0, nil, nil
}

func compareSymbols(a, b Symbol) int {
	return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.generation, b.generation))
}

// mergeSymbols merges two sorted slices in place of dst.
func mergeSymbols(dst, src []Symbol) []Symbol {
	i, j := len(dst)-1, len(src)-1
	dst = slices.Grow(dst, len(src))[:len(dst)+len(src)]
	for k := len(dst) - 1; j >= 0; k-- {
		if i >= 0 && compareSymbols(dst[i], src[j]) > 0 {
			dst[k] = dst[i]
			i--
		} else {
			dst[k] = src[j]
			j--
		}
	}
	return dst
}

// Node.js appends new symbols to the perf map file, and their addresses can overlap earlier ones.
// This function removes overlapping symbols, keeping those that appeared latest.
func removeOverlaps(syms []Symbol) []Symbol {
	if len(syms) == 0 {
		return nil
	}

	// syms[:last+1] are the symbols kept so far, compacted in-place
	last := 0
	for i := 1; i < len(syms); i++ {
		prev := &syms[last]
		curr := &syms[i]

		if prev.Start+prev.size > curr.Start {
			// Overlap detected
			if prev.generation <= curr.generation {
				*prev = *curr
			}
		} else {
			last++
			syms[last] = *curr
		}
	}

	return syms[:last+1]
}

func getNsPid(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return pid
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "NSpid:" {
			if len(fields) == 3 {
				if nsPid, err := strconv.ParseUint(fields[2], 10, 32); err == nil {
					return int(nsPid)
				}
			}
			return pid
		}
	}
	return pid
}
