//go:build linux

package logs

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-systemd/v22/sdjournal"
	"github.com/coroot/logparser"
	"k8s.io/klog/v2"
)

const (
	journaldPollTimeout = 100 * time.Millisecond
)

type JournaldReader struct {
	journal     *sdjournal.Journal
	subscribers map[string]chan<- logparser.LogEntry
	node        nodeLogs
	until       chan time.Time
	lock        sync.Mutex
}

func NewJournaldReader(journalPaths ...string) (*JournaldReader, error) {
	r := &JournaldReader{
		until:       make(chan time.Time),
		subscribers: map[string]chan<- logparser.LogEntry{},
		node:        nodeLogs{pipelines: map[string]*nodeLogPipeline{}},
	}
	var err error
	for _, journalPath := range journalPaths {
		if r.journal, err = sdjournal.NewJournalFromDir(journalPath); err != nil {
			klog.Errorf("failed to get journal at %s: %s", journalPath, err)
			continue
		}
		usage, err := r.journal.GetUsage()
		if err != nil {
			klog.Errorf("failed to read journal disk space usage at %s: %s", journalPath, err)
			continue
		}
		if usage == 0 {
			klog.Errorf("journal at %s is empty", journalPath)
			r.journal = nil
			continue
		}
		if err = r.journal.SeekRealtimeUsec(uint64(time.Now().Add(time.Millisecond).UnixNano() / 1000)); err != nil {
			return nil, err
		}
		//klog.Infof("systemd journal found in %s", journalPath)
		break
	}
	if r.journal == nil {
		return nil, fmt.Errorf("systemd journal not found in %s", strings.Join(journalPaths, ","))
	}
	go r.follow()
	return r, nil
}

func (r *JournaldReader) follow() {
	for {
		c, err := r.journal.Next()
		if err != nil {
			klog.Errorln("failed to read journal:", err)
			return
		}
		if c <= 0 {
			t := time.Now()
			ret := r.journal.Wait(journaldPollTimeout)
			if ret <= 0 && time.Since(t) < journaldPollTimeout { // inotify can't work due to system limits
				time.Sleep(journaldPollTimeout)
			}
			continue
		}
		e, err := r.journal.GetEntry()
		if err != nil {
			klog.Errorf("failed to read entry from journal")
			return
		}
		msg := e.Fields[sdjournal.SD_JOURNAL_FIELD_MESSAGE]
		if msg == "" {
			continue
		}
		le := logparser.LogEntry{
			Timestamp: time.UnixMicro(int64(e.RealtimeTimestamp)),
			Content:   msg,
			Level:     entryLevel(e.Fields),
		}
		if source := nodeLogSource(e.Fields); source != "" {
			r.node.send(source, le)
		}
		r.lock.Lock()
		ch, ok := r.subscribers[e.Fields[sdjournal.SD_JOURNAL_FIELD_SYSTEMD_UNIT]]
		r.lock.Unlock()
		if !ok {
			continue
		}
		ch <- le
	}
}

func entryLevel(fields map[string]string) logparser.Level {
	priority := fields[sdjournal.SD_JOURNAL_FIELD_PRIORITY]
	if fields[sdjournal.SD_JOURNAL_FIELD_TRANSPORT] == "stdout" && priority == "6" {
		return logparser.LevelUnknown
	}
	return logparser.LevelByPriority(priority)
}

func (r *JournaldReader) Subscribe(unit string, ch chan<- logparser.LogEntry) error {
	r.lock.Lock()
	defer r.lock.Unlock()
	if _, ok := r.subscribers[unit]; ok {
		return fmt.Errorf(`duplicate subscriber for unit %s`, unit)
	}
	r.subscribers[unit] = ch
	return nil
}

func (r *JournaldReader) Unsubscribe(unit string) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if _, ok := r.subscribers[unit]; !ok {
		klog.Warning("unknown subscriber for unit", unit)
		return
	}
	delete(r.subscribers, unit)
}

func (r *JournaldReader) NodeLogCounters() map[string][]logparser.LogCounter {
	return r.node.counters()
}

func (r *JournaldReader) Close() {
	_ = r.journal.Close()
}
