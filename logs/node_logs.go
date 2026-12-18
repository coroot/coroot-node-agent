//go:build linux

package logs

import (
	"sync"

	"github.com/coreos/go-systemd/v22/sdjournal"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/coroot/logparser"
)

const kernelLogSource = "kernel"

var nodeLogUnits = map[string]string{
	"kubelet.service":     "kubelet",
	"containerd.service":  "containerd",
	"crio.service":        "crio",
	"docker.service":      "docker",
	"k3s.service":         "k3s",
	"k3s-agent.service":   "k3s",
	"rke2-server.service": "rke2",
	"rke2-agent.service":  "rke2",
}

func nodeLogSource(fields map[string]string) string {
	if fields[sdjournal.SD_JOURNAL_FIELD_TRANSPORT] == "kernel" {
		return kernelLogSource
	}
	return nodeLogUnits[fields[sdjournal.SD_JOURNAL_FIELD_SYSTEMD_UNIT]]
}

type nodeLogPipeline struct {
	ch     chan logparser.LogEntry
	parser *logparser.Parser
}

type nodeLogs struct {
	pipelines map[string]*nodeLogPipeline
	lock      sync.Mutex
}

func (n *nodeLogs) send(source string, e logparser.LogEntry) {
	n.lock.Lock()
	p := n.pipelines[source]
	if p == nil {
		var onMsg logparser.OnMsgCallbackF
		if source == kernelLogSource && exporter != nil {
			onMsg = otelLogEmitter("/kernel", "journald", resourceAttrs)
		}
		ch := make(chan logparser.LogEntry)
		p = &nodeLogPipeline{
			ch:     ch,
			parser: logparser.NewParser(ch, nil, onMsg, MultilineCollectorTimeout, *flags.LogPatternsPerContainer, !*flags.DisableJsonLogParsing, PatternExtractionRateLimiter()),
		}
		n.pipelines[source] = p
	}
	n.lock.Unlock()
	p.ch <- e
}

func (n *nodeLogs) counters() map[string][]logparser.LogCounter {
	n.lock.Lock()
	defer n.lock.Unlock()
	res := make(map[string][]logparser.LogCounter, len(n.pipelines))
	for source, p := range n.pipelines {
		res[source] = p.parser.GetCounters()
	}
	return res
}
