package containers

import (
	"testing"
	"time"

	"github.com/coroot/coroot-node-agent/common"
	"github.com/coroot/coroot-node-agent/ebpftracer/l7"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"inet.af/netaddr"
)

func collectL7(t *testing.T, s L7Stats) map[string]map[string]float64 { // metric name -> tls -> value
	ch := make(chan prometheus.Metric, 100)
	s.collect(ch)
	close(ch)
	res := map[string]map[string]float64{}
	for m := range ch {
		pb := &dto.Metric{}
		require.NoError(t, m.Write(pb))
		name := m.Desc().String()
		tls := ""
		for _, l := range pb.GetLabel() {
			if l.GetName() == "tls" {
				tls = l.GetValue()
			}
		}
		var v float64
		switch {
		case pb.Counter != nil:
			name = "requests"
			v = pb.Counter.GetValue()
		case pb.Histogram != nil:
			name = "latency"
			v = float64(pb.Histogram.GetSampleCount())
		default:
			t.Fatalf("unexpected metric: %s", name)
		}
		if res[name] == nil {
			res[name] = map[string]float64{}
		}
		res[name][tls] += v
	}
	return res
}

func TestL7StatsTLSLabel(t *testing.T) {
	dst := common.NewDestinationKey(netaddr.MustParseIPPort("10.0.0.1:5432"), netaddr.MustParseIPPort("10.0.0.2:5432"), nil)
	s := L7Stats{}

	s.get(l7.ProtocolPostgres, dst, false).observe("ok", "", time.Millisecond)
	s.get(l7.ProtocolPostgres, dst, false).observe("ok", "", time.Millisecond)
	s.get(l7.ProtocolPostgres, dst, true).observe("ok", "", time.Millisecond)

	assert.Equal(t, map[string]map[string]float64{
		"requests": {"false": 2, "true": 1},
		"latency":  {"false": 2, "true": 1},
	}, collectL7(t, s))

	s.delete(dst.Destination())
	assert.Empty(t, collectL7(t, s))
}

func TestL7StatsTLSLabelLLM(t *testing.T) {
	dst := common.NewDestinationKey(netaddr.MustParseIPPort("10.0.0.1:443"), netaddr.MustParseIPPort("10.0.0.2:443"), nil)
	s := L7Stats{}

	s.get(l7.ProtocolHTTP, dst, true).observeLLM("200", time.Second)

	ch := make(chan prometheus.Metric, 100)
	s.collect(ch)
	close(ch)
	n := 0
	for m := range ch {
		pb := &dto.Metric{}
		require.NoError(t, m.Write(pb))
		labels := map[string]string{}
		for _, l := range pb.GetLabel() {
			labels[l.GetName()] = l.GetValue()
		}
		if labels["type"] == "llm" {
			assert.Equal(t, "true", labels["tls"])
			n++
		}
	}
	assert.Equal(t, 2, n) // requests counter and latency histogram
}
