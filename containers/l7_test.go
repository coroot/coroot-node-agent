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
)

func TestObserveLongPoll(t *testing.T) {
	stats := L7Stats{}.get(l7.ProtocolHTTP2, common.DestinationKey{})
	stats.observe("2xx", "", 10*time.Millisecond)
	stats.observeLongPoll("grpc:OK")
	stats.observeLongPoll("grpc:OK")

	assert.Equal(t, uint64(1), write(t, stats.Latency).GetHistogram().GetSampleCount())
	assert.Equal(t, 1.0, write(t, stats.Requests.WithLabelValues("2xx")).GetCounter().GetValue())
	require.NotNil(t, stats.LongPoll)
	assert.Nil(t, stats.LongPoll.Latency)
	assert.Equal(t, 2.0, write(t, stats.LongPoll.Requests.WithLabelValues("grpc:OK")).GetCounter().GetValue())

	inbound := L7InboundStats{}
	assert.Nil(t, inbound.get(l7.ProtocolLongPoll).Latency)
}

func write(t *testing.T, m prometheus.Metric) *dto.Metric {
	var pb dto.Metric
	require.NoError(t, m.Write(&pb))
	return &pb
}
