package containers

import (
	"os"
	"testing"
	"time"

	"github.com/coroot/coroot-node-agent/cgroup"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"inet.af/netaddr"
)

func TestFailedConnectionsToPortZero(t *testing.T) {
	pid := uint32(os.Getpid())
	registry := &Registry{ebpfStatsLastUpdated: time.Now()} // no eBPF maps to read in a unit test
	c, err := NewContainer("/docker/test", &cgroup.Cgroup{}, &ContainerMetadata{}, pid, registry)
	require.NoError(t, err)
	defer c.Close()
	c.processes[pid] = &Process{Pid: pid}

	for _, dst := range []string{"10.0.0.2:0", "10.0.0.3:0", "10.0.0.4:2234"} {
		c.onConnectionOpen(pid, 1, netaddr.MustParseIPPort("10.0.0.1:40000"), netaddr.MustParseIPPort(dst), netaddr.IPPort{}, 0, true, 0)
	}

	reg := prometheus.NewRegistry()
	require.NoError(t, prometheus.WrapRegistererWith(prometheus.Labels{"container_id": "/docker/test", "app_id": ""}, reg).Register(c))
	families, err := reg.Gather()
	require.NoError(t, err)

	var destinations []string
	for _, f := range families {
		if f.GetName() != "container_net_tcp_failed_connects_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "destination" {
					destinations = append(destinations, l.GetValue())
				}
			}
		}
	}
	assert.Equal(t, []string{"10.0.0.4:2234"}, destinations)
}
