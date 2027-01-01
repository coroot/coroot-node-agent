package prom

import (
	"os"
	"testing"

	"github.com/golang/snappy"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type duplicateCollector struct{ desc *prometheus.Desc }

func (c duplicateCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c duplicateCollector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(c.desc, prometheus.CounterValue, 1, "")
	ch <- prometheus.MustNewConstMetric(c.desc, prometheus.CounterValue, 1, "")
}

func TestScrapeSendsTheRestOnDuplicateMetric(t *testing.T) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(duplicateCollector{prometheus.NewDesc("duplicated_total", "", []string{"destination"}, nil)})
	reg.MustRegister(prometheus.NewGauge(prometheus.GaugeOpts{Name: "up"}))

	a := &Agent{reg: reg, spoolDir: t.TempDir(), maxSpoolSize: 1 << 20}
	require.NoError(t, a.scrape())

	file, err := a.getOldestSpoolFile()
	require.NoError(t, err)
	compressed, err := os.ReadFile(file)
	require.NoError(t, err)
	data, err := snappy.Decode(nil, compressed)
	require.NoError(t, err)
	var wr prompb.WriteRequest
	require.NoError(t, wr.Unmarshal(data))

	var names []string
	for _, ts := range wr.Timeseries {
		for _, l := range ts.Labels {
			if l.Name == "__name__" {
				names = append(names, l.Value)
			}
		}
	}
	assert.Equal(t, []string{"duplicated_total", "up"}, names)
}
