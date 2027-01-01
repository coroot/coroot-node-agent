package prom

import (
	"bytes"
	"crypto/md5"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/golang/snappy"
	"github.com/jpillora/backoff"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/prompb"
	"github.com/prometheus/prometheus/util/fmtutil"
	"k8s.io/klog/v2"
)

const RemoteWriteTimeout = 30 * time.Second
const maxWriteRequestSize = 16 << 20

type Config struct {
	Endpoint       *url.URL
	AuthHeaders    map[string]string
	TLSConfig      *tls.Config
	ScrapeInterval time.Duration
	WalDir         string
	MaxSpoolSize   int64
}

const jobName = "coroot-node-agent"

type Agent struct {
	reg    *prometheus.Registry
	cfg    Config
	labels map[string]string

	httpClient http.Client

	spoolDir     string
	maxSpoolSize int64
}

func StartAgent(reg *prometheus.Registry, cfg Config, machineId, systemUuid string) error {
	if cfg.Endpoint == nil {
		return nil
	}
	klog.Infoln("metrics remote write endpoint:", cfg.Endpoint.String())

	up := prometheus.NewGauge(prometheus.GaugeOpts{Name: "up"})
	up.Set(1)
	reg.MustRegister(up)

	instance := machineId
	if s := strings.ReplaceAll(systemUuid, "-", ""); s != "" && s != machineId {
		hash := md5.New()
		hash.Write([]byte(machineId))
		hash.Write([]byte(s))
		instance = hex.EncodeToString(hash.Sum(nil))
	}

	a := &Agent{
		reg: reg,
		cfg: cfg,
		labels: map[string]string{
			model.InstanceLabel: instance,
			model.JobLabel:      jobName,
		},
		httpClient: http.Client{
			Timeout: RemoteWriteTimeout,
			Transport: &http.Transport{
				TLSClientConfig: cfg.TLSConfig,
			},
		},
		spoolDir:     path.Join(cfg.WalDir, "spool"),
		maxSpoolSize: cfg.MaxSpoolSize,
	}
	if _, err := os.Stat(cfg.WalDir); os.IsNotExist(err) {
		if err = os.MkdirAll(cfg.WalDir, 0750); err != nil {
			return err
		}
	}
	if _, err := os.Stat(a.spoolDir); os.IsNotExist(err) {
		if err = os.Mkdir(a.spoolDir, 0750); err != nil {
			return err
		}
	}
	go a.sendLoop()
	go a.scrapeLoop()
	return nil
}

func (a *Agent) scrapeLoop() {
	if err := a.scrape(); err != nil {
		klog.Warningln("failed to scrape metrics:", err)
	}
	ticker := time.NewTicker(a.cfg.ScrapeInterval)
	for range ticker.C {
		if err := a.scrape(); err != nil {
			klog.Warningln("failed to scrape metrics:", err)
		}
	}
}

func (a *Agent) sendLoop() {
	b := backoff.Backoff{Factor: 2, Min: 5 * time.Second, Max: time.Minute}
	for {
		fName, err := a.getOldestSpoolFile()
		if err != nil || fName == "" {
			if err != nil {
				klog.Warningln("failed to get oldest spool file:", err)
			}
			time.Sleep(5 * time.Second)
			continue
		}
		if fi, statErr := os.Stat(fName); statErr == nil && fi.Size() == 0 {
			klog.Warningln("discarding empty spool file:", fName)
			_ = os.Remove(fName)
			continue
		}

		err = a.send(fName)
		if err == nil {
			if rmErr := os.Remove(fName); rmErr != nil {
				klog.Warningln("failed to remove sent spool file:", rmErr)
			}
			b.Reset()
			continue
		}

		if errors.Is(err, errRejectedByCollector) {
			klog.Warningf("dropping spool file %s: %s", fName, err)
			_ = os.Remove(fName)
			b.Reset()
			continue
		}

		dur := b.Duration()
		klog.Warningf(
			"failed to send metrics to %s, next attempt in %s: %s",
			a.cfg.Endpoint, dur.String(), err,
		)
		time.Sleep(dur)
	}
}

var errRejectedByCollector = errors.New("rejected by the collector")

func (a *Agent) send(fPath string) error {
	// Read into memory so the request has an explicit Content-Length; streaming an *os.File
	// makes net/http use chunked encoding, which some middleboxes reset (seen as EOF).
	payload, err := os.ReadFile(fPath)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, a.cfg.Endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	for k, v := range a.cfg.AuthHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", jobName)
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "snappy")
	req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	t := time.Now()
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge {
			return fmt.Errorf("%w: %s", errRejectedByCollector, resp.Status)
		}
		return errors.New(resp.Status)
	}
	klog.Infof("sent metrics in %s", time.Since(t).Truncate(time.Millisecond))
	return nil
}

func (a *Agent) scrape() error {
	timestamp := time.Now().UnixNano() / int64(time.Millisecond)

	mfs, err := a.reg.Gather()
	if err != nil {
		// Gather still returns the metrics that passed its checks
		if len(mfs) == 0 {
			return err
		}
		klog.Warningln("failed to gather some metrics:", err)
	}
	wr := buildWriteRequest(mfs, timestamp, a.labels)
	for i, part := range splitWriteRequest(wr, maxWriteRequestSize) {
		decompressed, err := part.Marshal()
		if err != nil {
			return err
		}
		compressed := snappy.Encode(nil, decompressed)
		if err = a.writeToSpool(timestamp, i, compressed); err != nil {
			return err
		}
	}
	return nil
}

func splitWriteRequest(wr *prompb.WriteRequest, maxSize int) []*prompb.WriteRequest {
	if wr.Size() <= maxSize {
		return []*prompb.WriteRequest{wr}
	}
	var parts []*prompb.WriteRequest
	part := &prompb.WriteRequest{Metadata: wr.Metadata}
	size := 0
	for _, ts := range wr.Timeseries {
		s := ts.Size()
		if size+s > maxSize && len(part.Timeseries) > 0 {
			parts = append(parts, part)
			part = &prompb.WriteRequest{}
			size = 0
		}
		part.Timeseries = append(part.Timeseries, ts)
		size += s
	}
	return append(parts, part)
}

func (a *Agent) writeToSpool(timestamp int64, part int, payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	if err := a.truncateSpoolIfNeeded(); err != nil {
		return err
	}
	fileName := fmt.Sprintf("spool-%d-%04d.done", timestamp, part)
	f, err := os.CreateTemp(a.spoolDir, fileName)
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	if _, err = f.Write(payload); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path.Join(a.spoolDir, fileName)); err != nil {
		return err
	}
	return nil
}

func (a *Agent) truncateSpoolIfNeeded() error {
	files, err := a.listSpoolFiles()
	if err != nil {
		return err
	}
	if len(files) <= 1 {
		return nil
	}
	totalSize := int64(0)
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil {
			return err
		}
		totalSize += st.Size()
	}
	if totalSize > a.maxSpoolSize {
		klog.Warningln("spool size exceeded, removing the oldest file:", files[0])
		if err = os.Remove(files[0]); err != nil {
			return err
		}
	}
	return nil
}

func (a *Agent) listSpoolFiles() ([]string, error) {
	entities, err := os.ReadDir(a.spoolDir)
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(entities))
	for _, e := range entities {
		name := e.Name()
		if strings.HasPrefix(name, "spool-") && strings.HasSuffix(name, ".done") {
			files = append(files, path.Join(a.spoolDir, name))
		}
	}
	sort.Strings(files)
	return files, nil
}

func (a *Agent) getOldestSpoolFile() (string, error) {
	files, err := a.listSpoolFiles()
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", nil
	}
	return files[0], nil
}

func makeLabelsMap(m *dto.Metric, metricName string, extraLabels map[string]string) map[string]string {
	labels := make(map[string]string, len(m.Label)+len(extraLabels)+2) //1 for name, 1 for possible le
	labels[model.MetricNameLabel] = metricName
	for key, value := range extraLabels {
		labels[key] = value
	}
	for _, label := range m.Label {
		labels[label.GetName()] = label.GetValue()
	}
	return labels
}

func makeLabels(labelsMap map[string]string, metricNameSuffix, bucket string) []prompb.Label {
	l := len(labelsMap)
	if bucket != "" {
		l++
	}
	sortedLabelNames := make([]string, 0, l)
	for label := range labelsMap {
		sortedLabelNames = append(sortedLabelNames, label)
	}
	if bucket != "" {
		sortedLabelNames = append(sortedLabelNames, model.BucketLabel)
	}
	sort.Strings(sortedLabelNames)
	labels := make([]prompb.Label, len(sortedLabelNames))

	var name, value string
	var i int
	for i, name = range sortedLabelNames {
		value = labelsMap[name]
		switch name {
		case model.MetricNameLabel:
			if metricNameSuffix != "" {
				value += metricNameSuffix
			}
		case model.BucketLabel:
			value = bucket
		}
		labels[i].Name = name
		labels[i].Value = value
	}
	return labels
}

func buildWriteRequest(mfs []*dto.MetricFamily, timestamp int64, extraLabels map[string]string) *prompb.WriteRequest {
	wr := &prompb.WriteRequest{}
	for _, mf := range mfs {
		if len(mf.Metric) == 0 {
			continue
		}
		mtype := fmtutil.MetricMetadataTypeValue[mf.Type.String()]
		mName := mf.GetName()
		metadata := prompb.MetricMetadata{
			MetricFamilyName: mName,
			Type:             prompb.MetricMetadata_MetricType(mtype),
			Help:             mf.GetHelp(),
		}
		wr.Metadata = append(wr.Metadata, metadata)

		for _, metric := range mf.Metric {
			addTimeseries(wr, metric, makeLabelsMap(metric, mName, extraLabels), timestamp)
		}
	}
	return wr
}

func addTimeseries(wr *prompb.WriteRequest, m *dto.Metric, labels map[string]string, timestamp int64) {
	switch {
	case m.Gauge != nil:
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Samples: []prompb.Sample{{
				Timestamp: timestamp,
				Value:     m.GetGauge().GetValue(),
			}},
			Labels: makeLabels(labels, "", ""),
		})
	case m.Counter != nil:
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Samples: []prompb.Sample{{
				Timestamp: timestamp,
				Value:     m.GetCounter().GetValue(),
			}},
			Labels: makeLabels(labels, "", ""),
		})
	case m.Histogram != nil:
		for _, b := range m.GetHistogram().Bucket {
			wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
				Samples: []prompb.Sample{{Timestamp: timestamp, Value: float64(b.GetCumulativeCount())}},
				Labels:  makeLabels(labels, "_bucket", fmt.Sprint(b.GetUpperBound())),
			})
		}
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Samples: []prompb.Sample{{Timestamp: timestamp, Value: float64(m.Histogram.GetSampleCount())}},
			Labels:  makeLabels(labels, "_bucket", "+Inf"),
		})
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Samples: []prompb.Sample{{Timestamp: timestamp, Value: m.GetHistogram().GetSampleSum()}},
			Labels:  makeLabels(labels, "_sum", ""),
		})
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Samples: []prompb.Sample{{Timestamp: timestamp, Value: float64(m.GetHistogram().GetSampleCount())}},
			Labels:  makeLabels(labels, "_count", ""),
		})
	}
}
