package profiling

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/coroot/coroot-node-agent/api"
	"github.com/coroot/coroot-node-agent/apptype"
	"github.com/coroot/coroot-node-agent/common"
	"github.com/coroot/coroot-node-agent/containers"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/coroot/coroot-node-agent/jvm"
	"github.com/coroot/coroot-node-agent/proc"
	"github.com/coroot/coroot-node-agent/profiling/demangle"
	"github.com/coroot/coroot-node-agent/profiling/ebpfspy"
	"github.com/coroot/coroot-node-agent/profiling/pprof"
	"github.com/coroot/coroot-node-agent/profiling/symtab"
	pprofProfile "github.com/google/pprof/profile"
	"github.com/prometheus/prometheus/model/labels"
	"k8s.io/klog/v2"
)

const (
	CollectInterval = time.Minute
	SampleRate      = 100
	UploadTimeout   = 10 * time.Second
)

var (
	constLabels labels.Labels
	httpClient  = http.Client{
		Timeout: UploadTimeout,
		Transport: &http.Transport{
			TLSClientConfig: api.TlsConfig(*flags.CAFile, *flags.InsecureSkipVerify),
		},
	}
	endpointUrl       *url.URL
	session           ebpfspy.Session
	targetFinder      = &TargetFinder{processes: map[uint32]*processInfo{}}
	profilingUpdateCh chan<- *containers.ProfilingUpdate
)

func Init(hostId, hostName string) (chan<- containers.ProcessInfo, chan *containers.ProfilingUpdate) {
	updateCh := make(chan *containers.ProfilingUpdate, 100)
	profilingUpdateCh = updateCh

	endpointUrl = *flags.ProfilesEndpoint
	if endpointUrl == nil {
		klog.Infoln("no profiles endpoint configured")
		return nil, updateCh
	}
	klog.Infoln("profiles endpoint:", endpointUrl.String())

	constLabels = labels.Labels{
		{Name: "host.name", Value: hostName},
		{Name: "host.id", Value: hostId},
	}

	so := ebpfspy.SessionOptions{
		UnknownSymbolModuleOffset: true,
		UnknownSymbolAddress:      false,
		PythonEnabled:             true,
		IOProfiling:               *flags.EbpfIOProfiling,
		CacheOptions: symtab.CacheOptions{
			PidCacheOptions: symtab.GCacheOptions{
				Size:       256,
				KeepRounds: 8,
			},
			BuildIDCacheOptions: symtab.GCacheOptions{
				Size:       256,
				KeepRounds: 8,
			},
			SameFileCacheOptions: symtab.GCacheOptions{
				Size:       256,
				KeepRounds: 8,
			},
		},
		SymbolOptions: symtab.SymbolOptions{
			GoTableFallback:    true,
			PythonFullFilePath: true,
			DemangleOptions:    demangle.DemangleFull,
		},
		SampleRate: SampleRate,
	}
	var err error
	session, err = ebpfspy.NewSession(targetFinder, so)
	if err != nil {
		klog.Errorln(err)
		session = nil
		return nil, updateCh
	}
	err = session.Start()
	if err != nil {
		klog.Errorln(err)
		session = nil
		return nil, updateCh
	}
	go collect()

	processInfoCh := make(chan containers.ProcessInfo)
	targetFinder.start(processInfoCh)
	return processInfoCh, updateCh
}

func Start() {
	if session == nil {
		return
	}
	targetFinder.now = time.Now().UnixNano()
	session.UpdateTargets()
}

func Stop() {
	if session != nil {
		session.Stop()
	}
}

func collect() {
	ticker := time.NewTicker(CollectInterval)
	defer ticker.Stop()
	for t := range ticker.C {
		session.UpdateTargets()
		bs := pprof.NewProfileBuilders(pprof.BuildersOptions{SampleRate: SampleRate, PerPIDProfile: false})
		if err := pprof.Collect(bs, session); err != nil {
			klog.Errorln(err)
		}
		klog.Infof("collected %d profiles in %s", len(bs.Builders), time.Since(t).Truncate(time.Millisecond))
		t = time.Now()
		var uploaded int
		for _, b := range bs.Builders {
			if err := upload(b); err != nil {
				klog.Errorln(err)
				break
			}
			uploaded++
		}
		klog.Infof("uploaded %d profiles in %s", uploaded, time.Since(t).Truncate(time.Millisecond))

		if *flags.EnableJavaAsyncProfiler {
			collectAsyncProfilerProfiles()
		}
		if *flags.GoHeapProfilerMode != "disabled" {
			collectGoHeapProfiles()
		}
	}
}

func upload(b *pprof.ProfileBuilder) error {
	u := *endpointUrl
	q := u.Query()
	q.Set("service.name", b.ServiceName)
	q.Set("container.id", b.ContainerID)
	for _, l := range constLabels {
		q.Set(l.Name, l.Value)
	}

	for _, st := range b.Profile.SampleType {
		st.Type = "ebpf:" + st.Type + ":" + st.Unit // ebpf:cpu:nanoseconds, ebpf:io_time:nanoseconds
	}
	b.Profile.DurationNanos = CollectInterval.Nanoseconds()
	b.Profile = pruneProfile(b.Profile, *flags.ProfilesPruneFraction)
	body := bytes.NewBuffer(nil)
	if _, err := b.Write(body); err != nil {
		return err
	}
	return post(u, q, body)
}

func collectAsyncProfilerProfiles() {
	targetFinder.lock.Lock()
	type jvmInfo struct {
		pid         uint32
		serviceName string
		containerID string
		started     bool
		startedAt   time.Time
	}
	var jvms []jvmInfo
	for pid, pi := range targetFinder.processes {
		if pi.isJvm && !pi.asyncProfilerErr {
			jvms = append(jvms, jvmInfo{
				pid:         pid,
				serviceName: pi.serviceName,
				containerID: pi.containerId,
				started:     pi.asyncProfilerStarted,
				startedAt:   time.Unix(0, pi.startedAt),
			})
		}
	}
	targetFinder.lock.Unlock()

	for _, j := range jvms {
		if !j.started {
			delay := *flags.JavaAsyncProfilerDelay
			if delay > 0 && !j.startedAt.IsZero() {
				if time.Since(j.startedAt) < delay {
					klog.Infof("pid=%d: delaying async-profiler start (waiting for %s since start)", j.pid, delay)
					continue
				}
			}

			if jvm.IsAsyncProfilerAlreadyLoaded(j.pid) {
				klog.Infof("pid=%d: async-profiler already loaded by another tool, skipping", j.pid)
				targetFinder.lock.Lock()
				if pi := targetFinder.processes[j.pid]; pi != nil {
					pi.asyncProfilerErr = true
				}
				targetFinder.lock.Unlock()
				continue
			}
			if err := jvm.DeployAndStartAsyncProfiler(j.pid); err != nil {
				klog.Warningf("async-profiler start pid=%d: %s", j.pid, err)
				targetFinder.lock.Lock()
				if pi := targetFinder.processes[j.pid]; pi != nil {
					pi.asyncProfilerErr = true
				}
				targetFinder.lock.Unlock()
			} else {
				klog.Infof("pid=%d: async-profiler started", j.pid)
				targetFinder.lock.Lock()
				if pi := targetFinder.processes[j.pid]; pi != nil {
					pi.asyncProfilerStarted = true
				}
				targetFinder.lock.Unlock()
			}
			continue
		}

		data, err := jvm.CollectAsyncProfiler(j.pid)
		if err != nil {
			klog.Warningf("async-profiler collect pid=%d: %v", j.pid, err)
			continue
		}
		if data == nil {
			continue
		}
		profiles, err := jvm.ParseProfiles(data, CollectInterval)
		if err != nil {
			klog.Warningf("async-profiler parse pid=%d: %v", j.pid, err)
			continue
		}
		for _, jp := range profiles {
			if len(jp.Prof.Sample) == 0 {
				continue
			}
			if profilingUpdateCh != nil {
				var total int64
				for _, s := range jp.Prof.Sample {
					total += s.Value[0]
				}
				u := &containers.ProfilingUpdate{Pid: j.pid, Runtime: containers.RuntimeJvm}
				send := true
				switch jp.Type {
				case jvm.ProfileTypeAllocSpace:
					u.AllocBytes = total
				case jvm.ProfileTypeAllocObjects:
					u.AllocObjects = total
				case jvm.ProfileTypeLockContentions:
					u.LockContentions = total
				case jvm.ProfileTypeLockDelay:
					u.LockTimeNs = total
				default:
					send = false
				}
				if send {
					profilingUpdateCh <- u
				}
			}
			if err := uploadProfile(jp.Prof, j.serviceName, j.containerID); err != nil {
				klog.Errorf("async-profiler upload pid=%d type=%s: %v", j.pid, jp.Type, err)
			}
		}
	}
}

func collectGoHeapProfiles() {
	targetFinder.lock.Lock()
	type goInfo struct {
		pid         uint32
		serviceName string
		containerID string
		heapTarget  goHeapTarget
		prev        goHeapPrevState
	}
	var goProcesses []goInfo
	symCache := session.SymbolCache()
	for pid, pi := range targetFinder.processes {
		if pi.isGo {
			goProcesses = append(goProcesses, goInfo{
				pid:         pid,
				serviceName: pi.serviceName,
				containerID: pi.containerId,
				heapTarget:  pi.goHeapTarget,
				prev:        pi.goHeapPrev,
			})
		}
	}
	targetFinder.lock.Unlock()

	r := newMemReader()
	for _, g := range goProcesses {
		profiles, newPrev, err := collectHeapProfile(g.pid, g.heapTarget, CollectInterval, symCache, g.prev, r)
		if err != nil {
			if !common.IsNotExist(err) {
				klog.Warningf("go heap profile pid=%d: %v", g.pid, err)
			}
			continue
		}
		targetFinder.lock.Lock()
		if pi := targetFinder.processes[g.pid]; pi != nil {
			pi.goHeapPrev = newPrev
		}
		targetFinder.lock.Unlock()
		for _, hp := range profiles {
			if len(hp.Prof.Sample) == 0 {
				continue
			}
			if profilingUpdateCh != nil {
				var total int64
				for _, s := range hp.Prof.Sample {
					total += s.Value[0]
				}
				if total > 0 {
					u := &containers.ProfilingUpdate{Pid: g.pid, Runtime: containers.RuntimeGo}
					send := true
					switch hp.Type {
					case profileTypeAllocSpace:
						u.AllocBytes = total
					case profileTypeAllocObjects:
						u.AllocObjects = total
					default:
						send = false
					}
					if send {
						profilingUpdateCh <- u
					}
				}
			}
			if err := uploadProfile(hp.Prof, g.serviceName, g.containerID); err != nil {
				klog.Errorf("go heap upload pid=%d type=%s: %v", g.pid, hp.Type, err)
			}
		}
	}
}

func uploadProfile(prof *pprofProfile.Profile, serviceName, containerID string) error {
	u := *endpointUrl
	q := u.Query()
	q.Set("service.name", serviceName)
	q.Set("container.id", containerID)
	for _, l := range constLabels {
		q.Set(l.Name, l.Value)
	}

	prof = pruneProfile(prof, *flags.ProfilesPruneFraction)

	body := bytes.NewBuffer(nil)
	if err := prof.Write(body); err != nil {
		return err
	}
	return post(u, q, body)
}

func post(u url.URL, q url.Values, body *bytes.Buffer) error {
	u.RawQuery = q.Encode()
	req, err := http.NewRequest(http.MethodPost, u.String(), body)
	if err != nil {
		return err
	}
	for k, v := range api.AuthHeaders(*flags.ApiKey) {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("failed to upload profile %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}

type TargetFinder struct {
	processes map[uint32]*processInfo
	lock      sync.Mutex
	now       int64
	rounds    int
}

func (tf *TargetFinder) start(processInfoCh <-chan containers.ProcessInfo) {
	go func() {
		for pi := range processInfoCh {
			tf.lock.Lock()
			cid := string(pi.ContainerId)
			svc := common.ContainerIdToOtelServiceName(cid)
			tf.processes[pi.Pid] = &processInfo{
				startedAt:   pi.StartedAt.UnixNano(),
				target:      &ebpfspy.Target{ServiceName: svc, ContainerID: cid},
				flags:       pi.Flags,
				serviceName: svc,
				containerId: cid,
			}
			tf.lock.Unlock()
		}
	}()
}

func (tf *TargetFinder) FindTarget(pid uint32) *ebpfspy.Target {
	tf.lock.Lock()
	defer tf.lock.Unlock()
	pi := tf.processes[pid]
	if pi == nil {
		return nil
	}
	if tf.now-pi.startedAt < int64(CollectInterval) {
		return nil
	}
	var err error
	if !pi.initialized {
		pi.initialized = true
		cmdline := proc.GetCmdline(pid)
		pi.target.Python = isPython(pid, cmdline)
		if proc.IsJvm(cmdline) {
			pi.isJvm = jvm.IsHotSpotJVM(pid)
			if !pi.flags.EbpfProfilingDisabled {
				pi.jvmPerfmapDumpSupported = jvm.IsPerfmapDumpSupported(cmdline)
			}
			klog.Infof("JVM detected PID: %d, hotspot: %t, perfmap: %t", pid, pi.isJvm, pi.jvmPerfmapDumpSupported)
		}
		if *flags.GoHeapProfilerMode != "disabled" && !pi.flags.EbpfProfilingDisabled {
			if target, err := findGoHeapTarget(pid, *flags.GoHeapProfilerMode); err == nil {
				pi.isGo = true
				pi.goHeapTarget = target
				klog.Infof("Go heap profiling enabled for PID: %d, mbuckets at 0x%x, memRecordCycle size %d", pid, target.mbucketsAddr, target.memRecordCycleSize)
			}
		}
	}
	if pi.flags.EbpfProfilingDisabled {
		return nil
	}
	if pi.jvmPerfmapDumpSupported && pi.lastPerfmapDump != tf.now {
		pi.lastPerfmapDump = tf.now
		if err = jvm.DumpPerfmap(pid); err != nil {
			klog.Warningln(err)
		}
	}
	return pi.target
}

func (tf *TargetFinder) Reset(pid uint32) {
	tf.lock.Lock()
	pi := tf.processes[pid]
	if pi != nil {
		tf.processes[pid] = &processInfo{
			startedAt:   pi.startedAt,
			target:      &ebpfspy.Target{ServiceName: pi.serviceName, ContainerID: pi.containerId},
			flags:       pi.flags,
			serviceName: pi.serviceName,
			containerId: pi.containerId,
		}
	}
	tf.lock.Unlock()
	if pi != nil && pi.asyncProfilerStarted {
		jvm.StopAsyncProfiler(pid)
	}
}

func (tf *TargetFinder) RemoveDeadPID(pid uint32) {
	tf.lock.Lock()
	pi := tf.processes[pid]
	delete(tf.processes, pid)
	tf.lock.Unlock()
	if pi != nil && pi.asyncProfilerStarted {
		jvm.StopAsyncProfiler(pid)
	}
}

func (tf *TargetFinder) Update() {
	tf.now = time.Now().UnixNano()
	tf.rounds++
	if tf.rounds%10 != 0 {
		return
	}
	tf.lock.Lock()
	var gone []uint32
	for pid := range tf.processes {
		if _, err := os.Stat(proc.Path(pid, "status")); err != nil {
			gone = append(gone, pid)
		}
	}
	tf.lock.Unlock()
	for _, pid := range gone {
		tf.RemoveDeadPID(pid)
	}
}

type processInfo struct {
	startedAt   int64
	target      *ebpfspy.Target
	serviceName string
	containerId string

	initialized bool
	flags       proc.Flags

	isJvm                   bool
	jvmPerfmapDumpSupported bool
	lastPerfmapDump         int64
	asyncProfilerStarted    bool
	asyncProfilerErr        bool

	isGo         bool
	goHeapTarget goHeapTarget
	goHeapPrev   goHeapPrevState
}

func isPython(pid uint32, cmdline []byte) bool {
	if exe, err := os.Readlink(proc.Path(pid, "exe")); err == nil {
		base := path.Base(exe)
		if strings.HasPrefix(base, "python") || base == "uwsgi" {
			return true
		}
	}
	argv0 := cmdline
	if i := bytes.IndexByte(cmdline, 0); i >= 0 {
		argv0 = cmdline[:i]
	}
	return apptype.IsPython(bytes.TrimSuffix(bytes.TrimSpace(argv0), []byte{':'}))
}
