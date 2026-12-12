package ebpftracer

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf/link"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/coroot/coroot-node-agent/proc"
	"golang.org/x/exp/maps"
	"k8s.io/klog/v2"
)

func (t *Tracer) AttachNodejsProbes(pid uint32, exe string) *UprobeKey {
	log := func(libPath, msg string, err error) {
		if err != nil {
			for _, s := range []string{"no such file or directory", "no such process", "permission denied"} {
				if strings.HasSuffix(err.Error(), s) {
					return
				}
			}
			if !t.firstUprobeFailure(libPath) {
				return
			}
			klog.WarningfDepth(1, "pid=%d lib=%s: %s: %s. The optional Node.js metric (container_nodejs_event_loop_blocked_time_seconds_total) won't be collected for processes using this file. Other metrics are not affected.", pid, libPath, msg, err)
			return
		}
		klog.InfofDepth(1, "pid=%d lib=%s: %s", pid, libPath, msg)
	}

	for _, libPath := range append(getLibuv(pid), proc.Path(pid, "root", exe)) {
		key, ok := t.AcquireGlobalUprobe(libPath, func() []link.Link {
			links, err := t.attachNodejsUprobes(pid, libPath)
			if err != nil {
				log(libPath, "failed to attach Node.js uprobes", err)
				return nil
			}
			log(libPath, "nodejs uprobes attached", nil)
			return links
		})
		if ok {
			return &key
		}
	}
	return nil
}

func (t *Tracer) attachNodejsUprobes(pid uint32, libPath string) ([]link.Link, error) {
	exe, err := link.OpenExecutable(libPath)
	if err != nil {
		return nil, err
	}
	ef, err := OpenELFFile(libPath)
	if err != nil {
		return nil, err
	}
	defer ef.Close()

	s, err := ef.GetSymbol("uv__io_poll")
	if err != nil {
		return nil, err
	}
	l, err := s.AttachUprobe(exe, t.uprobes["uv_io_poll_enter"], 0)
	if err != nil {
		return nil, err
	}
	var links []link.Link
	links = append(links, l)

	ls, err := s.AttachUretprobes(exe, t.uprobes["uv_io_poll_exit"], 0)
	links = append(links, ls...)
	if err != nil {
		for _, l := range links {
			_ = l.Close()
		}
		return nil, err
	}

	for _, cb := range []string{"uv__stream_io", "uv__async_io", "uv__poll_io", "uv__server_io", "uv__udp_io"} {
		s, err = ef.GetSymbol(cb)
		if err != nil {
			break
		}
		l, err = s.AttachUprobe(exe, t.uprobes["uv_io_cb_enter"], 0)
		if err != nil {
			break
		}
		links = append(links, l)
		ls, err = s.AttachUretprobes(exe, t.uprobes["uv_io_cb_exit"], 0)
		links = append(links, ls...)
		if err != nil {
			break
		}
	}
	if *flags.EnableNodejsTLS && !t.disableL7Tracing && t.uprobes["nodejs_tls_write"] != nil {
		if specs := nodejsTLSProbes(ef); len(specs) > 0 {
			log := uprobeLog(pid, " lib="+libPath)
			if tls := t.attachUprobes(libPath, ef, specs, log); len(tls) > 0 {
				links = append(links, tls...)
				log("Node.js TLS uprobes attached", nil)
			}
		}
	}
	return links, nil
}

func nodejsTLSProbes(ef *ELFFile) []uprobeSpec {
	if _, err := ef.GetSymbol("SSL_read"); err != nil {
		return nil
	}
	// The adjusting thunks take StreamBase or StreamListener as their first argument.
	for _, offset := range []int{56, 72, 80} {
		if _, err := ef.GetSymbol(fmt.Sprintf("_ZThn%d_N4node6crypto7TLSWrap12OnStreamReadElRK8uv_buf_t", offset+64)); err != nil {
			continue
		}
		prefix := fmt.Sprintf("_ZThn%d_N4node", offset)
		parser := "11http_parser6Parser"
		if offset == 56 {
			parser = "12_GLOBAL__N_16Parser"
		}
		return []uprobeSpec{
			{symbol: prefix + "6crypto7TLSWrap7DoWriteEPNS_9WriteWrapEP8uv_buf_tmP11uv_stream_s", uprobe: "nodejs_tls_write"},
			{symbol: "_ZN4node22EmitToJSStreamListener12OnStreamReadElRK8uv_buf_t", uprobe: "nodejs_tls_read"},
			{symbol: prefix + parser + "12OnStreamReadElRK8uv_buf_t", uprobe: "nodejs_tls_read"},
			{symbol: prefix + "5http212Http2Session12OnStreamReadElRK8uv_buf_t", uprobe: "nodejs_tls_read"},
		}
	}
	return nil
}

func getLibuv(pid uint32) []string {
	f, err := os.Open(proc.Path(pid, "maps"))
	if err != nil {
		return nil
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Split(bufio.ScanLines)
	libs := map[string]bool{}
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) <= 5 {
			continue
		}
		libPath := parts[5]
		if strings.Contains(libPath, "libuv") {
			libs[proc.Path(pid, "root", libPath)] = true
		}
	}
	return maps.Keys(libs)
}
