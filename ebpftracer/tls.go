package ebpftracer

import (
	"bufio"
	"debug/buildinfo"
	"os"
	"strings"

	"github.com/cilium/ebpf/link"
	"github.com/coroot/coroot-node-agent/apptype"
	"github.com/coroot/coroot-node-agent/common"
	"github.com/coroot/coroot-node-agent/proc"
	"k8s.io/klog/v2"
)

const (
	goTlsWriteSymbol = "crypto/tls.(*Conn).Write"
	goTlsReadSymbol  = "crypto/tls.(*Conn).Read"
	nodeBioWriteSym  = "_ZN4node6crypto7NodeBIO5WriteEP6bio_stPKci"
)

var silentErrors = []string{
	"not a Go executable",
	"not found",
	"no such file or directory",
	"no such process",
	"permission denied",
}

func uprobeLog(pid uint32, prefix string) func(string, error) {
	return func(msg string, err error) {
		if err != nil {
			for _, s := range silentErrors {
				if strings.HasSuffix(err.Error(), s) {
					return
				}
			}
			klog.ErrorfDepth(2, "pid=%d%s: %s: %s", pid, prefix, msg, err)
			return
		}
		klog.InfofDepth(2, "pid=%d%s: %s", pid, prefix, msg)
	}
}

type uprobeSpec struct {
	symbol       string
	uprobe       string
	uretprobe    string
	useUretprobe bool
	optional     bool
}

func useKernelUretprobe() bool {
	return common.GetKernelVersion().GreaterOrEqual(common.NewVersion(6, 15, 0))
}

func (t *Tracer) attachUprobes(exePath string, ef *ELFFile, pid uint32, specs []uprobeSpec, log func(string, error)) []link.Link {
	exe, err := link.OpenExecutable(exePath)
	if err != nil {
		log("failed to open executable", err)
		return nil
	}
	var links []link.Link
	closeLinks := func() {
		for _, l := range links {
			l.Close()
		}
	}
	for _, s := range specs {
		sym, err := ef.GetSymbol(s.symbol)
		if err != nil {
			if s.optional {
				continue
			}
			log("failed to get symbol "+s.symbol, err)
			closeLinks()
			return nil
		}
		if s.uprobe != "" {
			l, err := sym.AttachUprobe(exe, t.uprobes[s.uprobe], pid)
			if err != nil {
				log("failed to attach uprobe "+s.uprobe, err)
				closeLinks()
				return nil
			}
			links = append(links, l)
		}
		if s.uretprobe != "" {
			if s.useUretprobe {
				if l, err := sym.AttachUretprobe(exe, t.uprobes[s.uretprobe], pid); err == nil {
					links = append(links, l)
					continue
				}
			}
			ls, err := sym.AttachUretprobes(exe, t.uprobes[s.uretprobe], pid)
			links = append(links, ls...)
			if err != nil {
				log("failed to attach uretprobe "+s.uretprobe, err)
				closeLinks()
				return nil
			}
		}
	}
	return links
}

func (t *Tracer) AttachOpenSslUprobes(pid uint32) []UprobeKey {
	if t.disableL7Tracing {
		return nil
	}
	log := uprobeLog(pid, "")
	exe, exeErr := os.Readlink(proc.Path(pid, "exe"))
	isNode := exeErr == nil && apptype.IsNodejs(exe)
	sslPath, cryptoPath, nodeLibPath := getOpenSslLibPaths(pid)

	var keys []UprobeKey
	if sslPath != "" {
		if sslKey, ok := t.acquireGlobalUprobe("openssl", sslPath, func() []link.Link {
			ef, err := OpenELFFile(sslPath)
			if err != nil {
				log("open elf", err)
				return nil
			}
			defer ef.Close()

			links := t.attachUprobes(sslPath, ef, 0, []uprobeSpec{
				{symbol: "SSL_write", uprobe: "openssl_SSL_write_enter"},
				{symbol: "SSL_read", uprobe: "openssl_SSL_read_enter", uretprobe: "openssl_SSL_read_exit"},
				{symbol: "SSL_write_ex", uprobe: "openssl_SSL_write_ex_enter", optional: true},
				{symbol: "SSL_read_ex", uprobe: "openssl_SSL_read_ex_enter", uretprobe: "openssl_SSL_read_exit", optional: true},
			}, log)
			if len(links) > 0 {
				log("libssl uprobes attached (global)", nil)
			}
			return links
		}); ok {
			keys = append(keys, sslKey)
		}
	}

	if !isNode {
		return keys
	}

	exePath := proc.Path(pid, "root", exe)
	bundledAttached := false
	if key, ok := t.acquireGlobalUprobe("openssl", exePath, func() []link.Link {
		ef, err := OpenELFFile(exePath)
		if err != nil {
			log("open elf", err)
			return nil
		}
		defer ef.Close()

		if _, err := ef.GetSymbol("SSL_read"); err != nil {
			return nil
		}
		bioSym := nodeBioWriteSym
		if _, err := ef.GetSymbol(bioSym); err != nil {
			bioSym = "BIO_write"
		}
		useRet := useKernelUretprobe()
		links := t.attachUprobes(exePath, ef, 0, []uprobeSpec{
			{symbol: "SSL_write", uprobe: "openssl_SSL_write_enter"},
			{symbol: "SSL_read", uprobe: "openssl_SSL_read_enter", uretprobe: "openssl_SSL_read_exit", useUretprobe: useRet},
			{symbol: "SSL_write_ex", uprobe: "openssl_SSL_write_ex_enter", optional: true},
			{symbol: "SSL_read_ex", uprobe: "openssl_SSL_read_ex_enter", uretprobe: "openssl_SSL_read_exit", useUretprobe: useRet, optional: true},
			{symbol: "SSL_set_bio", uprobe: "openssl_SSL_set_bio", optional: true},
			{symbol: "SSL_free", uprobe: "openssl_SSL_free", optional: true},
			{symbol: bioSym, uprobe: "openssl_BIO_write", optional: true},
		}, log)
		if len(links) > 0 {
			log("libssl uprobes attached (global)", nil)
		}
		return links
	}); ok {
		bundledAttached = true
		keys = append(keys, key)
		t.markTlsBioPid(pid)
	}

	if bundledAttached || sslPath == "" {
		return keys
	}

	t.markTlsBioPid(pid)
	nodeBioAttached := false
	nodeBioPath := nodeLibPath
	if nodeBioPath == "" {
		nodeBioPath = exePath
	}
	if bioKey, ok := t.acquireGlobalUprobe("nodebio", nodeBioPath, func() []link.Link {
		ef, err := OpenELFFile(nodeBioPath)
		if err != nil {
			return nil
		}
		defer ef.Close()

		return t.attachUprobes(nodeBioPath, ef, 0, []uprobeSpec{
			{symbol: nodeBioWriteSym, uprobe: "openssl_BIO_write", optional: true},
		}, log)
	}); ok {
		nodeBioAttached = true
		keys = append(keys, bioKey)
	}

	if !nodeBioAttached && cryptoPath != "" {
		if cryptoKey, ok := t.acquireUprobe("libcrypto-bio", cryptoPath, pid, func() []link.Link {
			ef, err := OpenELFFile(cryptoPath)
			if err != nil {
				log("open elf", err)
				return nil
			}
			defer ef.Close()

			return t.attachUprobes(cryptoPath, ef, pid, []uprobeSpec{
				{symbol: "BIO_write", uprobe: "openssl_BIO_write", optional: true},
			}, log)
		}); ok {
			keys = append(keys, cryptoKey)
		}
	}

	if bioKey, ok := t.acquireGlobalUprobe("openssl-bio", sslPath, func() []link.Link {
		ef, err := OpenELFFile(sslPath)
		if err != nil {
			log("open elf", err)
			return nil
		}
		defer ef.Close()

		return t.attachUprobes(sslPath, ef, 0, []uprobeSpec{
			{symbol: "SSL_set_bio", uprobe: "openssl_SSL_set_bio", optional: true},
			{symbol: "SSL_free", uprobe: "openssl_SSL_free", optional: true},
		}, log)
	}); ok {
		keys = append(keys, bioKey)
	}

	return keys
}

func (t *Tracer) AttachGoTlsUprobes(pid uint32) (*UprobeKey, bool) {
	isGolangApp := false
	if t.disableL7Tracing {
		return nil, isGolangApp
	}

	exePath := proc.Path(pid, "exe")

	var name, version string
	log := func(msg string, err error) {
		prefix := " golang_app=" + name + " golang_version=" + version
		uprobeLog(pid, prefix)(msg, err)
	}

	bi, err := buildinfo.ReadFile(exePath)
	if err != nil {
		log("failed to read build info", err)
		return nil, isGolangApp
	}
	isGolangApp = true

	name, err = os.Readlink(exePath)
	if err != nil {
		log("failed to read name", err)
		return nil, isGolangApp
	}
	version = bi.GoVersion
	v, err := common.VersionFromString(strings.Replace(bi.GoVersion, "go", "", 1))
	if err != nil {
		log("failed to determine version", err)
	}
	if !v.GreaterOrEqual(common.NewVersion(1, 17, 0)) {
		log("versions below 1.17 are not supported", nil)
		return nil, isGolangApp
	}

	key, ok := t.AcquireGlobalUprobe(proc.Path(pid, "root", name), func() []link.Link {
		ef, err := OpenELFFile(exePath)
		if err != nil {
			log("failed to open as elf binary", err)
			return nil
		}
		defer ef.Close()

		links := t.attachUprobes(exePath, ef, 0, []uprobeSpec{
			{symbol: goTlsWriteSymbol, uprobe: "go_crypto_tls_write_enter"},
			{symbol: goTlsReadSymbol, uprobe: "go_crypto_tls_read_enter"},
			{symbol: goTlsReadSymbol, uretprobe: "go_crypto_tls_read_exit"},
		}, log)
		if len(links) > 0 {
			log("crypto/tls uprobes attached", nil)
		}
		return links
	})
	if ok {
		return &key, isGolangApp
	}
	return nil, isGolangApp
}

func (t *Tracer) AttachRustlsUprobes(pid uint32) (*UprobeKey, bool) {
	isRustApp := false
	if t.disableL7Tracing {
		return nil, isRustApp
	}

	exePath := proc.Path(pid, "exe")
	log := uprobeLog(pid, "")

	ef, err := OpenELFFile(exePath)
	if err != nil {
		return nil, isRustApp
	}
	defer ef.Close()

	if !ef.IsRustBinary() {
		return nil, isRustApp
	}
	isRustApp = true

	name, err := os.Readlink(exePath)
	if err != nil {
		log("failed to read name", err)
		return nil, isRustApp
	}

	writerWrite := ef.FindSymbolBySubstrings("rustls", "Writer", "write")
	if writerWrite == nil {
		return nil, isRustApp
	}

	readerRead := ef.FindSymbolBySubstrings("rustls", "Reader", "read")
	if readerRead == nil {
		return nil, isRustApp
	}

	key, ok := t.AcquireGlobalUprobe(proc.Path(pid, "root", name), func() []link.Link {
		exe, err := link.OpenExecutable(exePath)
		if err != nil {
			log("failed to open executable", err)
			return nil
		}
		var links []link.Link
		closeLinks := func() {
			for _, l := range links {
				l.Close()
			}
		}
		l, err := writerWrite.AttachUprobe(exe, t.uprobes["rustls_write_enter"], 0)
		if err != nil {
			log("failed to attach rustls write_enter uprobe", err)
			return nil
		}
		links = append(links, l)

		l, err = readerRead.AttachUprobe(exe, t.uprobes["rustls_read_enter"], 0)
		if err != nil {
			log("failed to attach rustls read_enter uprobe", err)
			closeLinks()
			return nil
		}
		links = append(links, l)

		ls, err := readerRead.AttachUretprobes(exe, t.uprobes["rustls_read_exit"], 0)
		links = append(links, ls...)
		if err != nil {
			log("failed to attach rustls read_exit uprobe", err)
			closeLinks()
			return nil
		}

		if len(links) > 0 {
			log("rustls uprobes attached", nil)
		}
		return links
	})
	if ok {
		return &key, isRustApp
	}
	return nil, isRustApp
}

func (t *Tracer) AttachJavaTlsUprobes(pid uint32, nativeLibPath string) *UprobeKey {
	if t.disableL7Tracing {
		return nil
	}
	log := uprobeLog(pid, "")
	key, ok := t.AcquireGlobalUprobe(nativeLibPath, func() []link.Link {
		ef, err := OpenELFFile(nativeLibPath)
		if err != nil {
			log("open elf", err)
			return nil
		}
		defer ef.Close()

		links := t.attachUprobes(nativeLibPath, ef, 0, []uprobeSpec{
			{symbol: "coroot_java_tls_write_enter", uprobe: "java_tls_write_enter"},
			{symbol: "coroot_java_tls_read_exit", uprobe: "java_tls_read_exit"},
			{symbol: "coroot_java_tls_engine_write", uprobe: "java_tls_engine_write", optional: true},
			{symbol: "coroot_java_tls_engine_read", uprobe: "java_tls_engine_read", optional: true},
		}, log)
		if len(links) > 0 {
			log("java TLS uprobes attached (global)", nil)
		}
		return links
	})
	if ok {
		return &key
	}
	return nil
}

func getOpenSslLibPaths(pid uint32) (string, string, string) {
	f, err := os.Open(proc.Path(pid, "maps"))
	if err != nil {
		return "", "", ""
	}
	defer f.Close()
	var sslPath, cryptoPath, nodeLibPath string
	scanner := bufio.NewScanner(f)
	scanner.Split(bufio.ScanLines)
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) <= 5 {
			continue
		}
		libPath := parts[5]
		if sslPath == "" && strings.Contains(libPath, "libssl.so") {
			fullPath := proc.Path(pid, "root", libPath)
			if _, err = os.Stat(fullPath); err == nil {
				sslPath = fullPath
			}
		} else if cryptoPath == "" && strings.Contains(libPath, "libcrypto.so") {
			fullPath := proc.Path(pid, "root", libPath)
			if _, err = os.Stat(fullPath); err == nil {
				cryptoPath = fullPath
			}
		} else if nodeLibPath == "" && strings.Contains(libPath, "libnode.so") {
			fullPath := proc.Path(pid, "root", libPath)
			if _, err = os.Stat(fullPath); err == nil {
				nodeLibPath = fullPath
			}
		}
		if sslPath != "" && cryptoPath != "" && nodeLibPath != "" {
			break
		}
	}
	return sslPath, cryptoPath, nodeLibPath
}
