package containers

import (
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"k8s.io/klog/v2"
)

// PVE LXC workload-id mapping.
//
// The server-side container-id parser (coroot constructor/containers.go,
// getInstanceAndContainer) accepts any id starting with "/" and falls back to a
// generic workload whose instance name is <last-segment>@<node>. We emit:
//
//	/lxc/<ctid>              when the PVE config is unreadable or has no sane hostname
//	/lxc/<ctid>/<hostname>   when /etc/pve/lxc/<ctid>.conf carries a hostname
//
// so Coroot shows "omniroute@proxn1" instead of "113@proxn1".

var (
	lxcConfDir        = "/etc/pve/lxc"
	lxcHostnameRegexp = regexp.MustCompile(`(?m)^hostname:\s*([A-Za-z0-9][A-Za-z0-9._-]{0,62})\s*$`)
	lxcHostnameLock   sync.Mutex
	lxcHostnameCache  = map[string]string{}
)

// lxcWorkloadId maps a PVE CT id to the workload container-id described above.
func lxcWorkloadId(ctid string) ContainerID {
	if ctid == "" {
		return ""
	}
	if h := lxcHostname(ctid); h != "" {
		return ContainerID("/lxc/" + ctid + "/" + h)
	}
	return ContainerID("/lxc/" + ctid)
}

// lxcHostname returns the CT hostname from the PVE cluster filesystem, or "".
// Results — including misses — are cached for the process lifetime: a transient
// pmxcfs hiccup degrades to /lxc/<ctid> until the agent restarts instead of
// churning workload ids mid-flight.
func lxcHostname(ctid string) string {
	lxcHostnameLock.Lock()
	defer lxcHostnameLock.Unlock()
	if h, ok := lxcHostnameCache[ctid]; ok {
		return h
	}
	h := ""
	if data, err := os.ReadFile(filepath.Join(lxcConfDir, ctid+".conf")); err == nil {
		if m := lxcHostnameRegexp.FindSubmatch(data); m != nil {
			h = string(m[1])
		}
	}
	if h != "" {
		klog.InfoS("lxc: resolved CT hostname", "ctid", ctid, "hostname", h)
	}
	lxcHostnameCache[ctid] = h
	return h
}
