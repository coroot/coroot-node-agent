package cgroup

// NewLxcRootCgroup builds a synthetic Cgroup pointing at the ROOT cgroup of an
// LXC guest (host-side path /lxc/<ctid> on cgroup v2).
//
// Why this exists: the host kernel reports a process inside an LXC guest with
// its full leaf path (e.g. /lxc/114/ns/system.slice/sshd.service). Attributing
// a guest workload to whichever leaf was seen first makes container stats
// meaningless (they aggregate one service, not the guest) and sends every
// further process in the guest down the registry's "id conflict" branch.
// Pointing the workload at the guest root cgroup makes cpu.stat / memory.stat
// / io.stat / PSI aggregate the whole guest, and lets the registry's
// containersByCgroupId dedup collapse all guest processes onto one container.
func NewLxcRootCgroup(ctid string) *Cgroup {
	if ctid == "" {
		return nil
	}
	root := "/lxc/" + ctid
	return &Cgroup{
		Id:            root,
		ContainerType: ContainerTypeLxc,
		ContainerId:   ctid,
		subsystems:    map[string]string{"": root},
	}
}
