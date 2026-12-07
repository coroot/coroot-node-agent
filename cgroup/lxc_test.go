package cgroup

import "testing"

func TestNewLxcRootCgroup(t *testing.T) {
	cg := NewLxcRootCgroup("113")
	if cg == nil {
		t.Fatal("NewLxcRootCgroup returned nil")
	}
	if cg.Id != "/lxc/113" {
		t.Errorf("Id = %q, want /lxc/113", cg.Id)
	}
	if cg.ContainerType != ContainerTypeLxc {
		t.Errorf("ContainerType = %v, want lxc", cg.ContainerType)
	}
	if cg.ContainerId != "113" {
		t.Errorf("ContainerId = %q, want 113", cg.ContainerId)
	}
	if cg.subsystems[""] != "/lxc/113" {
		t.Errorf("subsystems[\"\"] = %q, want /lxc/113 (v2 stats read this path under cg2Root)", cg.subsystems[""])
	}
	if got := NewLxcRootCgroup(""); got != nil {
		t.Errorf("NewLxcRootCgroup(\"\") = %+v, want nil", got)
	}
}

func TestContainerByCgroupLxcForms(t *testing.T) {
	// The two shapes the host kernel produces for LXC guest processes.
	cases := []struct {
		path  string
		ctype ContainerType
		cid   string
	}{
		{"/lxc/114/ns/system.slice/sshd.service", ContainerTypeLxc, "114"},
		{"/lxc/114/ns/init.scope", ContainerTypeLxc, "114"},
		{"/lxc.payload.somepayload/foo.scope", ContainerTypeLxc, "/lxc/somepayload"},
	}
	for _, tc := range cases {
		ctype, cid, err := containerByCgroup(tc.path)
		if err != nil {
			t.Errorf("containerByCgroup(%q) error: %v", tc.path, err)
			continue
		}
		if ctype != tc.ctype || cid != tc.cid {
			t.Errorf("containerByCgroup(%q) = (%v, %q), want (%v, %q)", tc.path, ctype, cid, tc.ctype, tc.cid)
		}
	}
}
