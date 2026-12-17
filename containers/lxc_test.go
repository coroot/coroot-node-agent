package containers

import (
	"os"
	"path/filepath"
	"testing"
)

func withLxcConfDir(t *testing.T, dir string) {
	t.Helper()
	old := lxcConfDir
	lxcConfDir = dir
	lxcHostnameLock.Lock()
	lxcHostnameCache = map[string]string{}
	lxcHostnameLock.Unlock()
	t.Cleanup(func() {
		lxcConfDir = old
		lxcHostnameLock.Lock()
		lxcHostnameCache = map[string]string{}
		lxcHostnameLock.Unlock()
	})
}

func writeLxcConf(t *testing.T, dir, ctid, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ctid+".conf"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLxcWorkloadId(t *testing.T) {
	cases := []struct {
		name string
		ctid string
		conf string // "" = no conf file written
		want ContainerID
	}{
		{"real PVE conf shape", "113", "archive: 0\nhostname: omniroute\ncores: 4\nmemory: 8192\n", "/lxc/113/omniroute"},
		{"missing conf falls back to ctid", "999", "", "/lxc/999"},
		{"conf without hostname falls back", "114", "mem: 2048\ncores: 2\n", "/lxc/114"},
		{"empty ctid yields empty id", "", "", ""},
		{"hostname with space rejected", "115", "hostname: evil name\n", "/lxc/115"},
		{"traversal hostname rejected", "116", "hostname: ../../etc\n", "/lxc/116"},
		{"crlf hostname accepted", "117", "hostname: dify\r\n", "/lxc/117/dify"},
		{"hostname with dots accepted", "122", "hostname: teleport-db\n", "/lxc/122/teleport-db"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.ctid != "" {
				writeLxcConf(t, dir, tc.ctid, tc.conf)
			}
			withLxcConfDir(t, dir)
			if got := lxcWorkloadId(tc.ctid); got != tc.want {
				t.Errorf("lxcWorkloadId(%q) = %q, want %q", tc.ctid, got, tc.want)
			}
		})
	}
}

func TestLxcHostnameNegativeCacheIsProcessLifetime(t *testing.T) {
	dir := t.TempDir()
	withLxcConfDir(t, dir)
	if got := lxcWorkloadId("120"); got != "/lxc/120" {
		t.Fatalf("first call = %q, want /lxc/120", got)
	}
	// conf appears afterwards: documented behavior is that the miss stays
	// cached until agent restart, so ids never churn mid-flight.
	writeLxcConf(t, dir, "120", "hostname: latecomer\n")
	if got := lxcWorkloadId("120"); got != "/lxc/120" {
		t.Errorf("negative result should stay cached, got %q", got)
	}
}
