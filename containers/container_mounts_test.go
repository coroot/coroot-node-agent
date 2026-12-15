package containers

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/coroot/coroot-node-agent/proc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMountsTestContainer(pids ...uint32) *Container {
	c := &Container{
		processes:  map[uint32]*Process{},
		mounts:     map[string]proc.MountInfo{},
		seenMounts: map[uint64]string{},
	}
	for _, pid := range pids {
		c.processes[pid] = &Process{Pid: pid}
	}
	return c
}

func setMountInfo(t *testing.T, f func(pid uint32) map[string]proc.MountInfo) {
	orig := getMountInfo
	getMountInfo = f
	t.Cleanup(func() { getMountInfo = orig })
}

// openForWrite opens a file for writing and returns the mount ID that
// /proc/self/fdinfo reports for it.
func openForWrite(t *testing.T) (uint64, string) {
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "data"), os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	t.Cleanup(func() { f.Close() })
	info := proc.GetFdInfo(uint32(os.Getpid()), uint64(f.Fd()))
	require.NotNil(t, info)
	require.NotEmpty(t, info.MntId)
	return uint64(f.Fd()), info.MntId
}

// A mount that one mountinfo read misses, for example from a process that
// is exiting, is dropped from c.mounts. The next file open on that mount
// must add it again.
func TestDroppedMountIsAddedAgainOnFileOpen(t *testing.T) {
	pid := uint32(os.Getpid())
	fd, mntId := openForWrite(t)
	const mnt = 0xffff8880deadbeef // the vfsmount address the eBPF event carries

	c := newMountsTestContainer(pid)
	c.onFileOpen(pid, fd, mnt, false)
	require.Contains(t, c.mounts, mntId)

	setMountInfo(t, func(uint32) map[string]proc.MountInfo {
		return map[string]proc.MountInfo{"1": {MajorMinor: "0:1", MountPoint: "/"}}
	})
	c.getMounts()
	require.NotContains(t, c.mounts, mntId)
	getMountInfo = proc.GetMountInfo

	c.onFileOpen(pid, fd, mnt, false)
	assert.Contains(t, c.mounts, mntId, "the mount was not added again after a file open")
}

// A mount is kept while any of the container's processes still has it.
func TestMountKeptWhileAnyProcessHasIt(t *testing.T) {
	volume := proc.MountInfo{MajorMinor: "259:2", MountPoint: "/data"}
	c := newMountsTestContainer(1, 2, 3)
	c.mounts["100"] = volume
	c.seenMounts[0xa] = "100"

	setMountInfo(t, func(pid uint32) map[string]proc.MountInfo {
		switch pid {
		case 1:
			return nil // the process is gone
		case 2:
			return map[string]proc.MountInfo{"1": {MajorMinor: "0:1", MountPoint: "/"}}
		}
		return map[string]proc.MountInfo{"100": volume}
	})
	for i := 0; i < 20; i++ { // c.processes is iterated in random order
		c.refreshMounts()
		require.Equal(t, map[string]proc.MountInfo{"100": volume}, c.mounts)
		require.Equal(t, map[uint64]string{0xa: "100"}, c.seenMounts)
	}
}

// A mount that no process has any more is dropped, and so is its seenMounts
// entry. When no mountinfo can be read, nothing changes.
func TestRefreshMounts(t *testing.T) {
	volume := proc.MountInfo{MajorMinor: "259:2", MountPoint: "/data"}
	moved := proc.MountInfo{MajorMinor: "259:3", MountPoint: "/data"}

	c := newMountsTestContainer(1)
	c.mounts["100"] = volume
	c.mounts["200"] = volume
	c.seenMounts[0xa] = "100"
	c.seenMounts[0xb] = "200"

	setMountInfo(t, func(uint32) map[string]proc.MountInfo { return nil })
	c.refreshMounts()
	assert.Len(t, c.mounts, 2)
	assert.Len(t, c.seenMounts, 2)

	setMountInfo(t, func(uint32) map[string]proc.MountInfo {
		return map[string]proc.MountInfo{"200": moved}
	})
	c.refreshMounts()
	assert.Equal(t, map[string]proc.MountInfo{"200": moved}, c.mounts)
	assert.Equal(t, map[uint64]string{0xb: "200"}, c.seenMounts)
}
