package containers

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeFiles(t *testing.T, root string, files ...string) {
	for _, f := range files {
		p := filepath.Join(root, f)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, nil, 0o644))
	}
}

func TestDotNetAppHost(t *testing.T) {
	t.Run("apphost next to its dll and runtimeconfig", func(t *testing.T) {
		// The layout `dotnet publish` produces for an apphost, framework-dependent or
		// self-contained. Since .NET 10 the apphost no longer carries the
		// $ORIGIN/netcoredeps RUNPATH (dotnet/runtime#114512).
		root := t.TempDir()
		writeFiles(t, root, "app/Accounting", "app/Accounting.dll", "app/Accounting.runtimeconfig.json")
		assert.Equal(t, "Accounting", dotNetAppHost(root, "/app/Accounting"))
	})

	t.Run("dll without runtimeconfig", func(t *testing.T) {
		root := t.TempDir()
		writeFiles(t, root, "app/Accounting", "app/Accounting.dll")
		assert.Equal(t, "", dotNetAppHost(root, "/app/Accounting"))
	})

	t.Run("runtimeconfig without dll", func(t *testing.T) {
		root := t.TempDir()
		writeFiles(t, root, "app/Accounting", "app/Accounting.runtimeconfig.json")
		assert.Equal(t, "", dotNetAppHost(root, "/app/Accounting"))
	})

	t.Run("not a .NET binary", func(t *testing.T) {
		root := t.TempDir()
		writeFiles(t, root, "usr/bin/python3")
		assert.Equal(t, "", dotNetAppHost(root, "/usr/bin/python3"))
	})

	t.Run("the dotnet host itself", func(t *testing.T) {
		// `dotnet Accounting.dll` is matched by its command line instead.
		root := t.TempDir()
		writeFiles(t, root, "usr/share/dotnet/dotnet", "app/Accounting.dll", "app/Accounting.runtimeconfig.json")
		assert.Equal(t, "", dotNetAppHost(root, "/usr/share/dotnet/dotnet"))
	})
}
