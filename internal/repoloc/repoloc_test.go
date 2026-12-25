package repoloc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocate_ExplicitFlagWins(t *testing.T) {
	flagRoot := makeRepoRoot(t)
	envRoot := makeRepoRoot(t)
	t.Setenv("MCP_DESYNC_REPO", envRoot)

	// walk would also find something else if cwd were inside envRoot; flag must win.
	chdir(t, envRoot)

	got, err := Locate(flagRoot)
	if err != nil {
		t.Fatalf("Locate() error = %v", err)
	}
	if got != flagRoot {
		t.Fatalf("Locate() = %q, want explicit flag root %q", got, flagRoot)
	}
}

func TestLocate_EnvWinsOverWalk(t *testing.T) {
	envRoot := makeRepoRoot(t)
	walkRoot := makeRepoRoot(t)
	nested := filepath.Join(walkRoot, "a", "b", "c")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	chdir(t, nested)
	t.Setenv("MCP_DESYNC_REPO", envRoot)

	got, err := Locate("")
	if err != nil {
		t.Fatalf("Locate() error = %v", err)
	}
	if got != envRoot {
		t.Fatalf("Locate() = %q, want env root %q", got, envRoot)
	}
}

func TestLocate_WalkFindsGoWorkSeveralLevelsUp(t *testing.T) {
	root := makeRepoRoot(t)
	nested := filepath.Join(root, "targets", "go-current", "deep", "subdir")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	chdir(t, nested)
	t.Setenv("MCP_DESYNC_REPO", "")

	got, err := Locate("")
	if err != nil {
		t.Fatalf("Locate() error = %v", err)
	}
	if got != root {
		t.Fatalf("Locate() = %q, want walk root %q", got, root)
	}
}

func TestLocate_ErrorWhenNoneResolve(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "x", "y")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	chdir(t, nested)
	t.Setenv("MCP_DESYNC_REPO", "")

	_, err := Locate("")
	if err == nil {
		t.Fatal("Locate() error = nil, want clear error")
	}
	msg := err.Error()
	for _, want := range []string{"could not locate the mcp-desync repo checkout", "--repo-root", "MCP_DESYNC_REPO"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q missing %q", msg, want)
		}
	}
}

func TestLocate_ExplicitFlagMissingGoWork(t *testing.T) {
	t.Setenv("MCP_DESYNC_REPO", "")
	dir := t.TempDir()
	_, err := Locate(dir)
	if err == nil {
		t.Fatal("Locate() error = nil, want validation error")
	}
	if !strings.Contains(err.Error(), "missing go.work") {
		t.Fatalf("error = %q, want missing go.work", err.Error())
	}
}

func makeRepoRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.work"), []byte("go 1.27.5\n"), 0o644); err != nil {
		t.Fatalf("write go.work: %v", err)
	}
	return root
}

func chdir(t *testing.T, dir string) {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir %s: %v", dir, err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(orig); err != nil {
			t.Fatalf("restore cwd %s: %v", orig, err)
		}
	})
}
