package repoloc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const envRepo = "MCP_DESYNC_REPO"

const notFoundMessage = "mcp-desync: could not locate the mcp-desync repo checkout. Pass --repo-root <path>, set MCP_DESYNC_REPO=<path>, or run this command from inside (or under) the repo checkout."

// Locate resolves the mcp-desync repository root.
//
// Resolution order (first match wins):
//  1. explicitFlag, if non-empty
//  2. MCP_DESYNC_REPO environment variable, if set
//  3. walk upward from the current working directory looking for a go.work file
//
// Explicit flag and env values are validated by checking that <path>/go.work
// exists. A wrong or missing value returns a clear error; there is no silent
// fallback.
func Locate(explicitFlag string) (string, error) {
	if strings.TrimSpace(explicitFlag) != "" {
		return validateRoot(explicitFlag, "--repo-root")
	}
	if v := strings.TrimSpace(os.Getenv(envRepo)); v != "" {
		return validateRoot(v, envRepo)
	}
	root, ok, err := walkUpFromCWD()
	if err != nil {
		return "", err
	}
	if ok {
		return root, nil
	}
	return "", errors.New(notFoundMessage)
}

func validateRoot(path, source string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("%s: resolve %q: %w", source, path, err)
	}
	abs = filepath.Clean(abs)
	marker := filepath.Join(abs, "go.work")
	info, err := os.Stat(marker)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%s: %s is not an mcp-desync repo root (missing go.work)", source, abs)
		}
		return "", fmt.Errorf("%s: stat %s: %w", source, marker, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("%s: %s is not an mcp-desync repo root (%s is a directory)", source, abs, marker)
	}
	return abs, nil
}

func walkUpFromCWD() (string, bool, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", false, fmt.Errorf("get working directory: %w", err)
	}
	dir, err := filepath.Abs(cwd)
	if err != nil {
		return "", false, fmt.Errorf("resolve working directory %q: %w", cwd, err)
	}
	dir = filepath.Clean(dir)
	for {
		marker := filepath.Join(dir, "go.work")
		info, err := os.Stat(marker)
		if err == nil && !info.IsDir() {
			return dir, true, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", false, fmt.Errorf("stat %s: %w", marker, err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false, nil
		}
		dir = parent
	}
}
