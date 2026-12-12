---
name: Go Verify
description: Verify the mcp-desync Go module after changes with gofmt, build, vet, and tests under Go 1.27
---

# Go Verify

Run these checks from the repository root after changing Go code.

## Toolchain

The module declares `go 1.27` in `go.mod`. With the default `GOTOOLCHAIN=auto`,
the Go command downloads a matching toolchain on first use. Confirm the
effective version with:

```sh
go version
```

## Checks

1. Formatting: `gofmt -l .` must print no files. Fix with `gofmt -w <paths>`.
2. Compile: `go build ./...` must exit 0.
3. Static analysis: `go vet ./...` must print nothing.
4. Tests: `go test ./...` must exit 0. This scaffold has no tests yet, so the
   command should report packages with no test files rather than failures.
5. Review `git diff` before committing.

## Scaffold acceptance

- `go build ./...` succeeds.
- `go vet ./...` is silent.
- Every `internal/` package has a compiling `doc.go`.
- `go run ./cmd/mcp-desync` prints `mcp-desync: not yet implemented` and exits 0.
- `reports/*.sarif` is ignored while `reports/README.md` is tracked.
