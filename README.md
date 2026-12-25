# mcp-desync

Differential testing for MCP implementations and gateways: does everyone
agree on what a request means?

The MCP spec mirrors request fields into HTTP headers so gateways can route
without parsing the body. That gives each request two descriptions — one a
gateway trusts, one the backend executes. Same shape of problem that caused
HTTP request smuggling in earlier infrastructure.

<!-- SCREENSHOT: terminal showing the banner + mcp-desync run output -->
![mcp-desync banner and run output](docs/images/banner-run.png)

## What it does

**Engine A** sends 35 body-only JSON-RPC mutations to the Go and Python
reference SDK servers and compares their normalized observations,
minimizing any semantic-or-higher disagreement to its smallest reproducer.

**Engine B** sends 18 `Mcp-Name`/`Mcp-Method` header-vs-body cases through
the reference gateway and compares the gateway's decision against the
backend's actual execution — mismatches, duplicate header values, and
independent-enforcement checks for each header.

## Calibration

<!-- SCREENSHOT: mcp-desync calibrate output showing CVE-2026-27896
     PASS and the seeded-bug detection rate -->
![mcp-desync calibrate output](docs/images/calibrate-output.png)

Before either engine runs, `calibrate` reproduces CVE-2026-27896 against a
known-vulnerable SDK build and confirms a patched build no longer has it,
then runs 14 synthetic seeded bugs and reports how many it catches
(currently 14/14). This proves the detector works against known cases — it
is not a measure of general accuracy. `run` calibrates first and stops if
the CVE fixture fails.

## Install

```sh
go install ./cmd/mcp-desync
```

Add `$(go env GOBIN)` or `$(go env GOPATH)/bin` to `PATH`.

The Python reference target needs Python 3.14.11:

```sh
uv python install 3.14.11
cd targets/python-current
uv sync --python 3.14.11
cd ../..
```

## Run

Managed (generates its own key, starts everything):

```sh
mcp-desync run
```

Manual (you control each step — useful for debugging a single engine):

```sh
eval "$(mcp-desync keygen)"
mcp-desync calibrate
mcp-desync enginea
mcp-desync engineb
```

From outside the checkout:

```sh
mcp-desync run --repo-root /path/to/mcp-desync
# or
MCP_DESYNC_REPO=/path/to/mcp-desync mcp-desync calibrate
```

Default ports: Go `8081`, Python `8082`, gateway `8080`. If a default is
busy, `mcp-desync` picks an available port automatically and reports which
one it used; explicit `--go-port`/`--python-port`/`--gateway-port` flags
always take precedence.

Color is automatic on a terminal, off when piped or when `NO_COLOR` is set,
and can be forced off with `--plain`.

```text
Tier: security
Label: numeric-id/float-5.0
Targets: go-current, python-current
Summary: enginea: go-current vs python-current (authorization)
```

## Pinned versions

| Component | Version |
| --- | --- |
| Go toolchain | `go1.27.5` |
| Go MCP SDK (reference target) | `v1.8.0` |
| Go MCP SDK (calibration) | `v1.3.0` vulnerable / `v1.3.1` patched |
| Python | `3.14.11` |
| Python MCP SDK | `2.4.1` |
| Lipgloss | `v2.1.1` |

## Scope

Not covered: SSE framing fuzzing, barrier-synchronized concurrent ID
collisions (CVE-2026-25536's bug class), duplicate raw HTTP headers beyond
`Mcp-Name`/`Mcp-Method`, and Content-Length/Transfer-Encoding conflicts.

TypeScript SDK: not a target. Its v2 line is stable, but adding it needs an
authenticated HTTP adapter, Ed25519 token verification (Node's built-in
`crypto` supports this), and a decision on how Engine B compares a third
backend — Engine A already compares targets pairwise and would extend more
directly.

## Ethics

`run` and the manual flow use only the reference servers and gateway
included in this repo. The target/gateway URL flags exist for test setups
you control — never point them at a third-party or production MCP server.

## Architecture

| Package | Role |
| --- | --- |
| `oracle` | Normalizes observations, classifies disagreements |
| `genjsonrpc` | Generates Engine A request mutations |
| `enginea` | Probes the Go and Python targets, compares results |
| `engineb` | Exercises mirrored-header behavior through the gateway |
| `gateway` | Reference MCP gateway, header enforcement |
| `idp` | Issues and verifies shared Ed25519 tokens |
| `minimizer` | Reduces a finding to its smallest reproducer |
| `sarif` | Writes CI-compatible SARIF reports |
| `style` | Terminal output (banner, tables, color) |
| `repoloc` | Locates the repo checkout when installed to PATH |

## CI

Both engines accept `--sarif <name>`; `run` writes both reports to
`reports/` automatically.
