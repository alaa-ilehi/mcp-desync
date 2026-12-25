# mcp-desync

`mcp-desync` tests whether MCP implementations and gateways interpret a request
consistently. The spec mirrors request fields into HTTP headers for gateway
routing, giving the same request two sources of truth—a shape associated with
HTTP request smuggling.

<!-- SCREENSHOT: terminal showing the banner + mcp-desync run output -->
![mcp-desync banner and run output](docs/images/banner-run.png)

## What it actually does

**Engine A** sends 35 body-only JSON-RPC mutations to the Go and Python
reference SDK servers, then compares their normalized observations. It
minimizes semantic and higher-tier disagreements.

**Engine B** sends 18 `Mcp-Name` and `Mcp-Method` header/body cases through the
reference gateway and compares gateway and backend observations. Its cases
include mismatches, duplicate values, and independent checks of both headers.

## Calibration, stated honestly with real numbers

<!-- SCREENSHOT: mcp-desync calibrate output showing CVE-2026-27896
     PASS and the seeded-bug detection rate -->
![mcp-desync calibrate output](docs/images/calibrate-output.png)

The CVE-2026-27896 fixture passes, and the synthetic calibration detects 14 of
14 seeded behaviors. These results show coverage of those specific known cases,
not general detection accuracy. The integrated `run` performs calibration
before the engines and stops if the CVE fixture fails.

## Install and run

From the checkout:

```sh
go install ./cmd/mcp-desync
```

Add `$(go env GOBIN)` or `$(go env GOPATH)/bin` to `PATH`. The Python reference
target needs Python 3.14.11 and its pinned environment:

```sh
uv python install 3.14.11
cd targets/python-current
uv sync --python 3.14.11
cd ../..
```

For manual target runs, generate and apply local key exports, then calibrate;
start the reference servers and gateway before running either engine:

```sh
eval "$(mcp-desync keygen)"
mcp-desync calibrate
mcp-desync enginea
mcp-desync engineb
```

For the managed run, which creates its own key and starts the services:

```sh
mcp-desync run
```

From outside the checkout, pass `--repo-root` or set `MCP_DESYNC_REPO`:

```sh
mcp-desync run --repo-root /path/to/mcp-desync
MCP_DESYNC_REPO=/path/to/mcp-desync mcp-desync calibrate
```

Default listener ports are Go `8081`, Python `8082`, and gateway `8080`; busy
omitted defaults fall back and report the selected port. Explicit port flags
are unchanged. Color is automatic in a terminal, disabled when piped or when
`NO_COLOR` is set, and can be forced off with `--plain`.

Example output:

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
| Go MCP SDK (calibration) | `v1.3.0` vulnerable, `v1.3.1` patched |
| Python | `3.14.11` |
| Python MCP SDK | `2.4.1` |
| Lipgloss | `v2.1.1` |

## Scope and deliberate deferrals

Not covered yet: SSE framing fuzzing; barrier-synchronized concurrent ID
collisions in the CVE-2026-25536 bug class; duplicate raw HTTP headers beyond
`Mcp-Name` and `Mcp-Method`; and `Content-Length`/`Transfer-Encoding` conflicts.

The TypeScript SDK is not a target. The latest evaluation found its v2 line
stable, but a target still needs an authenticated HTTP adapter, Ed25519 token
verification, and a decision on how Engine B should compare a third backend.
Engine A already compares configured targets pairwise; Node's built-in crypto
supports Ed25519.

## Ethics / scope boundary

`run` uses only the self-hosted reference servers and gateway included here.
Standalone URL options are for controlled test setups; do not use them against
third-party or production MCP servers.

## Architecture

- `oracle` — normalizes observations and classifies disagreements.
- `genjsonrpc` — generates Engine A request mutations.
- `enginea` (`internal/engineA`) — probes the Go and Python targets and compares results.
- `engineb` (`internal/engineB`) — exercises mirrored-header behavior through the gateway.
- `gateway` — reference MCP gateway and header enforcement.
- `idp` — issues and verifies shared Ed25519 tokens.
- `minimizer` — reduces reproducing requests.
- `sarif` — writes CI-compatible SARIF reports.
- `style` — shared terminal styles and output components.
- `repoloc` — locates the repository checkout.

## CI / SARIF

Engine A and Engine B accept `--sarif <name>` for reports under `reports/`.
The managed `run` command writes both engine reports automatically.
