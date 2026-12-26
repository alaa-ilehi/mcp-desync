# mcp-desync

A differential testing harness for MCP server implementations and MCP
gateways. It establishes whether independent implementations of the same
protocol, and the gateways placed in front of them, agree on what a given
request authorizes and executes.

The MCP transport spec requires certain request fields (the tool name, the
method) to be duplicated into HTTP headers, so a gateway can make a
routing or authorization decision without parsing the JSON-RPC body. This
means a single request carries two independent encodings of its own
intent: the header a gateway reads, and the body a backend parses and
executes. When those two encodings are built, parsed, or normalized
differently, the gateway's decision and the backend's execution can
diverge. mcp-desync exists to find and prove cases where they do.

![mcp-desync banner and run output](docs/images/banner-run.png)

```
+------------------+     +---------------------------+
|                  |     | Engine A: Go SDK,         |
|                  |---->| Python SDK (direct,       |--+
|     Mutation     |     | stdio)                    |  |     +------------+     +------------+     +--------------------+     +--------+
|     Generator    |     |                           |---->   | Oracle     |---->| Minimizer  |---->|  Calibration Gate  |---->| Report |
|                  |     +---------------------------+  |     +------------+     +------------+     +--------------------+     +--------+
|                  |---->| Engine B: Gateway,        |--+
|                  |     | Backend (Streamable HTTP) |
+------------------+     +---------------------------+
```


## How it works

mcp-desync models every observed request as a structured tuple: protocol
version, method, tool name, parsed argument set, and the authorization
outcome and execution result reported by whichever target produced it.
Two observations of what should be the same logical request are compared
field by field, and classified into one of four tiers:

- **Syntactic**: the parsed values agree, but the two targets disagree on
  how to represent them (whitespace, key ordering, numeric formatting).
- **Semantic**: the parsed method, tool name, or arguments actually
  differ between targets, but authorization and execution outcomes do not
  diverge as a result.
- **Security**: authorization outcomes differ for what is meant to be the
  same request. One target permits it, another denies it.
- **Exploitable**: confirmed by canary injection. A uniquely tagged
  argument value is traced through to the execution result, proving that
  one target actually ran an operation the other target's decision did
  not account for, rather than merely disagreeing on paper.

Only the last tier is reported as a finding. Everything above syntactic is
reduced by a minimizer before being reported: the harness repeatedly
strips fields from the triggering request and replays it, keeping the
smallest input that still reproduces the same classification.

### Engine A

Generates 35 mutations of a body-only JSON-RPC request (duplicate keys,
conflicting numeric encodings, unicode normalization edge cases, malformed
batch structures) and sends each to the Go reference SDK server and the
Python reference SDK server independently, over stdio, with no gateway in
the path. This isolates disagreements that originate in SDK parsing logic
itself.

### Engine B

Generates 18 cases that vary the relationship between the `Mcp-Name` and
`Mcp-Method` HTTP headers and the method/tool name actually encoded in the
JSON-RPC body: matching, mismatched, header present with no body
equivalent, duplicate header values, and cases that isolate whether each
header is enforced independently of the other. Each case is sent through
the reference gateway, and the gateway's authorization decision is
compared against what the backend behind it actually executes.

## Calibration

Before either engine runs, `calibrate` builds the Go reference SDK at a
version known to contain CVE-2026-27896 and confirms the harness
reproduces it, then builds the patched version and confirms the harness
reports it as resolved. It then runs 14 synthetic seeded bugs, planted
parsing and authorization defects with known, documented behavior, and
reports how many are detected (currently 14 of 14).

This step exists to bound what the harness's results mean. A tool that
has never demonstrated it can detect a defect with a known, published
identity has no basis for claiming it detected an unknown one. `run`
executes calibration first and halts before either engine if the CVE
fixture fails to reproduce.

## Install

```sh
go install ./cmd/mcp-desync
```

Add `$(go env GOBIN)` or `$(go env GOPATH)/bin` to `PATH`.

The Python reference target requires Python 3.14.11:

```sh
uv python install 3.14.11
cd targets/python-current
uv sync --python 3.14.11
cd ../..
```

## Run

Managed, generates its own signing key and starts every component:

```sh
mcp-desync run
```

Manual, for inspecting a single stage in isolation:

```sh
eval "$(mcp-desync keygen)"
mcp-desync calibrate
mcp-desync enginea
mcp-desync engineb
```

From outside the checkout:

```sh
mcp-desync run --repo-root /path/to/mcp-desync
```
or
```sh
MCP_DESYNC_REPO=/path/to/mcp-desync mcp-desync calibrate
```

Default ports are 8081 (Go target), 8082 (Python target), and 8080
(gateway). If a default port is already bound, mcp-desync selects an
available one automatically and reports which port it chose. Explicit
`--go-port`, `--python-port`, and `--gateway-port` flags override this
unconditionally.

Example finding, as reported to stdout:

```text
Tier: security
Label: numeric-id/float-5.0
Targets: go-current, python-current
Summary: enginea: go-current vs python-current (authorization)
```

## Pinned versions

| Component | Version |
| --- | --- |
| Go toolchain | go1.27.5 |
| Go MCP SDK, reference target | v1.8.0 |
| Go MCP SDK, calibration | v1.3.0 vulnerable, v1.3.1 patched |
| Python | 3.14.11 |
| Python MCP SDK | 2.4.1 |

## Scope

Not implemented: SSE response framing fuzzing, barrier synchronized
concurrent ID collision reproduction of CVE-2026-25536's bug class,
duplicate raw HTTP headers beyond `Mcp-Name` and `Mcp-Method`, and
Content-Length/Transfer-Encoding conflicts.

The TypeScript SDK is not currently a target. Its v2 line is stable as of
the last evaluation, but adding it would require an authenticated HTTP
adapter matching the SDK's own documented auth pattern, Ed25519 token
verification on the Node side (supported natively by Node's `crypto`
module), and a decision on how Engine B's pairwise comparison extends to
a third backend.

## Scope boundary

`run` and the manual flow operate exclusively against the reference
servers and gateway shipped in this repository. The target and gateway
URL flags exist to point the harness at your own controlled test
deployment of those same reference components. They are not intended for
and must not be pointed at a third party's production MCP server.

## Architecture

| Package | Responsibility |
| --- | --- |
| `oracle` | Builds the observation tuple, classifies disagreements |
| `genjsonrpc` | Generates Engine A's 35 request mutations |
| `enginea` | Runs the Go/Python SDK comparison |
| `engineb` | Runs the gateway/backend header comparison |
| `gateway` | Reference MCP gateway, header to body enforcement |
| `idp` | Issues and verifies the shared Ed25519 signing key |
| `minimizer` | Reduces a finding to its smallest reproducing input |
| `sarif` | Writes CI compatible SARIF reports |
| `style` | Terminal rendering: banner, tables, color handling |
| `repoloc` | Locates the repository checkout when installed to PATH |

## CI

Both engines accept `--sarif <name>` and write a report under `reports/`.
`run` produces both reports in a single invocation.
