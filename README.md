# mcp-desync

`mcp-desync` is a differential conformance and desync-detection harness for the
Model Context Protocol (MCP). It drives body-mutation and header/body-mismatch
engines against pinned, self-hosted reference MCP servers (Go and Python SDKs)
and a reference gateway, normalizes their observations, and classifies
cross-implementation disagreements to surface request-smuggling-shaped bugs.

**Ethics / safety boundary (research tool):** this repository is for testing and
research on systems the operator owns and controls. It only targets the
reference servers and gateway that ship in this repo and run locally under the
operator's control. **Do not point it at third-party or production MCP servers,
and do not use it to scan systems you do not own.**

_Status as of 2026-12-25._

## One command (end to end)

From inside the repo checkout (no flag needed; the directory-walk finds `go.work`):

```sh
go run ./cmd/mcp-desync run
```

After installing the binary, you can run it from any directory by pointing it at
the repo checkout (explicit flag wins; `MCP_DESYNC_REPO` also works):

```sh
go install ./cmd/mcp-desync@latest   # or: go install ./cmd/mcp-desync
cd /tmp
mcp-desync run --repo-root /path/to/mcp-desync
# or:
MCP_DESYNC_REPO=/path/to/mcp-desync mcp-desync run
```

`run` generates a fresh throwaway Ed25519 key pair, starts `go-current`,
`python-current`, and the reference gateway as managed subprocesses (with
`MCP_IDP_PUBLIC_KEY` set), waits for health via a real probe, then runs
calibration + Engine A + Engine B in sequence. It writes
`reports/enginea.sarif` and `reports/engineb.sarif` (SARIF 2.1.0), prints a
per-tier finding summary per engine, and cleanly shuts everything down on exit
(including Ctrl-C/SIGINT).

## Output

Commands keep reports on stdout and incidental progress messages on stderr.
Engine A and Engine B findings use a rounded-border table with Tier, Label,
Targets, and Summary columns. Lipgloss adapts styling to the terminal and
honors `NO_COLOR`; pass `--plain` before or after a command to force unstyled
output. The combined `run` command starts with a compact framed banner.
Engine B's console summaries show the disagreement and authorization results,
not full response payloads; SARIF remains independent of console presentation.

```text
╭────────────────────╮
│  mcp-desync · run  │
╰────────────────────╯

mcp-desync · enginea
╭──────────┬──────────────────────┬────────────────────────────┬──────────────────────────╮
│ Tier     │ Label                │ Targets                    │ Summary                  │
├──────────┼──────────────────────┼────────────────────────────┼──────────────────────────┤
│ security │ duplicate-key/first  │ go-current, python-current │ enginea: targets differ  │
╰──────────┴──────────────────────┴────────────────────────────┴──────────────────────────╯
```

### Prerequisites (the only manual steps)

- **Go** `>= 1.27.5` available. The module/workspace pins `go 1.27.5` and
  `toolchain go1.27.5` (`go.mod` / `go.work`); with default `GOTOOLCHAIN=auto`
  Go will auto-download `go1.27.5` if needed.
- **Python 3.14.11** plus the pinned venv for the Python reference target (one
  time):

```sh
cd targets/python-current
uv python install 3.14.11
uv sync --python 3.14.11
cd ../..
```

No manual key generation or manual server startup is needed for `run`.

## What Engine A covers

Engine A is **body-only JSON-RPC mutation** against the pinned Go and Python
reference targets over HTTP. It compares the canonical observation each target
forms (method, tool name, normalized args/arg hash, request id, auth outcome,
normalized execution result, extraction-failed flag) and classifies
disagreements (`none`/`syntactic`/`semantic`/`security`/`exploitable`).

- Mutations (`internal/genjsonrpc`, 35 generated cases): `duplicate-key` (5),
  `case`/ASCII method+name variants (7), `unicode` confusables (9, including
  `ſ`/Kelvin and full-width digits), `numeric-id` precision/typing (5), `batch`
  (3), `malformed` JSON (6, including trailing-data-after-root and BOM/control
  cases).
- Normalization before comparison: strips SSE event framing, sorts JSON keys
  recursively, preserves numeric literals, canonicalizes JSON embedded in tool
  text content, drops a false `isError` default and volatile `_meta.serverInfo`,
  orders batch payloads by content, and flags non-extractable responses.
- Minimization: findings at >= semantic are reduced to a smaller reproducer
  (structure-aware ddmin, strict `== original tier` predicate, bounded budget).
- Deliberate scope limit: Engine A omits `MCP-Protocol-Version`, `Mcp-Method`,
  and `Mcp-Name` headers so header/body interplay is not conflated with body
  parsing (that is Engine B).

### Engine A calibration status (real numbers)

- **Synthetic seeded-bug suite** (`calibration/seeded-bugs`, deterministic, no
  network): **14/14 seeded bugs detected (100.0%)** across the 35 generated
  cases. Covers case-insensitive method/name, first/last duplicate-key wins,
  string/float id coercion, `ſ` Unicode case-fold, non-ASCII/Kelvin key
  acceptance, batch first-element truncation, trailing-comma/BOM/control-char
  tolerance, trailing-data-after-root ignored, and full-width-digit
  normalization. Two gaps that were previously documented (trailing data after
  root; full-width digit normalization) are now covered by generator cases.
  Reproduce: `go run ./calibration/seeded-bugs/cmd/report`.
- **Real CVE calibration**: **CVE-2026-27896** (go-sdk JSON-RPC method/name
  case-folding / `ſ` param-key confusion) is reproduced as a security-tier
  disagreement (`calibration/go-cve-2026-27896`, vulnerable v1.3.0 vs patched
  v1.3.1). The generator carries the exact calibration bodies byte-identically.
- Honest note: calibration is this synthetic suite plus one real CVE fixture; it
  measures detection of known bug classes, not proof of absence of bugs.

## What Engine B covers (MVP)

Engine B targets the two required mirrored headers: **`Mcp-Name` vs
`params.name`** and **`Mcp-Method` vs `method`**. It sends header/body pairs
(derived from the canonical `tools/call` / `echo_a` request) through the real
reference gateway and also probes the backend directly as a ground-truth side
observation. Its corpus has 18 cases: eight for each header and two independent
cross-header cases.

- Covered cases for each header: matching; mismatched both directions; case-
  variant header names; missing header; and duplicate values (first-value-wins
  as observed through Go `net/http`). Two additional cases keep one mirrored
  pair matching while the other mismatches, verifying the checks independently.
- **Gateway gap corrected 2026-12-25:** the Day 1 gateway checked
  `Mcp-Name == params.name` but did not check `Mcp-Method == method`. This was
  an unintentional enforcement gap present from Day 1 until this fix, not a
  previously deferred scope item. The gateway now rejects a present
  `Mcp-Method` that disagrees with the JSON-RPC method and still forwards it
  unchanged when absent.
- Regression guard: the mismatched case is asserted **BLOCKED** (gateway rejects;
  no `CANARY_TOOL_B` end-to-end) so the harness would catch a weakened gateway.
- A finding is exploitable only when the gateway forwarded as `echo_a` but the
  end-to-end response contains `CANARY_TOOL_B` (canary-based, via the oracle).
- Minimization is deferred for Engine B (the header/body surface is small and
  fixed).

### Explicitly deferred (not implemented)

- Duplicate raw HTTP headers beyond Go `net/http` client/header-map behavior
  (only first-value / duplicate-value cases are observed).
- `Content-Length` / `Transfer-Encoding` conflicts.
- SSE framing fuzzing.
- Concurrent ID-collision reproduction of **CVE-2026-25536** (bug-class
  reproduction, not an exploit).
- **TypeScript SDK support** — recommend adding a v2 target after approval.
  npm lists [`server`](https://www.npmjs.com/package/@modelcontextprotocol/server)
  and [`client`](https://www.npmjs.com/package/@modelcontextprotocol/client)
  at 2.6.0 (Node `>=20`); [v2 docs](https://ts.sdk.modelcontextprotocol.io/v2/)
  call it stable. The [release notes](https://github.com/modelcontextprotocol/typescript-sdk/releases/tag/v2.6.0)
  mark extensions experimental; avoid them in the target.
- Node's built-in [crypto](https://nodejs.org/api/crypto.html#asymmetric-key-types)
  supports Ed25519, but an authenticated adapter and matching token validation
  are still needed. Engine A already compares all pairs; run Engine B against
  each backend separately. No Node version is pinned here (installed: `v26.14.0`).
- Engine B minimization and full transport/header-fuzzing.

## Pinned versions / security notes

| Component | Pin | Notes |
| --- | --- | --- |
| Go toolchain | `go1.27.5` (`go` directive + `toolchain go1.27.5` in `go.mod`/`go.work`) | Patches the pre-1.27.5 JSON parser allocation issue relevant to differential JSON parsing (CVE-2026-97050 class). |
| Go MCP SDK (targets/go-current) | `github.com/modelcontextprotocol/go-sdk v1.8.0` | reference target |
| Go MCP SDK (CVE-2026-27896 fixture) | vulnerable `v1.3.0` / patched `v1.3.1` | calibration only |
| Python | `3.14.11` (`.python-version`, `requires-python`) | uv-managed |
| Python `mcp` | `2.4.1` (uv-locked; confirmed latest 2026-12-25) | reference target |
| Python `cryptography` | `51.0.1` (uv-locked) | token verification |
| Python `pytest` | `9.2.0` (uv-locked) | tests |

- **DNS rebinding protection (CVE-2026-34742):** the pinned Go SDK v1.8.0
  enables localhost `Host` validation by default in `StreamableHTTPHandler`
  ([source](https://github.com/modelcontextprotocol/go-sdk/blob/v1.8.0/mcp/streamable.go);
  [advisory](https://github.com/advisories/GHSA-xw59-hvm2-8pj6); fixed upstream
  in v1.4.0). This does not validate `Origin` by default: `CrossOriginProtection`
  is a separate opt-in. `go-current` additionally
  enforces an exact `Origin` allowlist
  (`http(s)://127.0.0.1:<port>`) before auth; that check is not a patch for a
  vulnerability present in the pinned SDK.
- **Auth model:** shared Ed25519 key (`MCP_IDP_PUBLIC_KEY`; targets verify,
  harness signs). Revocations supported via `MCP_IDP_REVOKED_JTIS` (Python).
- **Python SDK upgrade check (2026-12-25):** the unchanged `test_server.py`
  passes 8/8 on `mcp==2.4.1`. Engine A still runs 36 cases with the same tier
  totals (none=9, syntactic=0, semantic=15, security=12, exploitable=0), but
  `numeric-id/float-5.0` moved from semantic to security and `numeric-id/null`
  moved from security to semantic. These malformed-ID changes align with the new
  `check_request_id` validation in the [2.4.0 legacy Streamable HTTP parser](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.4.0);
  they are not the duplicate Host/Origin change. The [2.4.1 decoder change](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.4.1)
  applies to modern Streamable HTTP bodies; the legacy parser already used
  `pydantic_core.from_json()` in 2.3.0. In the pre-expansion 8-case Engine B
  comparison, findings were unchanged (syntactic=5, security=3); a separate
  direct Python probe of duplicate `Mcp-Name` headers returned HTTP 400 on both
  2.3.0 and 2.4.1.

## Manual / advanced commands

`run`, `calibrate`, `enginea`, and `engineb` locate repo-relative resources in
this order: `--repo-root <path>` (validated by `<path>/go.work`), then
`MCP_DESYNC_REPO`, then walking upward from the current working directory to a
`go.work` (like git). If none resolve, the command errors with guidance (no
silent fallback). `keygen` needs no repo checkout.

```sh
# generate/apply a throwaway key (for manual runs)
eval "$(go run ./cmd/mcp-desync keygen)"

# start targets + gateway manually (three terminals)
(cd targets/go-current && GOWORK=off MCP_IDP_PUBLIC_KEY="$MCP_IDP_PUBLIC_KEY" go run . -port 8081)
(cd targets/python-current && MCP_IDP_PUBLIC_KEY="$MCP_IDP_PUBLIC_KEY" .venv/bin/python server.py --port 8082)
go run ./cmd/mcp-desync gateway -listen 127.0.0.1:8080 -backend http://127.0.0.1:8081/mcp

# run engines individually (require running targets/gateway as above)
go run ./cmd/mcp-desync enginea                       # from inside the repo (walk finds it)
go run ./cmd/mcp-desync engineb --repo-root /path/to/mcp-desync -gateway http://127.0.0.1:8080 -backend http://127.0.0.1:8081
MCP_DESYNC_REPO=/path/to/mcp-desync mcp-desync enginea

# calibration (standalone; works from outside the repo with --repo-root / env)
go run ./cmd/mcp-desync calibrate
mcp-desync calibrate --repo-root /path/to/mcp-desync
MCP_DESYNC_REPO=/path/to/mcp-desync mcp-desync calibrate
```

## Tests

```sh
go test ./...
go test -tags=integration ./internal/engineA/...
go test -tags=integration ./internal/engineB/...
(cd targets/go-current && GOWORK=off go test ./...)
(cd targets/python-current && .venv/bin/python -m pytest test_server.py)
```

SARIF reports are written under `reports/` (`enginea.sarif`, `engineb.sarif`);
the schema is documented in `reports/README.md`.
