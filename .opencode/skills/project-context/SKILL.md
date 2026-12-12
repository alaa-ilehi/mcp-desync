---
name: MCP Desync Project Context
description: Load the mcp-desync mission, architecture, safety boundary, and repository layout before changing this project
---

# MCP Desync Project Context

## Mission

`mcp-desync` is a differential conformance and desync-detection harness for the
Model Context Protocol (MCP). It looks for requests that different MCP
implementations, or a server and a security gateway in front of it, interpret
differently: request-smuggling-shaped bugs for MCP.

## Engines

- **Engine A** (`internal/genjsonrpc`): generates JSON-RPC messages, including
  boundary-case and adversarial MCP requests.
- **Engine B**: an independent fuzzing engine that mutates protocol sequences
  and state transitions.

The engines are intentionally independent so their coverage does not collapse
into a single strategy.

## Supporting packages

- `internal/oracle`: canonical request tuple and four-tier disagreement classifier.
- `internal/minimizer`: AST-based delta-debugging minimizer for failing inputs.
- `internal/gateway`: reference MCP gateway enforcing `Mcp-Name`/body agreement.
- `internal/idp`: mock OIDC-style identity provider.

## Safety boundary

This is a research and testing tool. It only targets the pinned, self-hosted
reference servers and gateway shipped with the repository. Never point it at
third-party production MCP servers, and never use it to scan systems the
operator does not own or control.

## Repository layout

- `cmd/mcp-desync`: CLI entrypoint.
- `internal/`: future harness packages, each documented by `doc.go`.
- `targets/`: pinned reference server builds.
- `calibration/`: synthetic seeded-bug fixtures for detection-rate measurement.
- `reports/`: generated SARIF output.

## Current phase

Scaffold only. There is no fuzzing, parsing, networking, or oracle logic yet.
Do not add those features without an explicit task.
