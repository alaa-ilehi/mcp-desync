// Command mcp-desync runs the MCP desynchronization research harness.
//
// Subcommands:
//
//	keygen   print a throwaway Ed25519 key pair in shell-ready form
//	enginea  run Engine A body-only JSON-RPC mutations against live targets
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	enginea "github.com/alaa-ilehi/mcp-desync/internal/engineA"
	engineb "github.com/alaa-ilehi/mcp-desync/internal/engineB"
	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/idp"
	"github.com/alaa-ilehi/mcp-desync/internal/sarif"
)

const (
	privateKeyEnv = "MCP_IDP_PRIVATE_KEY"
	publicKeyEnv  = "MCP_IDP_PUBLIC_KEY"

	defaultGoURL     = "http://127.0.0.1:8081"
	defaultPythonURL = "http://127.0.0.1:8082"
)

const usageText = `mcp-desync: MCP desynchronization research harness

Usage:
  mcp-desync keygen
  mcp-desync run [-go-port 8081] [-python-port 8082] [-gateway-port 8080]
  mcp-desync gateway -listen 127.0.0.1:8080 -backend http://127.0.0.1:8081/mcp
  mcp-desync enginea [-go URL] [-python URL] [-sarif NAME]
  mcp-desync engineb [-gateway URL] [-backend URL] [-sarif NAME]

Commands:
  keygen    Generate a throwaway Ed25519 key pair and print shell exports.
  run       Start go-current, python-current, and the gateway, wait for
            health, run calibration + Engine A + Engine B, write SARIF
            reports, print a per-tier summary, then clean up.
  gateway   Run the reference gateway (used by "run"; requires MCP_IDP_PUBLIC_KEY).
  enginea   Run Engine A body-only JSON-RPC mutations against live targets.
  engineb   Run Engine B Mcp-Name header/body mismatch cases through the gateway.

Run "<command> -h" for flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "keygen":
		err = runKeygen(os.Stdout, os.Args[2:])
	case "run":
		err = runAll(os.Args[2:])
	case "gateway":
		err = runGateway(os.Args[2:])
	case "enginea":
		err = runEngineA(os.Args[2:])
	case "engineb":
		err = runEngineB(os.Args[2:])
	case "help", "-h", "--help":
		fmt.Fprint(os.Stdout, usageText)
		return
	default:
		fmt.Fprintf(os.Stderr, "mcp-desync: unknown command %q\n\n%s", os.Args[1], usageText)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp-desync: %v\n", err)
		os.Exit(1)
	}
}

// runKeygen prints a shared throwaway key pair. Engine A signs tokens with the
// private seed and both reference targets verify them with the public key.
func runKeygen(w io.Writer, args []string) error {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("keygen takes no arguments")
	}

	provider := idp.New()
	fmt.Fprintf(w, "export %s=%s\n", privateKeyEnv, provider.EncodedSeed())
	fmt.Fprintf(w, "export %s=%s\n", publicKeyEnv, provider.EncodedPublicKey())
	fmt.Fprintf(w, "# Apply with: eval \"$(mcp-desync keygen)\"\n")
	return nil
}

func runEngineA(args []string) error {
	flags := flag.NewFlagSet("enginea", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	goURL := flags.String("go", defaultGoURL, "base URL of the Go reference target")
	pythonURL := flags.String("python", defaultPythonURL, "base URL of the Python reference target")
	sarifOut := flags.String("sarif", "", "write SARIF 2.1.0 to reports/<name> (optional)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("enginea takes no positional arguments")
	}

	provider, err := providerFromEnv()
	if err != nil {
		return err
	}

	runner := &enginea.Runner{
		Targets: map[string]string{
			"go-current":     *goURL,
			"python-current": *pythonURL,
		},
		IDP: provider,
	}

	if err := preflight(runner, *goURL, *pythonURL); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "running Engine A against %s and %s\n", *goURL, *pythonURL)
	findings := runner.RunAll(genjsonrpc.GenerateAll())
	fmt.Print(enginea.Report(findings))
	if *sarifOut != "" {
		reportables := make([]sarif.Reportable, len(findings))
		for i := range findings {
			reportables[i] = findings[i]
		}
		if err := writeSARIF(*sarifOut, reportables); err != nil {
			return err
		}
	}
	return nil
}

func runEngineB(args []string) error {
	flags := flag.NewFlagSet("engineb", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	gatewayURL := flags.String("gateway", "http://127.0.0.1:8080", "base URL of the reference gateway")
	backendURL := flags.String("backend", defaultGoURL, "base URL of the backend target (direct side-probe)")
	sarifOut := flags.String("sarif", "", "write SARIF 2.1.0 to reports/<name> (optional)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("engineb takes no positional arguments")
	}

	provider, err := providerFromEnv()
	if err != nil {
		return err
	}

	runner := &engineb.Runner{GatewayURL: *gatewayURL, BackendURL: *backendURL, IDP: provider}
	fmt.Fprintf(os.Stderr, "running Engine B via gateway %s (backend side-probe %s)\n", *gatewayURL, *backendURL)
	findings := runner.RunAll(engineb.Generate())
	fmt.Print(engineb.Report(findings))
	if *sarifOut != "" {
		reportables := make([]sarif.Reportable, len(findings))
		for i := range findings {
			reportables[i] = findings[i]
		}
		if err := writeSARIF(*sarifOut, reportables); err != nil {
			return err
		}
	}
	return nil
}

func providerFromEnv() (*idp.IDP, error) {
	encodedSeed := strings.TrimSpace(os.Getenv(privateKeyEnv))
	if encodedSeed == "" {
		return nil, fmt.Errorf(`%s is not set

Generate a throwaway key pair and apply it to this shell:

  eval "$(go run ./cmd/mcp-desync keygen)"

Then start the reference target(s) with the exported %s, as shown in README.md.`, privateKeyEnv, publicKeyEnv)
	}
	provider, err := idp.NewFromEncodedSeed(encodedSeed)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", privateKeyEnv, err)
	}
	return provider, nil
}

func writeSARIF(name string, findings []sarif.Reportable) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("sarif output name is empty")
	}
	base := filepath.Base(name)
	if base != name || base == "." || base == ".." {
		return fmt.Errorf("sarif output must be a plain filename under reports/: %q", name)
	}
	if err := os.MkdirAll("reports", 0o755); err != nil {
		return fmt.Errorf("create reports dir: %w", err)
	}
	path := filepath.Join("reports", base)
	if err := os.WriteFile(path, sarif.ToSARIF(findings), 0o644); err != nil {
		return fmt.Errorf("write SARIF: %w", err)
	}
	fmt.Fprintf(os.Stderr, "wrote SARIF report to %s\n", path)
	return nil
}

// preflight checks both targets with a valid request before running all cases,
// so a missing server or a key mismatch produces actionable instructions
// instead of a wall of transport errors.
func preflight(runner *enginea.Runner, goURL, pythonURL string) error {
	targets := []struct {
		name string
	}{
		{name: "go-current"},
		{name: "python-current"},
	}

	for _, target := range targets {
		err := runner.Probe(target.name)
		if err == nil {
			continue
		}
		if errors.Is(err, enginea.ErrTokenRejected) {
			return fmt.Errorf("%v\n\nThe target does not trust this process's key. Restart it with the matching\npublic key:\n\n  export %s=%s\n%s", err, publicKeyEnv, runner.IDP.EncodedPublicKey(), targetStartInstructions(goURL, pythonURL))
		}
		return fmt.Errorf("%v\n\nStart the reference targets in separate terminals, then rerun this command:\n\n%s", err, targetStartInstructions(goURL, pythonURL))
	}

	return nil
}

func targetStartInstructions(goURL, pythonURL string) string {
	goPort := portOf(goURL, "8081")
	pythonPort := portOf(pythonURL, "8082")

	return fmt.Sprintf(`  (cd targets/go-current && GOWORK=off MCP_IDP_PUBLIC_KEY="$%s" go run . -port %s)
  (cd targets/python-current && MCP_IDP_PUBLIC_KEY="$%s" .venv/bin/python server.py --port %s)`,
		publicKeyEnv, goPort, publicKeyEnv, pythonPort)
}

func portOf(rawURL, fallback string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Port() == "" {
		return fallback
	}
	return u.Port()
}
