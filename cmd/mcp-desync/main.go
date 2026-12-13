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
	"strings"

	"github.com/alaa-ilehi/mcp-desync/internal/engineA"
	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/idp"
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
  mcp-desync enginea [-go URL] [-python URL]

Commands:
  keygen    Generate a throwaway Ed25519 key pair and print shell exports.
  enginea   Run Engine A body-only JSON-RPC mutations against the Go and
            Python reference targets and print disagreements.

Run "mcp-desync enginea -h" for Engine A flags.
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
	case "enginea":
		err = runEngineA(os.Args[2:])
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
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("enginea takes no positional arguments")
	}

	encodedSeed := strings.TrimSpace(os.Getenv(privateKeyEnv))
	if encodedSeed == "" {
		return fmt.Errorf(`%s is not set

Generate a throwaway key pair and apply it to this shell:

  eval "$(go run ./cmd/mcp-desync keygen)"

Then start both reference targets with the exported %s, as shown in README.md.`, privateKeyEnv, publicKeyEnv)
	}

	provider, err := idp.NewFromEncodedSeed(encodedSeed)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", privateKeyEnv, err)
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
