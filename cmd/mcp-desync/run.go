package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	seededbugs "github.com/alaa-ilehi/mcp-desync/calibration/seeded-bugs"
	enginea "github.com/alaa-ilehi/mcp-desync/internal/engineA"
	engineb "github.com/alaa-ilehi/mcp-desync/internal/engineB"
	"github.com/alaa-ilehi/mcp-desync/internal/gateway"
	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/idp"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
	"github.com/alaa-ilehi/mcp-desync/internal/repoloc"
	"github.com/alaa-ilehi/mcp-desync/internal/sarif"
	"github.com/alaa-ilehi/mcp-desync/internal/style"
)

const (
	defaultGatewayPort  = "8080"
	runReadinessTimeout = 45 * time.Second
)

func runGateway(args []string) error {
	flags := flag.NewFlagSet("gateway", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	listen := flags.String("listen", "127.0.0.1:"+defaultGatewayPort, "listen address (host:port)")
	backend := flags.String("backend", defaultGoURL+"/mcp", "backend MCP endpoint URL")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("gateway takes no positional arguments")
	}
	pub := strings.TrimSpace(os.Getenv(publicKeyEnv))
	if pub == "" {
		return fmt.Errorf("%s is not set (gateway needs the public key to verify tokens)", publicKeyEnv)
	}
	provider, err := idp.NewVerifierFromEncodedPublicKey(pub)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", publicKeyEnv, err)
	}
	handler := gateway.NewWithLogger(*backend, provider, log.New(os.Stderr, "gateway: ", 0))
	srv := &http.Server{Addr: *listen, Handler: handler}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	fmt.Fprintf(os.Stderr, "gateway listening on http://%s/mcp -> %s\n", *listen, *backend)
	err = srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type managedProc struct {
	name string
	cmd  *exec.Cmd
	out  *syncBuffer
}

func startManaged(ctx context.Context, name, dir string, env []string, bin string, args ...string) (*managedProc, error) {
	p := &managedProc{name: name, out: &syncBuffer{}}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdout = p.out
	cmd.Stderr = p.out
	configureManagedProcess(cmd)
	cmd.Cancel = func() error { return signalProcess(cmd, syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", name, err)
	}
	p.cmd = cmd
	return p, nil
}

func stopManaged(p *managedProc) {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	// already exited?
	if p.cmd.ProcessState != nil {
		return
	}
	_ = signalProcess(p.cmd, syscall.SIGTERM)
	done := make(chan struct{})
	go func() { _ = p.cmd.Wait(); close(done) }()
	select {
	case <-done:
		return
	case <-time.After(5 * time.Second):
		_ = signalProcess(p.cmd, syscall.SIGKILL)
		<-done
	}
}

func (p *managedProc) logs() string {
	if p == nil || p.out == nil {
		return ""
	}
	return p.out.String()
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func runAll(args []string) error {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	repoRootFlag := flags.String("repo-root", "", "path to the mcp-desync repo checkout (or set MCP_DESYNC_REPO)")
	goPort := flags.String("go-port", "8081", "port for go-current target")
	pythonPort := flags.String("python-port", "8082", "port for python-current target")
	gatewayPort := flags.String("gateway-port", defaultGatewayPort, "port for gateway")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("run takes no positional arguments")
	}

	root, err := repoloc.Locate(*repoRootFlag)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Using mcp-desync repo at: %s\n", root)
	fmt.Fprintln(os.Stdout, style.Banner("mcp-desync · run"))

	pythonBin := filepath.Join(root, "targets", "python-current", ".venv", "bin", "python")
	if runtime.GOOS == "windows" {
		pythonBin = filepath.Join(root, "targets", "python-current", ".venv", "Scripts", "python.exe")
	}
	if _, err := os.Stat(pythonBin); err != nil {
		return fmt.Errorf("python reference target venv not found at %s\n\nInstall pinned Python deps once (requires Python 3.14.11 and uv):\n  cd targets/python-current\n  uv sync --python 3.14.11\n\nThen rerun: go run ./cmd/mcp-desync run", pythonBin)
	}

	provider := idp.New()
	pub := provider.EncodedPublicKey()
	baseEnv := withEnv(os.Environ(), publicKeyEnv+"="+pub)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tempDir, err := os.MkdirTemp("", "mcp-desync-go-current-")
	if err != nil {
		return fmt.Errorf("create temporary build directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(tempDir); err != nil {
			fmt.Fprintf(os.Stderr, "remove temporary build directory %s: %v\n", tempDir, err)
		}
	}()

	var procs []*managedProc
	cleanup := func() {
		// stop in reverse order
		for i := len(procs) - 1; i >= 0; i-- {
			stopManaged(procs[i])
		}
	}
	defer cleanup()

	goURL := "http://127.0.0.1:" + *goPort
	pythonURL := "http://127.0.0.1:" + *pythonPort
	gatewayURL := "http://127.0.0.1:" + *gatewayPort

	goDir := filepath.Join(root, "targets", "go-current")
	goBinary := filepath.Join(tempDir, "go-current")
	if runtime.GOOS == "windows" {
		goBinary += ".exe"
	}
	if err := runCmd(ctx, goDir, withEnv(baseEnv, "GOWORK=off"), "go", "build", "-o", goBinary, "."); err != nil {
		return fmt.Errorf("build go-current: %w", err)
	}

	goProc, err := startManaged(ctx, "go-current", goDir, baseEnv, goBinary, "-port", *goPort)
	if err != nil {
		return err
	}
	procs = append(procs, goProc)

	pyProc, err := startManaged(ctx, "python-current", filepath.Join(root, "targets", "python-current"), baseEnv, pythonBin, "server.py", "--port", *pythonPort)
	if err != nil {
		return err
	}
	procs = append(procs, pyProc)

	gwProc, err := startManaged(ctx, "gateway", root, baseEnv, os.Args[0], "gateway", "-listen", "127.0.0.1:"+*gatewayPort, "-backend", goURL+"/mcp")
	if err != nil {
		return err
	}
	procs = append(procs, gwProc)

	runner := &enginea.Runner{
		Targets: map[string]string{
			"go-current":     goURL,
			"python-current": pythonURL,
		},
		IDP: provider,
	}

	fmt.Fprintln(os.Stderr, "waiting for go-current, python-current, and gateway...")
	if err := waitForProbe(ctx, runner, "go-current", goProc); err != nil {
		return startupError("go-current", goProc, err)
	}
	if err := waitForProbe(ctx, runner, "python-current", pyProc); err != nil {
		return startupError("python-current", pyProc, err)
	}
	if err := waitForGateway(ctx, gatewayURL, provider, gwProc); err != nil {
		return startupError("gateway", gwProc, err)
	}
	fmt.Fprintln(os.Stderr, "all services ready")

	// 1) Calibrate
	fmt.Fprintln(os.Stdout, style.Title("mcp-desync · calibrate"))
	calResults := seededbugs.Evaluate()
	calCaught, calTotal := 0, len(calResults)
	for _, r := range calResults {
		if r.Caught {
			calCaught++
		}
	}
	fmt.Fprintf(os.Stdout, "Seeded bugs detected: %d/%d\n", calCaught, calTotal)

	cveDir := filepath.Join(root, "calibration", "go-cve-2026-27896")
	if err := runCmd(ctx, cveDir, withEnv(baseEnv, "GOWORK=off"), "go", "test", "-count=1", "."); err != nil {
		fmt.Fprintln(os.Stdout, style.StatusLine(false, "CVE-2026-27896 fixture failed"))
		fmt.Fprintln(os.Stderr, style.StatusLine(false, "calibrate"))
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("CVE calibration: %w", err)
	}
	fmt.Fprintln(os.Stdout, style.StatusLine(true, "CVE-2026-27896 fixture passed"))
	fmt.Fprintln(os.Stderr, style.StatusLine(true, "calibrate"))

	// 2) Engine A
	engineAFindings := runner.RunAll(genjsonrpc.GenerateAll())
	fmt.Print(enginea.Report(engineAFindings))
	engineAReportables := make([]sarif.Reportable, len(engineAFindings))
	for i := range engineAFindings {
		engineAReportables[i] = engineAFindings[i]
	}
	if err := writeSARIF("enginea.sarif", engineAReportables); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, style.StatusLine(true, "enginea"))

	// 3) Engine B
	engineBRunner := &engineb.Runner{GatewayURL: gatewayURL, BackendURL: goURL, IDP: provider}
	engineBFindings := engineBRunner.RunAll(engineb.Generate())
	fmt.Print(engineb.Report(engineBFindings))
	engineBReportables := make([]sarif.Reportable, len(engineBFindings))
	for i := range engineBFindings {
		engineBReportables[i] = engineBFindings[i]
	}
	if err := writeSARIF("engineb.sarif", engineBReportables); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, style.StatusLine(true, "engineb"))

	// Summary
	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, "Summary")
	printTierSummary(os.Stdout, "enginea", engineAReportables)
	printTierSummary(os.Stdout, "engineb", engineBReportables)
	fmt.Fprintln(os.Stdout, "reports: reports/enginea.sarif, reports/engineb.sarif")

	// stop services (defer will also run, but be explicit/clean)
	cleanup()
	if ctx.Err() != nil {
		return nil
	}
	return nil
}

func startupError(name string, p *managedProc, err error) error {
	out := strings.TrimSpace(p.logs())
	if out == "" {
		return fmt.Errorf("%s not ready: %w", name, err)
	}
	return fmt.Errorf("%s not ready: %w\n\n--- %s output ---\n%s", name, err, name, out)
}

func waitForProbe(ctx context.Context, runner *enginea.Runner, name string, p *managedProc) error {
	deadline := time.Now().Add(runReadinessTimeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := runner.Probe(name); err == nil {
			return nil
		} else {
			lastErr = err
			if errors.Is(err, enginea.ErrTokenRejected) {
				return err
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("timed out after %s: %w", runReadinessTimeout, lastErr)
}

func waitForGateway(ctx context.Context, gatewayURL string, provider *idp.IDP, p *managedProc) error {
	deadline := time.Now().Add(runReadinessTimeout)
	client := &http.Client{Timeout: 5 * time.Second}
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		req, err := http.NewRequest(http.MethodPost, strings.TrimRight(gatewayURL, "/")+"/mcp", bytes.NewReader(genjsonrpc.BaseRequest()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+provider.IssueToken("probe", 5*time.Minute))
		req.Header.Set("Mcp-Name", "echo_a")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(250 * time.Millisecond)
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("status %d", resp.StatusCode)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return fmt.Errorf("gateway rejected probe token: %w", lastErr)
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("timed out after %s: %w", runReadinessTimeout, lastErr)
}

func runCmd(ctx context.Context, dir string, env []string, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func printTierSummary(w io.Writer, name string, findings []sarif.Reportable) {
	counts := map[oracle.DisagreementTier]int{}
	for _, f := range findings {
		counts[f.HighestTier()]++
	}
	fmt.Fprintf(w, "%s: total=%d none=%d syntactic=%d semantic=%d security=%d exploitable=%d\n",
		name, len(findings),
		counts[oracle.TierNone], counts[oracle.TierSyntactic], counts[oracle.TierSemantic], counts[oracle.TierSecurity], counts[oracle.TierExploitable])
}

func withEnv(base []string, overrides ...string) []string {
	replaced := make(map[string]bool, len(overrides))
	for _, override := range overrides {
		if key, _, ok := strings.Cut(override, "="); ok {
			replaced[key] = true
		}
	}
	env := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		if key, _, ok := strings.Cut(entry, "="); ok && replaced[key] {
			continue
		}
		env = append(env, entry)
	}
	return append(env, overrides...)
}
