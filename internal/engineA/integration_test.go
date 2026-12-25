//go:build integration

package enginea

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/idp"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

const readinessTimeout = 30 * time.Second

// TestEngineAAgainstRealTargets starts the pinned Go and Python reference
// targets as real subprocesses, runs every generated Engine A case plus an
// unmutated baseline case, and asserts structural correctness as well as the
// baseline outcome. Both targets must handle the unmutated, valid request
// identically in substance (TierNone or at worst TierSyntactic), proving that
// normalization closes the SSE/JSON framing gap. It deliberately makes no claim
// about which tiers the mutated cases produce; those still reflect live SDK
// behavior that may change with pins.
func TestEngineAAgainstRealTargets(t *testing.T) {
	repoRoot := repoRoot(t)

	goTargetDir := filepath.Join(repoRoot, "targets", "go-current")
	pythonTargetDir := filepath.Join(repoRoot, "targets", "python-current")
	goBinaryName := "go-current"
	pythonVenvScripts, pythonExecutable := "bin", "python"
	if runtime.GOOS == "windows" {
		goBinaryName += ".exe"
		pythonVenvScripts, pythonExecutable = "Scripts", "python.exe"
	}
	pythonPath := filepath.Join(pythonTargetDir, ".venv", pythonVenvScripts, pythonExecutable)
	if _, err := os.Stat(pythonPath); err != nil {
		t.Skipf("Python reference target is unavailable (%v); run uv sync in targets/python-current", err)
	}

	provider := idp.New()
	publicKey := provider.EncodedPublicKey()
	env := withEnv(os.Environ(), "MCP_IDP_PUBLIC_KEY="+publicKey)

	goBinary := filepath.Join(t.TempDir(), goBinaryName)
	build := exec.Command("go", "build", "-o", goBinary, ".")
	build.Dir = goTargetDir
	build.Env = env
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Go target: %v\n%s", err, output)
	}

	goPort := freePort(t)
	pythonPort := freePort(t)
	goURL := fmt.Sprintf("http://127.0.0.1:%s", goPort)
	pythonURL := fmt.Sprintf("http://127.0.0.1:%s", pythonPort)

	goProc := startProcess(t, "go-current", goTargetDir, env, goBinary, "-port", goPort)
	pythonProc := startProcess(t, "python-current", pythonTargetDir, env, pythonPath, "server.py", "--port", pythonPort)

	runner := &Runner{
		Targets: map[string]string{
			"go-current":     goURL,
			"python-current": pythonURL,
		},
		IDP: provider,
	}

	waitReady(t, runner, "go-current", goProc)
	waitReady(t, runner, "python-current", pythonProc)

	cases := append([]genjsonrpc.TestCase{
		{Label: "baseline/unmutated", Bytes: genjsonrpc.BaseRequest()},
	}, genjsonrpc.GenerateAll()...)
	findings := runner.RunAll(cases)

	if len(findings) != len(cases) {
		t.Fatalf("RunAll() returned %d findings, want one per case (%d)", len(findings), len(cases))
	}

	tiers := make(map[oracle.DisagreementTier]int)
	minimizedCount := 0
	smallerCount := 0
	for i, finding := range findings {
		if finding.TestCase.Label != cases[i].Label {
			t.Errorf("finding %d label = %q, want %q", i, finding.TestCase.Label, cases[i].Label)
		}
		if len(finding.Observations) != len(runner.Targets) {
			t.Errorf("case %q has %d observations, want %d", finding.TestCase.Label, len(finding.Observations), len(runner.Targets))
		}

		for _, name := range sortedKeys(runner.Targets) {
			observation, ok := finding.Observations[name]
			if !ok {
				t.Errorf("case %q is missing an observation for %s", finding.TestCase.Label, name)
				continue
			}
			if observation.Transport != "http" {
				t.Errorf("case %q target %s Transport = %q, want http", finding.TestCase.Label, name, observation.Transport)
			}
			if observation.AcceptancePath != "direct" {
				t.Errorf("case %q target %s AcceptancePath = %q, want direct", finding.TestCase.Label, name, observation.AcceptancePath)
			}
			if observation.AuthorizationResult == "" {
				t.Errorf("case %q target %s has an empty AuthorizationResult", finding.TestCase.Label, name)
			}
			if bytes.HasPrefix([]byte(observation.ExecutionResult), []byte("transport error:")) {
				t.Errorf("case %q target %s failed in transport: %s", finding.TestCase.Label, name, observation.ExecutionResult)
			}
			if finding.TestCase.Label == "baseline/unmutated" {
				if observation.ExtractionFailed {
					t.Errorf("baseline/unmutated target %s ExtractionFailed = true, want false: %s", name, observation.ExecutionResult)
				}
			}
		}

		if finding.TestCase.Label == "baseline/unmutated" && finding.Tier > oracle.TierSyntactic {
			t.Errorf("baseline/unmutated Tier = %v, want none or syntactic (not semantic);\n%s",
				finding.Tier, Report([]Finding{finding}))
		}

		if finding.Tier >= oracle.TierSemantic {
			minimizedCount++
			if finding.Minimized == nil {
				t.Errorf("case %q (Tier %v) has no Minimized reproducer", finding.TestCase.Label, finding.Tier)
				continue
			}
			if len(*finding.Minimized) < len(finding.TestCase.Bytes) {
				smallerCount++
			}
			// Minimization must never change the observed tier.
			rerun := genjsonrpc.TestCase{
				Label:          finding.TestCase.Label + "-minimized",
				Bytes:          []byte(*finding.Minimized),
				ExpectedCanary: finding.TestCase.ExpectedCanary,
			}
			if tier := highestTier(rerun, runner.RunCase(rerun)); tier != finding.Tier {
				t.Errorf("case %q minimized reproducer Tier = %v, want %v (body %s)",
					finding.TestCase.Label, tier, finding.Tier, *finding.Minimized)
			}
		} else if finding.Minimized != nil {
			t.Errorf("case %q (Tier %v) should not have a Minimized reproducer", finding.TestCase.Label, finding.Tier)
		}

		tiers[finding.Tier]++
	}

	if minimizedCount > 0 && smallerCount == 0 {
		t.Errorf("none of the %d TierSemantic-or-higher findings shrank below their original Bytes", minimizedCount)
	}

	baseline := findings[0]
	t.Logf("baseline/unmutated Tier = %v; go=%q; python=%q",
		baseline.Tier, baseline.Observations["go-current"].ExecutionResult,
		baseline.Observations["python-current"].ExecutionResult)

	report := Report(findings)
	if report == "" {
		t.Fatal("Report() is empty")
	}

	t.Logf("cases=%d targets=%d tiers: none=%d syntactic=%d semantic=%d security=%d exploitable=%d",
		len(cases), len(runner.Targets),
		tiers[oracle.TierNone], tiers[oracle.TierSyntactic], tiers[oracle.TierSemantic],
		tiers[oracle.TierSecurity], tiers[oracle.TierExploitable])
	t.Logf("report:\n%s", report)
}

func repoRoot(t *testing.T) string {
	t.Helper()

	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repository root %s has no go.mod: %v", root, err)
	}
	return root
}

func freePort(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a free port: %v", err)
	}
	defer listener.Close()

	return fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
}

type targetProcess struct {
	name string
	cmd  *exec.Cmd
	out  *syncBuffer
	done chan struct{}

	mu      sync.Mutex
	waitErr error
}

func startProcess(t *testing.T, name, dir string, env []string, binary string, args ...string) *targetProcess {
	t.Helper()

	proc := &targetProcess{name: name, out: &syncBuffer{}, done: make(chan struct{})}
	cmd := exec.Command(binary, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdout = proc.out
	cmd.Stderr = proc.out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	proc.cmd = cmd

	t.Cleanup(func() {
		if proc.exited() {
			return
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-proc.done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-proc.done
		}
	})

	go func() {
		err := cmd.Wait()
		proc.mu.Lock()
		proc.waitErr = err
		proc.mu.Unlock()
		close(proc.done)
	}()
	return proc
}

func (p *targetProcess) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *targetProcess) err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waitErr
}

func waitReady(t *testing.T, runner *Runner, name string, proc *targetProcess) {
	t.Helper()

	deadline := time.Now().Add(readinessTimeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if proc.exited() {
			t.Fatalf("%s exited before becoming ready: %v\n%s", name, proc.err(), proc.out.String())
		}

		err := runner.Probe(name)
		if err == nil {
			return
		}
		if errors.Is(err, ErrTokenRejected) {
			t.Fatalf("%s rejected the runner token: %v\n%s", name, err, proc.out.String())
		}

		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}

	t.Fatalf("%s did not become ready within %s: %v\n%s", name, readinessTimeout, lastErr, proc.out.String())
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

// withEnv replaces the values of overrides in base so a caller-provided
// variable cannot shadow the values the test needs.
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
