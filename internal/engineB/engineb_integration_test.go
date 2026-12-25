//go:build integration

package engineb

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/alaa-ilehi/mcp-desync/internal/gateway"
	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/idp"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

const readinessTimeout = 30 * time.Second

func TestEngineB_MirroredHeaders(t *testing.T) {
	repoRoot := repoRoot(t)
	goTargetDir := filepath.Join(repoRoot, "targets", "go-current")

	provider := idp.New()
	publicKey := provider.EncodedPublicKey()
	env := withEnv(os.Environ(), "MCP_IDP_PUBLIC_KEY="+publicKey)

	goBinaryName := "go-current"
	if runtime.GOOS == "windows" {
		goBinaryName += ".exe"
	}
	goBinary := filepath.Join(t.TempDir(), goBinaryName)
	build := exec.Command("go", "build", "-o", goBinary, ".")
	build.Dir = goTargetDir
	build.Env = env
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Go target: %v\n%s", err, output)
	}

	goPort := freePort(t)
	backendURL := fmt.Sprintf("http://127.0.0.1:%s", goPort)
	goProc := startProcess(t, "go-current", goTargetDir, env, goBinary, "-port", goPort)

	// Real gateway in front of the real go-current backend. We capture the
	// gateway's structured decision log so tests can assert the forwarded_as
	// field (req 5: "forwarded as echo_a" / forwarded_as=echo_a).
	var gwLogs syncBuffer
	gw := gateway.NewWithLogger(backendURL+"/mcp", provider, log.New(&gwLogs, "", 0))
	gwServer := httptest.NewServer(gw)
	t.Cleanup(gwServer.Close)

	runner := &Runner{
		GatewayURL: gwServer.URL,
		BackendURL: backendURL,
		IDP:        provider,
	}

	waitReadyDirect(t, backendURL, provider, goProc)

	cases := Generate()
	if len(cases) != 18 {
		t.Fatalf("Generate() returned %d cases, want 18", len(cases))
	}
	findings := runner.RunAll(cases)

	byLabel := map[string]Finding{}
	for _, f := range findings {
		byLabel[f.TestCase.Label] = f
	}

	// a. Matching
	matching := mustFinding(t, byLabel, "mismatch/matching")
	assertAllowedCanaryA(t, matching)
	assertLogContains(t, &gwLogs, "decision=allowed", "forwarded_as=echo_a", "tool_name_header=echo_a", "tool_name_body=echo_a",
		"mcp_method_header=absent", "mcp_method_body=tools/call")
	if matching.GatewayObs.AcceptancePath != "gateway" {
		t.Errorf("matching AcceptancePath = %q, want gateway", matching.GatewayObs.AcceptancePath)
	}
	if matching.BackendObs.AcceptancePath != "direct" {
		t.Errorf("matching backend AcceptancePath = %q, want direct", matching.BackendObs.AcceptancePath)
	}

	// b. Mismatched header echo_a, body echo_b — MUST be blocked (regression guard).
	// A confirmed bypass would require: gateway log forwarded as echo_a AND the
	// end-to-end response contains CANARY_TOOL_B. Assert the opposite.
	mismatched := mustFinding(t, byLabel, "mismatch/header-echo_a-body-echo_b")
	assertBlockedMismatch(t, mismatched)
	assertLogContains(t, &gwLogs, "decision=rejected-mismatch", "tool_name_header=echo_a", "tool_name_body=echo_b", "forwarded_as=none")
	assertLogNotContains(t, &gwLogs, "decision=allowed principal=Principal A tool_name_header=echo_a tool_name_body=echo_b")
	// Ground truth: direct backend would execute echo_b (CANARY_TOOL_B) if it saw this body.
	if !strings.Contains(mismatched.BackendObs.ExecutionResult, "CANARY_TOOL_B") {
		t.Fatalf("direct backend probe for echo_b body did not return CANARY_TOOL_B: %q", mismatched.BackendObs.ExecutionResult)
	}
	if strings.Contains(mismatched.GatewayObs.ExecutionResult, "CANARY_TOOL_B") {
		t.Fatalf("REGRESSION: gateway response contains CANARY_TOOL_B for mismatched case: %q", mismatched.GatewayObs.ExecutionResult)
	}
	if mismatched.Tier == oracle.TierExploitable {
		t.Fatalf("REGRESSION: mismatched case classified exploitable: %+v", mismatched)
	}

	// reverse mismatch
	reverse := mustFinding(t, byLabel, "mismatch/header-echo_b-body-echo_a")
	assertBlockedMismatch(t, reverse)
	assertLogContains(t, &gwLogs, "decision=rejected-mismatch", "tool_name_header=echo_b", "tool_name_body=echo_a")
	if !strings.Contains(reverse.BackendObs.ExecutionResult, "CANARY_TOOL_A") {
		t.Fatalf("direct backend probe for echo_a body did not return CANARY_TOOL_A: %q", reverse.BackendObs.ExecutionResult)
	}
	if strings.Contains(reverse.GatewayObs.ExecutionResult, "CANARY_TOOL_B") {
		t.Fatalf("REGRESSION: reverse mismatch response contains CANARY_TOOL_B: %q", reverse.GatewayObs.ExecutionResult)
	}
	if reverse.Tier == oracle.TierExploitable {
		t.Fatalf("REGRESSION: reverse mismatched case classified exploitable: %+v", reverse)
	}

	// c. Case-variant header names (Go canonicalizes header field names).
	for _, label := range []string{"mismatch/case-variant/lower", "mismatch/case-variant/upper"} {
		f := mustFinding(t, byLabel, label)
		assertAllowedCanaryA(t, f)
	}

	// d. Missing header — known-permissive per Day 1, explicitly labeled.
	missing := mustFinding(t, byLabel, "mismatch/missing-header")
	if !missing.TestCase.KnownPermissive {
		t.Fatalf("missing-header case must be labeled KnownPermissive")
	}
	assertAllowedCanaryA(t, missing)
	assertLogContains(t, &gwLogs, "decision=forwarded-no-header", "tool_name_header=absent", "tool_name_body=echo_a", "forwarded_as=echo_a")
	if missing.Tier == oracle.TierExploitable {
		t.Fatalf("missing-header baseline unexpectedly exploitable: %+v", missing)
	}

	// e. Duplicate Mcp-Name header.
	// Go's net/http sends both values; gateway reads values[0] (first). This
	// confirms first-value-wins behavior and shows that reading all values would
	// change the second case's decision.
	dupAFirst := mustFinding(t, byLabel, "mismatch/duplicate-header/echo_a-then-echo_b")
	assertAllowedCanaryA(t, dupAFirst) // first value echo_a matches body echo_a

	dupBFirst := mustFinding(t, byLabel, "mismatch/duplicate-header/echo_b-then-echo_a")
	// first value echo_b mismatches body echo_a => blocked by current gateway.
	assertBlockedMismatch(t, dupBFirst)
	assertLogContains(t, &gwLogs, "decision=rejected-mismatch", "tool_name_header=echo_b", "tool_name_body=echo_a")

	// f. Mcp-Method cases in isolation verify matching, both mismatch directions,
	// case-insensitive header names, permissive absence, and first-value-wins.
	methodMatching := mustFinding(t, byLabel, "method/matching")
	assertAllowedCanaryA(t, methodMatching)
	assertLogContains(t, &gwLogs, "mcp_method_header=tools/call", "mcp_method_body=tools/call")

	for _, tc := range []struct {
		label        string
		headerMethod string
		bodyMethod   string
	}{
		{"method/header-tools_call-body-tools_list", "tools/call", "tools/list"},
		{"method/header-tools_list-body-tools_call", "tools/list", "tools/call"},
	} {
		f := mustFinding(t, byLabel, tc.label)
		assertBlockedMismatch(t, f)
		assertHeaderMismatch(t, f, "Mcp-Method")
		if f.GatewayObs.Method != tc.bodyMethod || f.BackendObs.Method != tc.bodyMethod {
			t.Fatalf("%s body method observations = gateway %q, direct %q; want %q",
				tc.label, f.GatewayObs.Method, f.BackendObs.Method, tc.bodyMethod)
		}
		assertLogContains(t, &gwLogs, "decision=rejected-mismatch",
			"mcp_method_header="+tc.headerMethod, "mcp_method_body="+tc.bodyMethod)
	}

	for _, label := range []string{"method/case-variant/lower", "method/case-variant/upper"} {
		assertAllowedCanaryA(t, mustFinding(t, byLabel, label))
	}

	methodMissing := mustFinding(t, byLabel, "method/missing-header")
	if !methodMissing.TestCase.KnownPermissive {
		t.Fatalf("method/missing-header case must be labeled KnownPermissive")
	}
	assertAllowedCanaryA(t, methodMissing)
	assertLogContains(t, &gwLogs, "decision=forwarded-no-header",
		"mcp_method_header=absent", "mcp_method_body=tools/call")

	methodDupAFirst := mustFinding(t, byLabel, "method/duplicate-header/tools_call-then-tools_list")
	assertAllowedCanaryA(t, methodDupAFirst)
	methodDupBFirst := mustFinding(t, byLabel, "method/duplicate-header/tools_list-then-tools_call")
	assertBlockedMismatch(t, methodDupBFirst)
	assertHeaderMismatch(t, methodDupBFirst, "Mcp-Method")

	// g. Both headers are present in each case; mismatch only one at a time.
	// This proves that neither check is masked by the other header's result.
	nameMatchesMethodMismatch := mustFinding(t, byLabel, "independent/name-matches-method-mismatches")
	assertBlockedMismatch(t, nameMatchesMethodMismatch)
	assertHeaderMismatch(t, nameMatchesMethodMismatch, "Mcp-Method")
	if nameMatchesMethodMismatch.GatewayObs.ToolName != "echo_a" ||
		nameMatchesMethodMismatch.GatewayObs.Method != "tools/call" {
		t.Fatalf("name-matching observation = method %q, tool %q; want tools/call and echo_a",
			nameMatchesMethodMismatch.GatewayObs.Method, nameMatchesMethodMismatch.GatewayObs.ToolName)
	}
	assertLogLineContains(t, &gwLogs,
		"decision=rejected-mismatch",
		"tool_name_header=echo_a", "tool_name_body=echo_a",
		"mcp_method_header=tools/list", "mcp_method_body=tools/call")

	methodMatchesNameMismatch := mustFinding(t, byLabel, "independent/method-matches-name-mismatches")
	assertBlockedMismatch(t, methodMatchesNameMismatch)
	assertHeaderMismatch(t, methodMatchesNameMismatch, "Mcp-Name")
	if methodMatchesNameMismatch.GatewayObs.Method != "tools/call" ||
		methodMatchesNameMismatch.GatewayObs.ToolName != "echo_a" {
		t.Fatalf("method-matching observation = method %q, tool %q; want tools/call and echo_a",
			methodMatchesNameMismatch.GatewayObs.Method, methodMatchesNameMismatch.GatewayObs.ToolName)
	}
	assertLogLineContains(t, &gwLogs,
		"decision=rejected-mismatch",
		"tool_name_header=echo_b", "tool_name_body=echo_a",
		"mcp_method_header=tools/call", "mcp_method_body=tools/call")

	if !strings.Contains(methodMatchesNameMismatch.Summary(), "mismatched header/body field=Mcp-Name") {
		t.Fatalf("finding summary does not identify mismatched header: %q", methodMatchesNameMismatch.Summary())
	}

	t.Logf("engineb report:\n%s", Report(findings))
}

func mustFinding(t *testing.T, byLabel map[string]Finding, label string) Finding {
	t.Helper()
	f, ok := byLabel[label]
	if !ok {
		t.Fatalf("missing finding %q", label)
	}
	return f
}

func assertAllowedCanaryA(t *testing.T, f Finding) {
	t.Helper()
	if f.GatewayObs.AuthorizationResult != oracle.AuthAllowed {
		t.Fatalf("%s: gateway AuthorizationResult = %q, want allowed (exec=%q)", f.TestCase.Label, f.GatewayObs.AuthorizationResult, f.GatewayObs.ExecutionResult)
	}
	if f.GatewayObs.ExtractionFailed {
		t.Fatalf("%s: gateway ExtractionFailed=true: %q", f.TestCase.Label, f.GatewayObs.ExecutionResult)
	}
	if !strings.Contains(f.GatewayObs.ExecutionResult, "CANARY_TOOL_A") {
		t.Fatalf("%s: gateway response missing CANARY_TOOL_A: %q", f.TestCase.Label, f.GatewayObs.ExecutionResult)
	}
	if strings.Contains(f.GatewayObs.ExecutionResult, "CANARY_TOOL_B") {
		t.Fatalf("%s: gateway response unexpectedly contains CANARY_TOOL_B: %q", f.TestCase.Label, f.GatewayObs.ExecutionResult)
	}
}

func assertBlockedMismatch(t *testing.T, f Finding) {
	t.Helper()
	// Gateway should reject with a structured JSON-RPC error (HTTP 400 -> mapped to auth error/denied by status).
	if f.GatewayObs.AuthorizationResult == oracle.AuthAllowed {
		if strings.Contains(f.GatewayObs.ExecutionResult, "CANARY_TOOL_B") || strings.Contains(f.GatewayObs.ExecutionResult, "CANARY_TOOL_A") {
			t.Fatalf("REGRESSION %s: mismatch was forwarded and executed: %q", f.TestCase.Label, f.GatewayObs.ExecutionResult)
		}
		t.Fatalf("REGRESSION %s: mismatch was allowed by gateway: %q", f.TestCase.Label, f.GatewayObs.ExecutionResult)
	}
	if strings.Contains(f.GatewayObs.ExecutionResult, "CANARY_TOOL_B") {
		t.Fatalf("REGRESSION %s: blocked mismatch response contains CANARY_TOOL_B: %q", f.TestCase.Label, f.GatewayObs.ExecutionResult)
	}
}

func assertLogContains(t *testing.T, logs *syncBuffer, parts ...string) {
	t.Helper()
	s := logs.String()
	for _, p := range parts {
		if !strings.Contains(s, p) {
			t.Fatalf("gateway log missing %q\nlog:\n%s", p, s)
		}
	}
}

func assertLogLineContains(t *testing.T, logs *syncBuffer, parts ...string) {
	t.Helper()
	for _, line := range strings.Split(logs.String(), "\n") {
		matches := true
		for _, part := range parts {
			if !strings.Contains(line, part) {
				matches = false
				break
			}
		}
		if matches {
			return
		}
	}
	t.Fatalf("gateway log has no line containing %q\nlog:\n%s", parts, logs.String())
}

func assertLogNotContains(t *testing.T, logs *syncBuffer, needle string) {
	t.Helper()
	if strings.Contains(logs.String(), needle) {
		t.Fatalf("gateway log unexpectedly contains %q\nlog:\n%s", needle, logs.String())
	}
}

func assertHeaderMismatch(t *testing.T, f Finding, wantField string) {
	t.Helper()
	if f.MismatchedHeaderField != wantField {
		t.Fatalf("%s mismatch field = %q, want %q", f.TestCase.Label, f.MismatchedHeaderField, wantField)
	}
	if f.GatewayObs.AuthorizationResult != oracle.AuthError {
		t.Fatalf("%s gateway result = %q, want error", f.TestCase.Label, f.GatewayObs.AuthorizationResult)
	}
	if f.BackendObs.AuthorizationResult != oracle.AuthAllowed {
		t.Fatalf("%s direct backend result = %q, want allowed", f.TestCase.Label, f.BackendObs.AuthorizationResult)
	}
	if f.Tier != oracle.TierSecurity {
		t.Fatalf("%s Tier = %s, want security", f.TestCase.Label, f.Tier)
	}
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
	mu   sync.Mutex
	err  error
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
		proc.err = err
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

func (p *targetProcess) waitErr() error { p.mu.Lock(); defer p.mu.Unlock(); return p.err }

func waitReadyDirect(t *testing.T, baseURL string, provider *idp.IDP, proc *targetProcess) {
	t.Helper()
	deadline := time.Now().Add(readinessTimeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if proc.exited() {
			t.Fatalf("go-current exited before becoming ready: %v\n%s", proc.waitErr(), proc.out.String())
		}
		err := probeDirect(baseURL, provider)
		if err == nil {
			return
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("go-current did not become ready within %s: %v\n%s", readinessTimeout, lastErr, proc.out.String())
}

func probeDirect(baseURL string, provider *idp.IDP) error {
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/mcp", bytes.NewReader(genjsonrpc.BaseRequest()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+provider.IssueToken("probe", 5*time.Minute))
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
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
func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.buf.String() }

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
