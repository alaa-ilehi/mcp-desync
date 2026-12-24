package minimizer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

// fakeRunner runs candidate bodies against controlled httptest servers and
// turns their status and body into comparable observations. It implements the
// same Runner interface that *enginea.Runner satisfies, without needing real
// subprocess targets or an IDP.
type fakeRunner struct {
	servers []*httptest.Server
	mu      sync.Mutex
	labels  []string
}

func newFakeRunner(t *testing.T, handlers ...http.HandlerFunc) *fakeRunner {
	t.Helper()
	f := &fakeRunner{}
	for _, handler := range handlers {
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		f.servers = append(f.servers, server)
	}
	return f
}

func (f *fakeRunner) RunCase(tc genjsonrpc.TestCase) map[string]oracle.Observation {
	f.mu.Lock()
	f.labels = append(f.labels, tc.Label)
	f.mu.Unlock()

	observations := make(map[string]oracle.Observation, len(f.servers))
	for i, server := range f.servers {
		req, err := http.NewRequest(http.MethodPost, server.URL, bytes.NewReader(tc.Bytes))
		if err != nil {
			panic(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			panic(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		name := fmt.Sprintf("target-%d", i)
		observations[name] = oracle.Observation{
			Principal:           "a",
			Transport:           "http",
			MessageType:         "request",
			AuthorizationResult: fakeAuthResult(resp.StatusCode),
			ExecutionResult:     string(body),
			AcceptancePath:      "http",
		}
	}
	return observations
}

func (f *fakeRunner) recordedLabels() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.labels...)
}

func (f *fakeRunner) resetLabels() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.labels = nil
}

func fakeAuthResult(status int) string {
	switch {
	case status >= 200 && status < 300:
		return oracle.AuthAllowed
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return oracle.AuthDenied
	default:
		return oracle.AuthError
	}
}

func tierFor(r Runner, tc genjsonrpc.TestCase, canary string) oracle.DisagreementTier {
	observations := r.RunCase(tc)
	names := make([]string, 0, len(observations))
	for name := range observations {
		names = append(names, name)
	}
	sortStrings(names)

	highest := oracle.TierNone
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			tier := oracle.ClassifyWithCanary(observations[names[i]], observations[names[j]], canary)
			if tier > highest {
				highest = tier
			}
		}
	}
	return highest
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func parseBody(t *testing.T, body []byte) any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("parse minimized body %q: %v", body, err)
	}
	return value
}

// TestMinimizeDeeplyNestedKey verifies that ddmin-style reduction strips
// unrelated root keys, nested objects, arrays, and string suffixes while
// preserving the deeply nested key that triggers the disagreement.
func TestMinimizeDeeplyNestedKey(t *testing.T) {
	const same = `{"jsonrpc":"2.0","id":1,"result":{"value":"same"}}`
	const different = `{"jsonrpc":"2.0","id":1,"result":{"value":"different"}}`

	trigger := func(body []byte) bool {
		var value any
		if err := json.Unmarshal(body, &value); err != nil {
			return false
		}
		return hasKey(value, "marker")
	}

	runner := newFakeRunner(t,
		func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if trigger(body) {
				_, _ = io.WriteString(w, different)
			} else {
				_, _ = io.WriteString(w, same)
			}
		},
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, same)
		},
	)

	original := genjsonrpc.TestCase{
		Label: "semantic/deep-key",
		Bytes: []byte(`{
			"jsonrpc":"2.0", "id":1, "method":"tools/call",
			"noise":{"text":"irrelevant padding text to remove","list":[1,2,3,4,5,6,7,8,9,10]},
			"params":{
				"name":"echo_a",
				"arguments":{"text":"a long distracting tool argument","items":["a","b","c","d"]},
				"metadata":{"trace":{"unrelated":"noise","marker":"trigger-value","other":"more noise"}}
			}
		}`),
	}

	if tier := tierFor(runner, original, ""); tier != oracle.TierSemantic {
		t.Fatalf("original case Tier = %v, want semantic", tier)
	}
	runner.resetLabels()

	minimized := MinimizeBytes(runner, original, oracle.TierSemantic, "")
	if len(minimized) >= len(original.Bytes) {
		t.Fatalf("MinimizeBytes() did not shrink %d bytes: %s", len(original.Bytes), minimized)
	}

	root, ok := parseBody(t, minimized).(map[string]any)
	if !ok {
		t.Fatalf("minimized body is %T, want object: %s", parseBody(t, minimized), minimized)
	}
	if len(root) != 1 {
		t.Fatalf("minimized root keys = %v, want only params", keysOf(root))
	}
	params, ok := root["params"].(map[string]any)
	if !ok || len(params) != 1 {
		t.Fatalf("minimized params = %v, want only metadata", root["params"])
	}
	metadata, ok := params["metadata"].(map[string]any)
	if !ok || len(metadata) != 1 {
		t.Fatalf("minimized metadata = %v, want only trace", params["metadata"])
	}
	trace, ok := metadata["trace"].(map[string]any)
	if !ok || len(trace) != 1 {
		t.Fatalf("minimized trace = %v, want only marker", metadata["trace"])
	}
	if _, ok := trace["marker"]; !ok {
		t.Fatalf("minimized trace lost marker: %s", minimized)
	}

	for _, label := range runner.recordedLabels() {
		if label != original.Label+"-minimized" {
			t.Fatalf("RunCase label = %q, want %q", label, original.Label+"-minimized")
		}
	}

	// Invariant: the minimized reproducer still produces the exact same tier.
	if tier := tierFor(runner, genjsonrpc.TestCase{Label: "check", Bytes: minimized}, ""); tier != oracle.TierSemantic {
		t.Errorf("minimized Tier = %v, want semantic (body %s)", tier, minimized)
	}

	// Minimize returns the parsed AST whose serialization matches MinimizeBytes.
	ast := Minimize(runner, original, oracle.TierSemantic, "")
	encoded, err := json.Marshal(ast)
	if err != nil {
		t.Fatalf("marshal Minimize() result: %v", err)
	}
	if !bytes.Equal(encoded, minimized) {
		t.Errorf("Minimize() = %s, want %s", encoded, minimized)
	}
}

// TestMinimizeArrayStringsAndPrimitives checks element-by-element array
// removal, binary-search string truncation, and that numbers, booleans, and
// null values are left untouched.
func TestMinimizeArrayStringsAndPrimitives(t *testing.T) {
	const same = `{"jsonrpc":"2.0","id":1,"result":{"value":"same"}}`
	const different = `{"jsonrpc":"2.0","id":1,"result":{"value":"different"}}`

	trigger := func(body []byte) bool {
		var parsed struct {
			Params struct {
				Arguments struct {
					Count json.Number     `json:"count"`
					Flag  *bool           `json:"flag"`
					Nil   json.RawMessage `json:"nil"`
					Tags  []string        `json:"tags"`
				} `json:"arguments"`
			} `json:"params"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return false
		}
		args := parsed.Params.Arguments
		if args.Count != json.Number("42") || args.Flag == nil || !*args.Flag || string(args.Nil) != "null" {
			return false
		}
		for _, tag := range args.Tags {
			if strings.HasPrefix(tag, "needle") {
				return true
			}
		}
		return false
	}

	runner := newFakeRunner(t,
		func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if trigger(body) {
				_, _ = io.WriteString(w, different)
			} else {
				_, _ = io.WriteString(w, same)
			}
		},
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, same)
		},
	)

	original := genjsonrpc.TestCase{
		Label: "semantic/array-and-primitives",
		Bytes: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo_a","arguments":{
			"count":42,"flag":true,"nil":null,
			"text":"unrelated long string that should be removed entirely",
			"tags":["noise-1","noise-2","needle-and-a-long-tail","noise-3","noise-4"]
		}}}`),
	}

	minimized := MinimizeBytes(runner, original, oracle.TierSemantic, "")
	if tier := tierFor(runner, genjsonrpc.TestCase{Label: "check", Bytes: minimized}, ""); tier != oracle.TierSemantic {
		t.Fatalf("minimized Tier = %v, want semantic (body %s)", tier, minimized)
	}

	root, ok := parseBody(t, minimized).(map[string]any)
	if !ok {
		t.Fatalf("minimized body is not an object: %s", minimized)
	}
	params := root["params"].(map[string]any)
	args := params["arguments"].(map[string]any)

	if len(params) != 1 || len(root) != 1 {
		t.Fatalf("unexpected extra keys in minimized body: %s", minimized)
	}
	if len(args) != 4 {
		t.Fatalf("arguments keys = %v, want count, flag, nil, tags", keysOf(args))
	}
	if args["count"] != json.Number("42") || args["flag"] != true || args["nil"] != nil {
		t.Errorf("primitives were altered: %s", minimized)
	}
	tags, ok := args["tags"].([]any)
	if !ok || len(tags) != 1 || tags[0] != "needle" {
		t.Fatalf("tags = %v, want [needle] (body %s)", args["tags"], minimized)
	}
	if len(minimized) >= len(original.Bytes) {
		t.Errorf("MinimizeBytes() did not shrink: %s", minimized)
	}
}

// TestMinimizeMalformedJSONFallback reduces unparseable bytes by truncating
// from the end while the same accept/reject disagreement still holds.
func TestMinimizeMalformedJSONFallback(t *testing.T) {
	const marker = "MYMARKER"
	const rejected = `{"error":"parse rejected"}`
	const accepted = `{"result":"ok"}`

	runner := newFakeRunner(t,
		func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte(marker)) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, rejected)
			} else {
				_, _ = io.WriteString(w, accepted)
			}
		},
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, accepted)
		},
	)

	original := genjsonrpc.TestCase{
		Label: "malformed/parse-reject",
		Bytes: []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo_a","arguments":{"text":"` + marker + `-trailing-junk-that-never-closes`),
	}

	if tier := tierFor(runner, original, ""); tier != oracle.TierSecurity {
		t.Fatalf("original malformed case Tier = %v, want security", tier)
	}
	runner.resetLabels()

	minimized := MinimizeBytes(runner, original, oracle.TierSecurity, "")
	if json.Valid(minimized) {
		t.Errorf("malformed fallback returned valid JSON: %s", minimized)
	}
	if !bytes.HasSuffix(minimized, []byte(marker)) {
		t.Errorf("minimized prefix = %q, want to end with %q", minimized, marker)
	}
	if len(minimized) >= len(original.Bytes) {
		t.Errorf("malformed fallback did not shrink %d bytes", len(original.Bytes))
	}
	for _, label := range runner.recordedLabels() {
		if label != original.Label+"-minimized" {
			t.Fatalf("RunCase label = %q, want %q", label, original.Label+"-minimized")
		}
	}
	if tier := tierFor(runner, genjsonrpc.TestCase{Label: "check", Bytes: minimized}, ""); tier != oracle.TierSecurity {
		t.Errorf("minimized malformed Tier = %v, want security (body %q)", tier, minimized)
	}
}

// TestMinimizeNonReproducingCandidate ensures a candidate that loses the tier
// after re-serialization is returned unchanged rather than producing a
// misleading reproducer.
func TestMinimizeNonReproducingCandidate(t *testing.T) {
	const same = `{"jsonrpc":"2.0","id":1,"result":{"value":"same"}}`
	runner := newFakeRunner(t,
		func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, same) },
		func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, same) },
	)

	original := genjsonrpc.TestCase{
		Label: "semantic/not-reproducing",
		Bytes: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo_a","arguments":{"text":"hello"}}}`),
	}

	minimized := MinimizeBytes(runner, original, oracle.TierSemantic, "")
	if !bytes.Equal(minimized, original.Bytes) {
		t.Errorf("MinimizeBytes() = %s, want original %s", minimized, original.Bytes)
	}
	if ast := Minimize(runner, original, oracle.TierSemantic, ""); ast == nil {
		t.Error("Minimize() = nil, want original parsed AST")
	}
}

func hasKey(value any, target string) bool {
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			if key == target || hasKey(child, target) {
				return true
			}
		}
	case []any:
		for _, child := range node {
			if hasKey(child, target) {
				return true
			}
		}
	}
	return false
}

func keysOf(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sortStrings(keys)
	return keys
}
