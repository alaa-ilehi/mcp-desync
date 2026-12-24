package minimizer

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"

	"github.com/alaa-ilehi/mcp-desync/internal/genjsonrpc"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

// maxEvaluations bounds the number of live RunCase calls made for one case so
// minimization stays predictable even for large generated bodies.
const maxEvaluations = 200

// Runner is the subset of enginea.Runner needed for minimization. Defining it
// here lets enginea.RunAll call Minimize without an import cycle, and lets unit
// tests supply fake httptest-backed runners.
type Runner interface {
	RunCase(genjsonrpc.TestCase) map[string]oracle.Observation
}

// Minimize reduces a parsed JSON candidate (map[string]any, []any, or
// primitive) to the smallest value that still reproduces originalTier against
// the SAME already-running targets. It is suitable for callers that want the
// reduced AST; use MinimizeBytes to get the re-serialized reproducer bytes.
//
// For input that does not parse as JSON (such as genjsonrpc.MalformedJSON
// cases), Minimize falls back to byte-level truncation and returns a string
// holding the minimized raw bytes.
func Minimize(r Runner, original genjsonrpc.TestCase, originalTier oracle.DisagreementTier, canary string) any {
	minimized := MinimizeBytes(r, original, originalTier, canary)
	if value, ok := parseCandidate(minimized); ok {
		return value
	}
	return string(minimized)
}

// MinimizeBytes returns the smallest reproducer for original that still
// reproduces originalTier. Parseable cases are reduced over the JSON AST;
// unparseable cases are reduced by binary-truncating the raw bytes from the
// end. If the original candidate cannot reproduce originalTier after
// re-serialization, the original bytes are returned unchanged so a minimized
// reproducer always reproduces the finding's tier.
func MinimizeBytes(r Runner, original genjsonrpc.TestCase, originalTier oracle.DisagreementTier, canary string) []byte {
	p := &predicate{runner: r, label: original.Label + "-minimized", tier: originalTier, canary: canary, remaining: maxEvaluations}

	ast, ok := parseCandidate(original.Bytes)
	if !ok {
		return p.minimizeRaw(original.Bytes)
	}
	p.root = ast
	if !p.checkValue(ast) {
		return append([]byte(nil), original.Bytes...)
	}

	reduced := reduceValue(ast, p, func(any) {})
	encoded, err := json.Marshal(reduced)
	if err != nil || p.tierOf(encoded) != originalTier {
		return append([]byte(nil), original.Bytes...)
	}
	return encoded
}

// parseCandidate decodes one JSON value while preserving numeric literals so
// minimization does not round IDs or tool values through float64.
func parseCandidate(raw []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return value, true
}

type predicate struct {
	runner    Runner
	label     string
	tier      oracle.DisagreementTier
	canary    string
	remaining int
	root      any // current top-level candidate, so nested string trials can be checked in place
}

func (p *predicate) checkValue(candidate any) bool {
	encoded, err := json.Marshal(candidate)
	if err != nil {
		return false
	}
	return p.checkBytes(encoded)
}

// checkBytes reports whether body still reproduces the finding's tier.
// A tier above originalTier is rejected too, so minimization never changes
// the observed severity of the finding.
func (p *predicate) checkBytes(body []byte) bool {
	if p.remaining <= 0 {
		return false
	}
	p.remaining--
	return p.tierOf(body) == p.tier
}

func (p *predicate) tierOf(body []byte) oracle.DisagreementTier {
	observations := p.runner.RunCase(genjsonrpc.TestCase{
		Label: p.label,
		Bytes: body,
	})
	names := make([]string, 0, len(observations))
	for name := range observations {
		names = append(names, name)
	}
	sort.Strings(names)

	highest := oracle.TierNone
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			tier := oracle.ClassifyWithCanary(observations[names[i]], observations[names[j]], p.canary)
			if tier > highest {
				highest = tier
			}
		}
	}
	return highest
}

// reduceValue applies ddmin-style reduction over the parsed JSON tree. Every
// trial mutates p.root in place through the current node (and set for slices
// and strings) so the predicate always sees the full candidate; failed trials
// are restored before moving on.
func reduceValue(value any, p *predicate, set func(any)) any {
	switch node := value.(type) {
	case map[string]any:
		for _, key := range sortedKeys(node) {
			removed := node[key]
			delete(node, key)
			if !p.checkValue(p.root) {
				node[key] = removed
			}
		}
		for _, key := range sortedKeys(node) {
			k := key
			reduceValue(node[k], p, func(replacement any) { node[k] = replacement })
		}
		return node

	case []any:
		for i := 0; i < len(node); {
			trial := make([]any, 0, len(node)-1)
			trial = append(trial, node[:i]...)
			trial = append(trial, node[i+1:]...)
			set(trial)
			if p.checkValue(p.root) {
				node = trial
			} else {
				set(node)
				i++
			}
		}
		for i := range node {
			idx := i
			reduceValue(node[i], p, func(replacement any) { node[idx] = replacement })
		}
		return node

	case string:
		return reduceString(node, p, set)

	default:
		return value
	}
}

// reduceString binary-searches the shortest prefix that still reproduces the
// tier in the context of the full root candidate, truncating on rune boundaries
// to keep serialized JSON valid UTF-8. It tracks the shortest passing prefix
// rather than assuming monotonicity.
func reduceString(s string, p *predicate, set func(any)) string {
	runes := []rune(s)
	if len(runes) == 0 {
		return s
	}

	checkPrefix := func(n int) bool {
		candidate := string(runes[:n])
		set(candidate)
		ok := p.checkValue(p.root)
		set(s)
		return ok
	}

	best := s
	lo, hi := 0, len(runes)
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		if checkPrefix(mid) {
			best = string(runes[:mid])
			hi = mid
		} else {
			lo = mid
		}
	}
	if checkPrefix(0) {
		best = ""
	}
	set(best)
	return best
}

// minimizeRaw binary-truncates unparseable bytes from the end, keeping the
// shortest prefix that produces the same disagreement (for example, the same
// accept/reject difference between targets).
func (p *predicate) minimizeRaw(raw []byte) []byte {
	if !p.checkBytes(raw) {
		return append([]byte(nil), raw...)
	}

	best := raw
	lo, hi := 0, len(raw)
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		if p.checkBytes(raw[:mid]) {
			best = raw[:mid]
			hi = mid
		} else {
			lo = mid
		}
	}
	if p.checkBytes(nil) {
		best = nil
	}
	if !p.checkBytes(best) {
		return append([]byte(nil), raw...)
	}
	return append([]byte(nil), best...)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
