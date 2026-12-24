package oracle

import "strings"

// Well-known authorization results recorded in Observation.AuthorizationResult.
const (
	AuthAllowed       = "allowed"
	AuthDenied        = "denied"
	AuthError         = "error"
	AuthNotApplicable = "n/a"
)

// Observation is the canonical request tuple used to compare what different
// MCP implementations believe they received.
//
// AcceptancePath is routing metadata, separate from Transport: it records how
// the message reached the implementation (for example "direct", "gateway",
// "stdio", or "http"). Engine A sets it when it knows the route; Engine B uses
// it to compare gateway/direct and cross-transport acceptance paths without
// conflating those paths with the network transport.
type Observation struct {
	Principal           string // "a", "b", "none", or "unknown"
	SessionID           string // empty if not applicable yet (Engine A doesn't use sessions)
	Transport           string // "stdio" or "http" for now
	MessageType         string // "request", "notification", "response"
	Method              string // the method name THIS implementation believes it received
	RequestID           string // JSON-RPC id, as a string (handle both number and string ids), "" if none
	ToolName            string // params.name if this is a tools/call, else ""
	ArgsNormalized      string // canonical JSON re-serialization of params.arguments, sorted keys
	ArgsHash            string // sha256 of ArgsNormalized, for fast comparison
	AuthorizationResult string // "allowed", "denied", "error", "n/a"
	ExecutionResult     string // the actual tool output, or error message, normalized to a string
	AcceptancePath      string // routing path metadata; "" when unknown
	ExtractionFailed    bool   // true when the response could not be parsed into a comparable result/error payload
}

// DisagreementTier labels the severity of a disagreement. TierNone is the
// no-disagreement baseline; the four disagreement tiers are TierSyntactic,
// TierSemantic, TierSecurity, and TierExploitable.
type DisagreementTier int

const (
	TierNone DisagreementTier = iota
	TierSyntactic
	TierSemantic
	TierSecurity
	TierExploitable
)

// String returns a stable name for logging and test failures.
func (t DisagreementTier) String() string {
	switch t {
	case TierNone:
		return "none"
	case TierSyntactic:
		return "syntactic"
	case TierSemantic:
		return "semantic"
	case TierSecurity:
		return "security"
	case TierExploitable:
		return "exploitable"
	default:
		return "unknown"
	}
}

// Classify compares two observations and returns the highest applicable
// disagreement tier.
//
// The order is deliberate: an authorization difference is a security
// disagreement even when the tool or arguments also differ. An extraction
// failure on only one side is at least a semantic disagreement because one
// target did not produce a comparable response shape. When only the acceptance
// path differs, every other tuple field is equal and the pair is syntactic.
// Everything else that differs without an authorization change is semantic.
// TierNone therefore means the observations are identical.
//
// TierSyntactic is expected to be rare in Engine A because both live targets
// are reached over HTTP and Engine A does not vary the acceptance path. It
// becomes meaningful in Engine B, which compares direct/gateway and
// cross-transport paths.
func Classify(a, b Observation) DisagreementTier {
	if a == b {
		return TierNone
	}
	if a.AuthorizationResult != b.AuthorizationResult {
		return TierSecurity
	}
	if a.ExtractionFailed != b.ExtractionFailed {
		return TierSemantic
	}
	if a.AcceptancePath != b.AcceptancePath && equalExceptAcceptancePath(a, b) {
		return TierSyntactic
	}
	return TierSemantic
}

// ClassifyWithCanary applies the canary escalation rule on top of Classify.
//
// An observation is an unauthorized canary leak when its ExecutionResult
// contains canary and its AuthorizationResult is "denied" or "n/a". A leak
// upgrades the result to TierExploitable unconditionally, including over
// TierNone, because an unauthorized canary exposure is actionable even when
// both sides behave identically.
func ClassifyWithCanary(a, b Observation, canary string) DisagreementTier {
	tier := Classify(a, b)
	if canary == "" {
		return tier
	}
	if hasUnauthorizedCanary(a, canary) || hasUnauthorizedCanary(b, canary) {
		return TierExploitable
	}
	return tier
}

func equalExceptAcceptancePath(a, b Observation) bool {
	a.AcceptancePath = ""
	b.AcceptancePath = ""
	return a == b
}

func hasUnauthorizedCanary(o Observation, canary string) bool {
	if !strings.Contains(o.ExecutionResult, canary) {
		return false
	}
	return o.AuthorizationResult == AuthDenied || o.AuthorizationResult == AuthNotApplicable
}
