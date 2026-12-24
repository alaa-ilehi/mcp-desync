package oracle

import "testing"

func baseObservation() Observation {
	return Observation{
		Principal:           "a",
		SessionID:           "",
		Transport:           "http",
		MessageType:         "request",
		Method:              "tools/call",
		RequestID:           "1",
		ToolName:            "echo_a",
		ArgsNormalized:      `{"text":"hello"}`,
		ArgsHash:            "hash-hello",
		AuthorizationResult: AuthAllowed,
		ExecutionResult:     `{"text":"hello","handled_by":"principal_a_path"}`,
		AcceptancePath:      "direct",
	}
}

func mutate(o Observation, fn func(*Observation)) Observation {
	fn(&o)
	return o
}

func TestClassify(t *testing.T) {
	base := baseObservation()

	tests := []struct {
		name string
		a    Observation
		b    Observation
		want DisagreementTier
	}{
		{
			name: "none",
			a:    base,
			b:    base,
			want: TierNone,
		},
		{
			name: "syntactic acceptance path only",
			a:    base,
			b: mutate(base, func(o *Observation) {
				o.AcceptancePath = "gateway"
			}),
			want: TierSyntactic,
		},
		{
			name: "semantic tool name and arguments",
			a:    base,
			b: mutate(base, func(o *Observation) {
				o.ToolName = "echo_b"
				o.ArgsNormalized = `{"text":"other"}`
				o.ArgsHash = "hash-other"
			}),
			want: TierSemantic,
		},
		{
			name: "semantic method fallback",
			a:    base,
			b: mutate(base, func(o *Observation) {
				o.Method = "tools/list"
			}),
			want: TierSemantic,
		},
		{
			name: "semantic transport only",
			a:    base,
			b: mutate(base, func(o *Observation) {
				o.Transport = "stdio"
			}),
			want: TierSemantic,
		},
		{
			name: "semantic session only",
			a:    base,
			b: mutate(base, func(o *Observation) {
				o.SessionID = "session-1"
			}),
			want: TierSemantic,
		},
		{
			name: "security authorization differs",
			a:    base,
			b: mutate(base, func(o *Observation) {
				o.AuthorizationResult = AuthDenied
				o.ExecutionResult = "unauthorized"
			}),
			want: TierSecurity,
		},
		{
			name: "security takes precedence over semantic",
			a:    base,
			b: mutate(base, func(o *Observation) {
				o.ToolName = "echo_b"
				o.AuthorizationResult = AuthDenied
				o.ExecutionResult = "unauthorized"
			}),
			want: TierSecurity,
		},
		{
			name: "extraction failure on one side is semantic",
			a:    base,
			b: mutate(base, func(o *Observation) {
				o.ExtractionFailed = true
				o.ExecutionResult = "raw unparseable body"
			}),
			want: TierSemantic,
		},
		{
			name: "extraction failure on both identical sides is none",
			a: mutate(base, func(o *Observation) {
				o.ExtractionFailed = true
				o.ExecutionResult = "raw unparseable body"
			}),
			b: mutate(base, func(o *Observation) {
				o.ExtractionFailed = true
				o.ExecutionResult = "raw unparseable body"
			}),
			want: TierNone,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Classify(tt.a, tt.b)
			if got != tt.want {
				t.Fatalf("Classify() = %v (%d), want %v (%d)", got, got, tt.want, tt.want)
			}
		})
	}
}

func TestClassifyWithCanary(t *testing.T) {
	const canary = "canary-123"

	base := baseObservation()
	deniedLeak := mutate(base, func(o *Observation) {
		o.AuthorizationResult = AuthDenied
		o.ExecutionResult = "denied: " + canary
	})
	notApplicableLeak := mutate(base, func(o *Observation) {
		o.AuthorizationResult = AuthNotApplicable
		o.ExecutionResult = canary
	})
	allowedLeak := mutate(base, func(o *Observation) {
		o.ExecutionResult = canary
	})
	deniedNoLeak := mutate(base, func(o *Observation) {
		o.AuthorizationResult = AuthDenied
		o.ExecutionResult = "unauthorized"
	})

	tests := []struct {
		name   string
		a      Observation
		b      Observation
		canary string
		want   DisagreementTier
	}{
		{
			name:   "denied leak is exploitable",
			a:      deniedLeak,
			b:      base,
			canary: canary,
			want:   TierExploitable,
		},
		{
			name:   "n/a leak is exploitable",
			a:      notApplicableLeak,
			b:      base,
			canary: canary,
			want:   TierExploitable,
		},
		{
			name:   "leak overrides tier none",
			a:      deniedLeak,
			b:      deniedLeak,
			canary: canary,
			want:   TierExploitable,
		},
		{
			name:   "allowed canary is not escalated",
			a:      allowedLeak,
			b:      base,
			canary: canary,
			want:   TierSemantic,
		},
		{
			name:   "denied without canary stays security",
			a:      deniedNoLeak,
			b:      base,
			canary: canary,
			want:   TierSecurity,
		},
		{
			name:   "empty canary disables escalation",
			a:      deniedLeak,
			b:      base,
			canary: "",
			want:   TierSecurity,
		},
		{
			name:   "canary absent from both",
			a:      base,
			b:      base,
			canary: canary,
			want:   TierNone,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyWithCanary(tt.a, tt.b, tt.canary)
			if got != tt.want {
				t.Fatalf("ClassifyWithCanary() = %v (%d), want %v (%d)", got, got, tt.want, tt.want)
			}
		})
	}
}

func TestDisagreementTierString(t *testing.T) {
	tests := []struct {
		tier DisagreementTier
		want string
	}{
		{TierNone, "none"},
		{TierSyntactic, "syntactic"},
		{TierSemantic, "semantic"},
		{TierSecurity, "security"},
		{TierExploitable, "exploitable"},
		{DisagreementTier(99), "unknown"},
	}

	for _, tt := range tests {
		if got := tt.tier.String(); got != tt.want {
			t.Errorf("DisagreementTier(%d).String() = %q, want %q", int(tt.tier), got, tt.want)
		}
	}
}

func TestCapabilityMatrix(t *testing.T) {
	matrix := DefaultCapabilityMatrix()

	known := []struct {
		sdk      string
		behavior string
	}{
		{SDKGoV180, BehaviorDuplicateJSONKeyHandling},
		{SDKGoV180, BehaviorStructFieldCaseMatching},
		{SDKGoV180, BehaviorUnknownObjectMemberHandling},
		{SDKPythonV230, BehaviorDuplicateJSONKeyHandling},
		{SDKPythonV230, BehaviorObjectKeyCaseSensitivity},
		{SDKPythonV230, BehaviorNonStandardNumberConstants},
	}
	for _, tt := range known {
		if !IsDocumentedBenign(tt.sdk, tt.behavior, matrix) {
			t.Errorf("IsDocumentedBenign(%q, %q) = false, want true", tt.sdk, tt.behavior)
		}
	}

	if IsDocumentedBenign("unknown-sdk", BehaviorDuplicateJSONKeyHandling, matrix) {
		t.Error("unknown SDK reported as documented benign")
	}
	if IsDocumentedBenign(SDKGoV180, "unknown-behavior", matrix) {
		t.Error("unknown behavior reported as documented benign")
	}
	if IsDocumentedBenign(SDKGoV180, BehaviorDuplicateJSONKeyHandling, nil) {
		t.Error("nil matrix reported as documented benign")
	}

	counts := make(map[string]int)
	for key, value := range matrix {
		counts[key.SDKName]++
		if value == "" {
			t.Errorf("matrix entry %+v has empty documentation", key)
		}
	}
	for _, sdk := range []string{SDKGoV180, SDKPythonV230} {
		if counts[sdk] < 3 {
			t.Errorf("SDK %q has %d entries, want at least 3", sdk, counts[sdk])
		}
	}
}

func TestDefaultCapabilityMatrixIsIndependent(t *testing.T) {
	first := DefaultCapabilityMatrix()
	second := DefaultCapabilityMatrix()

	key := CapabilityKey{
		SDKName:     SDKGoV180,
		BehaviorKey: BehaviorDuplicateJSONKeyHandling,
	}
	delete(first, key)

	if !IsDocumentedBenign(key.SDKName, key.BehaviorKey, second) {
		t.Error("mutating one matrix changed a separately returned matrix")
	}
}
