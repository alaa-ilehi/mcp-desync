package idp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	principalA = "Principal A"
	principalB = "Principal B"
)

func TestVerify(t *testing.T) {
	tests := []struct {
		name          string
		token         func(t *testing.T, p *Provider) string
		wantPrincipal string
		wantErr       error
	}{
		{
			name: "valid round trip for principal A",
			token: func(t *testing.T, p *Provider) string {
				t.Helper()
				return p.IssueToken(principalA, time.Minute)
			},
			wantPrincipal: principalA,
		},
		{
			name: "valid round trip for principal B",
			token: func(t *testing.T, p *Provider) string {
				t.Helper()
				return p.IssueToken(principalB, time.Minute)
			},
			wantPrincipal: principalB,
		},
		{
			name: "expired token rejected",
			token: func(t *testing.T, p *Provider) string {
				t.Helper()
				return p.IssueToken(principalA, -time.Minute)
			},
			wantErr: ErrExpiredToken,
		},
		{
			name: "tampered signature rejected",
			token: func(t *testing.T, p *Provider) string {
				t.Helper()
				token := p.IssueToken(principalA, time.Minute)
				payload, signature := splitToken(t, token)
				signature[0] ^= 0xff
				return joinToken(payload, signature)
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "tampered payload rejected",
			token: func(t *testing.T, p *Provider) string {
				t.Helper()
				token := p.IssueToken(principalA, time.Minute)
				payload, signature := splitToken(t, token)

				var raw map[string]any
				if err := json.Unmarshal(payload, &raw); err != nil {
					t.Fatalf("unmarshal payload: %v", err)
				}
				raw["sub"] = principalB
				tamperedPayload, err := json.Marshal(raw)
				if err != nil {
					t.Fatalf("marshal tampered payload: %v", err)
				}
				return joinToken(tamperedPayload, signature)
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "revoked token rejected immediately",
			token: func(t *testing.T, p *Provider) string {
				t.Helper()
				token := p.IssueToken(principalA, time.Minute)
				if _, err := p.Verify(token); err != nil {
					t.Fatalf("token should be valid before revocation: %v", err)
				}

				payload, _ := splitToken(t, token)
				var c claims
				if err := json.Unmarshal(payload, &c); err != nil {
					t.Fatalf("unmarshal payload: %v", err)
				}
				if time.Now().Unix() >= c.ExpiresAt {
					t.Fatal("test setup error: token already expired")
				}

				p.Revoke(c.TokenID)
				return token
			},
			wantErr: ErrRevokedToken,
		},
		{
			name: "malformed token rejected",
			token: func(t *testing.T, p *Provider) string {
				t.Helper()
				return "not-a-token"
			},
			wantErr: ErrMalformedToken,
		},
		{
			name: "invalid base64 rejected",
			token: func(t *testing.T, p *Provider) string {
				t.Helper()
				return "!!!.!!!"
			},
			wantErr: ErrMalformedToken,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := New()
			token := tt.token(t, p)

			gotPrincipal, err := p.Verify(token)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Verify() error = %v, want %v", err, tt.wantErr)
			}
			if gotPrincipal != tt.wantPrincipal {
				t.Fatalf("Verify() principal = %q, want %q", gotPrincipal, tt.wantPrincipal)
			}
		})
	}
}

func TestIssueTokenClaims(t *testing.T) {
	p := New()

	before := time.Now().Unix()
	token := p.IssueToken(principalA, time.Minute)
	after := time.Now().Unix()

	payload, _ := splitToken(t, token)
	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}

	if c.Subject != principalA {
		t.Errorf("sub = %q, want %q", c.Subject, principalA)
	}
	if c.IssuedAt < before || c.IssuedAt > after {
		t.Errorf("iat = %d, want between %d and %d", c.IssuedAt, before, after)
	}
	if c.ExpiresAt != c.IssuedAt+60 {
		t.Errorf("exp = %d, want iat+60 (%d)", c.ExpiresAt, c.IssuedAt+60)
	}
	if len(c.TokenID) != 36 || strings.Count(c.TokenID, "-") != 4 {
		t.Errorf("jti = %q, want UUID-like 36-character string", c.TokenID)
	}

	otherPayload, _ := splitToken(t, p.IssueToken(principalA, time.Minute))
	var other claims
	if err := json.Unmarshal(otherPayload, &other); err != nil {
		t.Fatalf("unmarshal second payload: %v", err)
	}
	if c.TokenID == other.TokenID {
		t.Errorf("two tokens share jti %q", c.TokenID)
	}
}

func TestRevokeConcurrentWithVerify(t *testing.T) {
	p := New()
	token := p.IssueToken(principalA, time.Minute)

	payload, _ := splitToken(t, token)
	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}

	const verifiers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(verifiers + 1)

	for i := 0; i < verifiers; i++ {
		go func() {
			defer wg.Done()
			<-start
			_, _ = p.Verify(token)
		}()
	}
	go func() {
		defer wg.Done()
		<-start
		p.Revoke(c.TokenID)
	}()

	close(start)
	wg.Wait()

	if _, err := p.Verify(token); !errors.Is(err, ErrRevokedToken) {
		t.Fatalf("Verify() after concurrent revocation error = %v, want %v", err, ErrRevokedToken)
	}
}

func splitToken(t *testing.T, token string) ([]byte, []byte) {
	t.Helper()

	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		t.Fatalf("token has %d segments, want 2", len(parts))
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	return payload, signature
}

func joinToken(payload, signature []byte) string {
	return base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(signature)
}
