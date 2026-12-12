package idp

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	// ErrMalformedToken indicates that a token is not a valid two-segment
	// base64url-encoded payload and signature pair.
	ErrMalformedToken = errors.New("idp: malformed token")
	// ErrInvalidSignature indicates that a token's signature does not verify
	// against the provider's public key.
	ErrInvalidSignature = errors.New("idp: invalid signature")
	// ErrExpiredToken indicates that a token's expiration time has passed.
	ErrExpiredToken = errors.New("idp: expired token")
	// ErrRevokedToken indicates that a token's ID has been revoked.
	ErrRevokedToken = errors.New("idp: revoked token")
)

// Provider is an in-memory identity provider with a per-process Ed25519
// signing key and revocation set.
type Provider struct {
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey

	mu      sync.RWMutex
	revoked map[string]struct{}
}

// IDP is an alias for Provider, matching the identity-provider role.
type IDP = Provider

type claims struct {
	Subject   string `json:"sub"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	TokenID   string `json:"jti"`
}

// New creates a provider with a fresh Ed25519 signing key. The key is
// intentionally throwaway and is never persisted.
func New() *Provider {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("idp: generate signing key: %v", err))
	}

	return &Provider{
		publicKey:  publicKey,
		privateKey: privateKey,
		revoked:    make(map[string]struct{}),
	}
}

// IssueToken returns a compact token of the form
// base64url(payload).base64url(signature), where the signature covers the
// exact JSON payload bytes.
func (p *Provider) IssueToken(principal string, ttl time.Duration) string {
	now := time.Now()
	payload, err := json.Marshal(claims{
		Subject:   principal,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
		TokenID:   newTokenID(),
	})
	if err != nil {
		panic(fmt.Sprintf("idp: marshal claims: %v", err))
	}

	signature := ed25519.Sign(p.privateKey, payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(signature)
}

// Verify checks the token's signature, expiration, and revocation status, and
// returns the token's subject.
func (p *Provider) Verify(token string) (principal string, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return "", ErrMalformedToken
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", fmt.Errorf("%w: payload: %v", ErrMalformedToken, err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("%w: signature: %v", ErrMalformedToken, err)
	}
	if len(signature) != ed25519.SignatureSize {
		return "", ErrInvalidSignature
	}
	if !ed25519.Verify(p.publicKey, payload, signature) {
		return "", ErrInvalidSignature
	}

	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return "", fmt.Errorf("%w: payload JSON: %v", ErrMalformedToken, err)
	}
	if time.Now().Unix() >= c.ExpiresAt {
		return "", ErrExpiredToken
	}

	p.mu.RLock()
	_, revoked := p.revoked[c.TokenID]
	p.mu.RUnlock()
	if revoked {
		return "", ErrRevokedToken
	}

	return c.Subject, nil
}

// Revoke immediately adds jti to the provider's in-memory revocation set.
func (p *Provider) Revoke(jti string) {
	p.mu.Lock()
	p.revoked[jti] = struct{}{}
	p.mu.Unlock()
}

// newTokenID returns a random RFC 4122 version 4 UUID-like identifier.
func newTokenID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("idp: generate token id: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
