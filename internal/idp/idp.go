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

// Provider is an in-memory identity provider with an Ed25519 signing key,
// which may be process-local or shared through a seed, and a revocation set.
// Verify-only providers hold just the public key.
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

// NewFromSeed returns a signing provider whose Ed25519 key is derived from
// seed, which must be ed25519.SeedSize bytes. The same seed always produces the
// same key, so a token minted in one process can be verified by another process
// configured with EncodedPublicKey.
func NewFromSeed(seed []byte) (*Provider, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("idp: seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}

	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("idp: derived key is not an Ed25519 public key")
	}

	return &Provider{
		publicKey:  publicKey,
		privateKey: privateKey,
		revoked:    make(map[string]struct{}),
	}, nil
}

// NewFromEncodedSeed decodes a raw base64url (unpadded) Ed25519 seed and
// returns a signing provider.
func NewFromEncodedSeed(encoded string) (*Provider, error) {
	seed, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("idp: decode seed: %w", err)
	}
	return NewFromSeed(seed)
}

// NewVerifierFromEncodedPublicKey decodes a raw base64url (unpadded) Ed25519
// public key and returns a verify-only provider. The returned provider cannot
// issue tokens.
func NewVerifierFromEncodedPublicKey(encoded string) (*Provider, error) {
	publicKey, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("idp: decode public key: %w", err)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("idp: public key must be %d bytes, got %d", ed25519.PublicKeySize, len(publicKey))
	}

	return &Provider{
		publicKey: ed25519.PublicKey(publicKey),
		revoked:   make(map[string]struct{}),
	}, nil
}

// CanSign reports whether the provider holds a private key and can issue
// tokens.
func (p *Provider) CanSign() bool {
	return len(p.privateKey) != 0
}

// EncodedSeed returns the raw base64url (unpadded) Ed25519 seed, or "" for a
// verify-only provider.
func (p *Provider) EncodedSeed() string {
	if !p.CanSign() {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(p.privateKey.Seed())
}

// EncodedPublicKey returns the raw base64url (unpadded) Ed25519 public key.
func (p *Provider) EncodedPublicKey() string {
	return base64.RawURLEncoding.EncodeToString(p.publicKey)
}

// IssueToken returns a compact token of the form
// base64url(payload).base64url(signature), where the signature covers the
// exact JSON payload bytes.
func (p *Provider) IssueToken(principal string, ttl time.Duration) string {
	if !p.CanSign() {
		panic("idp: verify-only provider cannot issue tokens")
	}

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
