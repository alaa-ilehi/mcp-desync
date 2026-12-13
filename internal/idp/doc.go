// Package idp implements a throwaway mock identity provider that issues
// Ed25519-signed bearer tokens for test principals and supports immediate
// in-memory revocation. The default signing key is generated fresh for each
// process and is never persisted; NewFromEncodedSeed and
// NewVerifierFromEncodedPublicKey let separate processes share one throwaway
// key so a token minted by the harness can be verified by a reference target.
package idp
