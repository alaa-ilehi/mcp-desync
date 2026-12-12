// Package idp implements a throwaway mock identity provider that issues
// Ed25519-signed bearer tokens for test principals and supports immediate
// in-memory revocation. The signing key is generated fresh for each process
// and is never persisted.
package idp
