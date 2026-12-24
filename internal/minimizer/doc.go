// Package minimizer implements structure-aware delta debugging over parsed
// JSON-RPC request trees. Given an enginea.Runner pointed at already-running
// reference targets, Minimize removes object keys, array elements, and string
// suffixes while the same disagreement tier still reproduces.
//
// Cases that do not parse as JSON (genjsonrpc.MalformedJSON) fall back to
// binary truncation of the raw bytes from the end. Minimization never changes
// the observed tier: a reduction that loses or escalates the tier is rejected,
// and the final reproducer is re-verified before it is returned.
package minimizer
