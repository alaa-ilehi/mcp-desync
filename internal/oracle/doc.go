// Package oracle provides the canonical observation tuple used to compare what
// different MCP implementations think a request means, together with a
// four-tier disagreement classifier that labels each disagreement from benign
// to request-smuggling-shaped desync. TierNone is the no-disagreement baseline
// outside that four-tier count.
package oracle
