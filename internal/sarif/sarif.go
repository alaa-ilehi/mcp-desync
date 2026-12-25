package sarif

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

// Reportable is the minimal finding surface both engines expose for reporting.
type Reportable interface {
	Label() string
	HighestTier() oracle.DisagreementTier
	Summary() string       // human-readable: which targets/engine disagreed, on what
	MinimizedJSON() string // "" if not applicable (e.g. engineb findings, or unminimized)
}

const (
	SchemaVersion = "2.1.0"
	SchemaURI     = "https://json.schemastore.org/sarif-2.1.0.json"
	DriverName    = "mcp-desync"
	DriverVersion = "0.1.0"
)

type logFile struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool    tool     `json:"tool"`
	Results []result `json:"results"`
}

type tool struct {
	Driver driver `json:"driver"`
}

type driver struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type result struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   message    `json:"message"`
	Locations []location `json:"locations,omitempty"`
}

type message struct {
	Text string `json:"text"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
}

type artifactLocation struct {
	URI string `json:"uri"`
}

// ToSARIF renders findings as a minimal SARIF 2.1.0 document independently of console styling.
// Findings at TierSyntactic and TierNone are omitted (no SARIF level).
func ToSARIF(findings []Reportable) []byte {
	results := make([]result, 0, len(findings))
	for _, f := range findings {
		level, ok := levelForTier(f.HighestTier())
		if !ok {
			continue
		}
		results = append(results, result{
			RuleID:  ruleIDForTier(f.HighestTier()),
			Level:   level,
			Message: message{Text: formatMessage(f)},
			Locations: []location{{
				PhysicalLocation: physicalLocation{
					ArtifactLocation: artifactLocation{URI: "finding/" + f.Label()},
				},
			}},
		})
	}

	out := logFile{
		Schema:  SchemaURI,
		Version: SchemaVersion,
		Runs: []run{{
			Tool:    tool{Driver: driver{Name: DriverName, Version: DriverVersion}},
			Results: results,
		}},
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		// Marshaling known static structs should not fail; fall back to a
		// minimal valid SARIF document rather than returning partial bytes.
		b, _ = json.Marshal(out)
	}
	return append(b, '\n')
}

func levelForTier(tier oracle.DisagreementTier) (string, bool) {
	switch tier {
	case oracle.TierExploitable:
		return "error", true
	case oracle.TierSecurity:
		return "warning", true
	case oracle.TierSemantic:
		return "note", true
	case oracle.TierSyntactic, oracle.TierNone:
		return "", false
	default:
		return "", false
	}
}

func ruleIDForTier(tier oracle.DisagreementTier) string {
	return fmt.Sprintf("mcp-desync/disagreement/%s", tier.String())
}

func formatMessage(f Reportable) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[%s] %s\n%s", f.HighestTier().String(), f.Label(), f.Summary())
	if min := f.MinimizedJSON(); min != "" {
		b.WriteString("\n\nMinimized reproducer:\n")
		b.WriteString(min)
		if !strings.HasSuffix(min, "\n") {
			b.WriteString("\n")
		}
	}
	return b.String()
}
