package style

import (
	"strings"
	"sync"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
	"github.com/charmbracelet/colorprofile"
)

func TestTierStyleMappings(t *testing.T) {
	oldProfile := lipgloss.Writer.Profile
	oldBackgroundOnce := backgroundOnce
	oldDarkBackground := darkBackground
	oldBackgroundDetector := backgroundDetector
	t.Cleanup(func() {
		lipgloss.Writer.Profile = oldProfile
		backgroundOnce = oldBackgroundOnce
		darkBackground = oldDarkBackground
		backgroundDetector = oldBackgroundDetector
	})
	lipgloss.Writer.Profile = colorprofile.TrueColor
	backgroundOnce = sync.Once{}
	darkBackground = false
	backgroundDetector = func() bool { return false }

	tiers := []oracle.DisagreementTier{
		oracle.TierNone,
		oracle.TierSyntactic,
		oracle.TierSemantic,
		oracle.TierSecurity,
		oracle.TierExploitable,
	}
	rendered := make(map[oracle.DisagreementTier]string, len(tiers))
	distinct := make(map[string]struct{}, len(tiers))
	for _, tier := range tiers {
		rendered[tier] = lipgloss.Sprint(TierStyle(tier).Render("finding"))
		distinct[rendered[tier]] = struct{}{}
	}

	if len(distinct) != 3 {
		t.Fatalf("got %d distinct rendered styles, want 3 per the tier mapping", len(distinct))
	}
	if rendered[oracle.TierNone] != rendered[oracle.TierSyntactic] {
		t.Error("TierNone and TierSyntactic should share Muted styling")
	}
	if rendered[oracle.TierSecurity] != rendered[oracle.TierExploitable] {
		t.Error("TierSecurity and TierExploitable should share Danger+Bold styling")
	}
	if rendered[oracle.TierNone] == rendered[oracle.TierSemantic] ||
		rendered[oracle.TierSemantic] == rendered[oracle.TierSecurity] {
		t.Error("muted, warning, and danger styles should render distinctly")
	}
}

func TestFindingsTableContentWithoutColor(t *testing.T) {
	oldProfile := lipgloss.Writer.Profile
	t.Cleanup(func() { lipgloss.Writer.Profile = oldProfile })
	lipgloss.Writer.Profile = colorprofile.NoTTY

	got := FindingsTable(
		[]string{"Tier", "Label", "Targets", "Summary"},
		[][]string{{"security", "case-a", "go-current, python-current", "execution-result differs"}},
	)
	for _, want := range []string{"Tier", "Label", "Targets", "Summary", "security", "case-a", "go-current, python-current", "execution-result differs"} {
		if !strings.Contains(got, want) {
			t.Errorf("FindingsTable() missing %q:\n%s", want, got)
		}
	}
	if !strings.Contains(got, "│ Tier ") {
		t.Errorf("FindingsTable() is missing cell padding:\n%s", got)
	}
	if strings.Contains(got, "\x1b[") {
		t.Errorf("FindingsTable() contains ANSI escapes with NoTTY profile:\n%q", got)
	}
}

func TestBannerMatchesExactLiteral(t *testing.T) {
	oldProfile := lipgloss.Writer.Profile
	oldBackgroundOnce := backgroundOnce
	oldDarkBackground := darkBackground
	oldBackgroundDetector := backgroundDetector
	t.Cleanup(func() {
		lipgloss.Writer.Profile = oldProfile
		backgroundOnce = oldBackgroundOnce
		darkBackground = oldDarkBackground
		backgroundDetector = oldBackgroundDetector
	})
	lipgloss.Writer.Profile = colorprofile.NoTTY
	backgroundOnce = sync.Once{}
	darkBackground = false
	backgroundDetector = func() bool { return false }

	got := Banner()
	want := "     ___\n    |_  |\n    |_|_|----+  mcp-desync\n    |   |    |  protocol desync harness\n    |___|----+"
	if got != want {
		t.Fatalf("Banner() = %q, want %q", got, want)
	}
}
