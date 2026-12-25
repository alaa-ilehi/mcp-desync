package style

import (
	"image/color"
	"os"
	"sync"

	"charm.land/lipgloss/v2"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
	"github.com/charmbracelet/colorprofile"
)

type AdaptiveColor struct {
	Light color.Color
	Dark  color.Color
}

func (c AdaptiveColor) RGBA() (uint32, uint32, uint32, uint32) {
	return lipgloss.LightDark(isDarkBackground())(c.Light, c.Dark).RGBA()
}

var (
	backgroundOnce     sync.Once
	darkBackground     bool
	backgroundDetector = func() bool {
		if lipgloss.Writer.Profile <= colorprofile.ASCII {
			return false
		}
		return lipgloss.HasDarkBackground(os.Stdin, os.Stdout)
	}
)

var (
	Neutral = AdaptiveColor{Light: lipgloss.Color("#343A40"), Dark: lipgloss.Color("#DEE2E6")}
	Muted   = AdaptiveColor{Light: lipgloss.Color("#687078"), Dark: lipgloss.Color("#9BA3AB")}
	Success = AdaptiveColor{Light: lipgloss.Color("#237A4B"), Dark: lipgloss.Color("#77C69A")}
	Warning = AdaptiveColor{Light: lipgloss.Color("#8A5A00"), Dark: lipgloss.Color("#D9B267")}
	Danger  = AdaptiveColor{Light: lipgloss.Color("#B23B3B"), Dark: lipgloss.Color("#E38383")}
	Accent  = AdaptiveColor{Light: lipgloss.Color("#3F5E88"), Dark: lipgloss.Color("#8DAEDB")}
)

func isDarkBackground() bool {
	backgroundOnce.Do(func() {
		darkBackground = backgroundDetector()
	})
	return darkBackground
}

func TierStyle(t oracle.DisagreementTier) lipgloss.Style {
	switch t {
	case oracle.TierSemantic:
		return lipgloss.NewStyle().Foreground(Warning)
	case oracle.TierSecurity, oracle.TierExploitable:
		return lipgloss.NewStyle().Foreground(Danger).Bold(true)
	case oracle.TierNone, oracle.TierSyntactic:
		return lipgloss.NewStyle().Foreground(Muted)
	default:
		return lipgloss.NewStyle().Foreground(Muted)
	}
}
