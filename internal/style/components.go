package style

import (
	"strings"

	"charm.land/lipgloss/v2"
)

func Title(s string) string {
	return lipgloss.Sprint(lipgloss.NewStyle().Foreground(Accent).Bold(true).Render(s))
}

const bannerArt = "     ___\n    |_  |\n    |_|_|----+  mcp-desync\n    |   |    |  protocol desync harness\n    |___|----+"

func Banner() string {
	style := lipgloss.NewStyle().Foreground(Accent).Bold(true).Inline(true)
	lines := strings.Split(bannerArt, "\n")
	for i := range lines {
		lines[i] = style.Render(lines[i])
	}
	return lipgloss.Sprint(strings.Join(lines, "\n"))
}

func Label(s string) string {
	return lipgloss.Sprint(lipgloss.NewStyle().Foreground(Muted).Render(s))
}

func StatusLine(ok bool, msg string) string {
	marker := "✓"
	color := Success
	if !ok {
		marker = "✗"
		color = Danger
	}
	return lipgloss.Sprint(lipgloss.NewStyle().Foreground(color).Render(marker + " " + msg))
}
