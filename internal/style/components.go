package style

import (
	"strings"
	"unicode/utf8"

	"charm.land/lipgloss/v2"
)

func Title(s string) string {
	return lipgloss.Sprint(lipgloss.NewStyle().Foreground(Accent).Bold(true).Render(s))
}

func Banner(s string) string {
	width := utf8.RuneCountInString(s)
	border := strings.Repeat("─", width+4)
	text := "╭" + border + "╮\n│  " + s + "  │\n╰" + border + "╯"
	return lipgloss.Sprint(lipgloss.NewStyle().Foreground(Accent).Bold(true).Render(text))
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
