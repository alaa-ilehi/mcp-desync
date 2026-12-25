package style

import (
	"strings"

	"charm.land/lipgloss/v2"
	"charm.land/lipgloss/v2/table"
	"github.com/alaa-ilehi/mcp-desync/internal/oracle"
)

func FindingsTable(headers []string, rows [][]string) string {
	if len(headers) == 0 {
		return ""
	}

	tierColumn := -1
	for i, header := range headers {
		if strings.EqualFold(strings.TrimSpace(header), "tier") {
			tierColumn = i
			break
		}
	}

	t := table.New().
		Border(lipgloss.RoundedBorder()).
		Headers(headers...).
		Rows(rows...)
	t.StyleFunc(func(row, column int) lipgloss.Style {
		if row == table.HeaderRow {
			return lipgloss.NewStyle().Padding(0, 1).Foreground(Accent).Bold(true)
		}
		if column == tierColumn && row >= 0 && row < len(rows) && column < len(rows[row]) {
			if tier, ok := parseTier(rows[row][column]); ok {
				return TierStyle(tier).Padding(0, 1)
			}
		}
		return lipgloss.NewStyle().Padding(0, 1).Foreground(Neutral)
	})
	return lipgloss.Sprint(t.Render())
}

func parseTier(value string) (oracle.DisagreementTier, bool) {
	value = strings.TrimSpace(value)
	for tier := oracle.TierNone; tier <= oracle.TierExploitable; tier++ {
		if strings.EqualFold(value, tier.String()) {
			return tier, true
		}
	}
	return oracle.TierNone, false
}
