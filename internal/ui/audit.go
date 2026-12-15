package ui

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// auditModel renders the audit dashboard screen.
type auditModel struct {
	width, height int
	report        audit.AuditReport
	cursor        int
	offset        int // first visible finding; see scrollOffset
}

// listRows is the number of findings that fit under the grade block (seven
// rows) with the selected finding's file and fix lines, less the two-row
// scroll hint when the findings do not all fit.
func (m auditModel) listRows() int {
	rows := m.height - 9
	if len(m.report.Results) > rows {
		rows -= 2
	}
	return max(rows, 1)
}

// syncScroll stores the scroll window for the current cursor.
func (m auditModel) syncScroll() auditModel {
	m.offset = scrollOffset(m.offset, m.cursor, m.listRows(), len(m.report.Results))
	return m
}

func newAuditModel(report audit.AuditReport) auditModel {
	return auditModel{report: report}
}

func gradeColor(g audit.Grade) lipgloss.Color {
	switch g {
	case audit.GradeA:
		return th.Success
	case audit.GradeB:
		return th.Info
	case audit.GradeC:
		return th.Warning
	case audit.GradeD:
		return th.Caution
	default:
		return th.Danger
	}
}

func (m auditModel) update(msg tea.Msg) (auditModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.report.Results)-1 {
				m.cursor++
			}
		case "c":
			if m.cursor >= len(m.report.Results) {
				break
			}
			path := m.report.Results[m.cursor].KeyPath
			if path == "" {
				return m, showStatus(statusNotice, "this finding is not about a file")
			}
			return m, func() tea.Msg { return copyMsg{text: path, what: "path"} }
		}
	}
	return m, nil
}

func (m auditModel) view() string {
	r := m.report
	var sb strings.Builder

	sb.WriteString(sectionHeaderStyle.Width(m.width).Render("Security Audit") + "\n\n")

	// ── Grade + score bar ──────────────────────────────────────────────────────
	gradeStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(gradeColor(r.Grade)).
		Width(3)

	barWidth := m.width - 30
	if barWidth < 10 {
		barWidth = 10
	}

	fmt.Fprintf(&sb, "  Grade  %s  %s  %3d / 100\n",
		gradeStyle.Render(string(r.Grade)),
		ScoreBar(r.Points, barWidth),
		r.Points,
	)

	// ── Counters ───────────────────────────────────────────────────────────────
	crit := severityStyle[audit.Critical].Render(fmt.Sprintf("%d critical", r.CriticalCount))
	warn := severityStyle[audit.Warning].Render(fmt.Sprintf("%d warnings", r.WarningCount))
	info := severityStyle[audit.Info].Render(fmt.Sprintf("%d info", r.InfoCount))
	fmt.Fprintf(&sb, "         %s  ·  %s  ·  %s\n\n", crit, warn, info)

	if len(r.Results) == 0 {
		sb.WriteString("  " + okStyle.Render("✓  No issues found.") + "\n")
		return sb.String()
	}

	// ── Divider ────────────────────────────────────────────────────────────────
	sb.WriteString(dimStyle.Render(strings.Repeat("─", m.width)) + "\n")

	// ── Findings list ──────────────────────────────────────────────────────────
	maxRows := m.listRows()
	start := scrollOffset(m.offset, m.cursor, maxRows, len(r.Results))
	end := start + maxRows
	if end > len(r.Results) {
		end = len(r.Results)
	}

	nameW := m.nameWidth()
	for i := start; i < end; i++ {
		res := r.Results[i]
		selected := i == m.cursor

		body := badgeForSeverity(res.Severity) + "  "
		body += dimStyle.Render(kit.Pad(kit.FitRight(findingName(res.KeyPath), nameW), nameW)) + "  "
		body += kit.FitRight(kit.StripControl(res.Message), m.width-2-colStat-2-nameW-2)
		line := "  " + body
		if selected {
			line = selectedRow(body)
		}
		sb.WriteString(line + "\n")

		if selected && res.KeyPath != "" {
			sb.WriteString("        " + dimStyle.Render("file: "+kit.FitLeft(kit.StripControl(res.KeyPath), m.width-14)) + "\n")
		}
		if selected && res.Fix != "" {
			sb.WriteString("        " + dimStyle.Render(kit.FitRight("fix: "+kit.StripControl(res.Fix), m.width-8)) + "\n")
		}
	}

	// scroll hint
	if len(r.Results) > maxRows {
		fmt.Fprintf(&sb, "\n%s", dimStyle.Render(fmt.Sprintf(
			"  %d–%d of %d  (↑/↓ to scroll)",
			start+1, end, len(r.Results),
		)))
	}

	return sb.String()
}

// findingName is the short label of the file a finding is about, "-" for one
// that is about no file (a missing ssh-agent).
func findingName(path string) string {
	if path == "" {
		return "-"
	}
	return kit.StripControl(filepath.Base(path))
}

// nameWidth is the width of the file column: the longest label, capped so the
// message keeps most of an 80-column row.
func (m auditModel) nameWidth() int {
	w := 1
	for _, res := range m.report.Results {
		w = max(w, len([]rune(findingName(res.KeyPath))))
	}
	return min(w, 16)
}

func badgeForSeverity(s audit.Severity) string {
	icons := map[audit.Severity]string{
		audit.Critical: "✗",
		audit.Warning:  "⚠",
		audit.Info:     "i",
	}
	if style, ok := severityBadge[s]; ok {
		return style.Render(padBadgeLabel(icons[s] + " " + string(s)))
	}
	return okBadgeStyle.Render(padBadgeLabel("✓ OK"))
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m auditModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	return m.syncScroll()
}

func (m auditModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	next, cmd := m.update(msg)
	return next.syncScroll(), cmd
}

func (m auditModel) bindings() []key.Binding {
	return []key.Binding{kit.KeyMove.Bind("move"), kit.KeyCopy.Bind("copy path")}
}

func (m auditModel) capturing() bool { return false }

func (m auditModel) inputLine(int) string { return "" }

func (m auditModel) summary() string {
	return fmt.Sprintf("grade %s · %d/100", m.report.Grade, m.report.Points)
}

func (m auditModel) refresh(d *appData) screen {
	m.report = d.report
	m.cursor = min(m.cursor, max(len(m.report.Results)-1, 0))
	return m.syncScroll()
}
