package ui

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/audit"
)

// stepLoad gives the screens what the frame steps do not read from disk
// themselves: known_hosts, the backups, an identity, and a leftover finding.
func stepLoad(t *testing.T, m Model) Model {
	t.Helper()
	entries, err := app.LoadKnownHosts(m.sshDir)
	if err != nil {
		t.Fatal(err)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	// crowdedModel's backups are empty files, which are not listed.
	for i := range 30 {
		name := fmt.Sprintf("2026-02-%02d_00-00-00.tar.age", i)
		if err := writeDummyBackups(app.BackupDir(m.vaultDir), name); err != nil {
			t.Fatal(err)
		}
	}
	leftover := filepath.Join(m.sshDir, ".tmp-1234567890")
	m.knownHostsEntries, m.backups, m.identity = entries, app.ListBackups(m.vaultDir), id
	m.report.Results = append([]audit.AuditResult{{
		KeyPath: leftover, Severity: audit.Critical, Category: audit.CategorySystem,
		Message: "Leftover file from an interrupted operation",
		Fix:     "Check what it holds, then remove it: rm " + leftover,
	}}, m.report.Results...)
	// The cursor stays on its finding across a refresh; go to the new first one.
	return stepKeys("g")(t, m.refreshAll())
}

func stepNothing(t *testing.T, m Model) Model {
	t.Helper()
	m.knownHostsEntries, m.backups, m.report = nil, nil, audit.AuditReport{Points: 100, Grade: audit.GradeA}
	return m.refreshAll()
}

func TestFrame_ListTabs(t *testing.T) {
	long := strings.Repeat("no-such-thing-", 12)
	on := func(s Screen, steps ...frameStep) frameStep {
		return stepThen(append([]frameStep{stepGoTo(s), stepLoad}, steps...)...)
	}
	keysTo, typed := stepKeys, stepType
	message := stepStatus(strings.Repeat("a long error message ", 20))
	unsaved := func(t *testing.T, m Model) Model {
		m.cfg.Modified = true
		return m.refreshAll()
	}
	busy := func(t *testing.T, m Model) Model {
		next, _ := m.Update(busyMsg{label: "restoring from " + long, token: 1})
		return next.(Model)
	}

	checkFrameModes(t, []frameMode{
		{"audit", on(ScreenAudit)},
		{"audit end", on(ScreenAudit, keysTo("G"))},
		{"audit typing", on(ScreenAudit, keysTo("/"), typed(long))},
		{"audit no match", on(ScreenAudit, keysTo("/"), typed(long), keysTo("enter"))},
		{"audit filtered", on(ScreenAudit, keysTo("/"), typed("deploy"), keysTo("enter", "G"))},
		{"audit question", on(ScreenAudit, keysTo("d"))},
		{"audit message", on(ScreenAudit, keysTo("G"), message)},
		{"audit help", on(ScreenAudit, keysTo("?"))},
		{"audit nothing", stepThen(stepGoTo(ScreenAudit), stepNothing)},

		{"known hosts", on(ScreenKnownHosts)},
		{"known hosts end", on(ScreenKnownHosts, keysTo("G"))},
		{"known hosts typing", on(ScreenKnownHosts, keysTo("/"), typed(long))},
		{"known hosts no match", on(ScreenKnownHosts, keysTo("/"), typed(long), keysTo("enter"))},
		{"known hosts details", on(ScreenKnownHosts, keysTo("enter"))},
		{"known hosts details question", on(ScreenKnownHosts, keysTo("enter", "d"))},
		{"known hosts question", on(ScreenKnownHosts, keysTo("d"))},
		{"known hosts message", on(ScreenKnownHosts, keysTo("G"), message)},
		{"known hosts help", on(ScreenKnownHosts, keysTo("?"))},
		{"known hosts nothing", stepThen(stepGoTo(ScreenKnownHosts), stepNothing)},

		{"backup", on(ScreenBackup)},
		{"backup end", on(ScreenBackup, keysTo("G"))},
		{"backup delete question", on(ScreenBackup, keysTo("d"))},
		{"backup restore question", on(ScreenBackup, keysTo("G", "r"))},
		{"backup busy", on(ScreenBackup, keysTo("G"), busy)},
		{"backup unsaved config question", on(ScreenBackup, unsaved, keysTo("a"))},
		{"backup message", on(ScreenBackup, keysTo("G"), message)},
		{"backup help", on(ScreenBackup, keysTo("?"))},
		{"backup nothing", stepThen(stepGoTo(ScreenBackup), stepNothing)},
	})
}

// At the end of a long list the selected row shows, and the footer under the
// rows: an empty line and the position.
func TestFrame_ListTabsShowTheSelectionAtTheEnd(t *testing.T) {
	for _, size := range frameSizes[:2] {
		for _, tab := range []Screen{ScreenAudit, ScreenKnownHosts, ScreenBackup} {
			m := crowdedModel(t)
			next, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
			m = stepThen(stepGoTo(tab), stepLoad, stepKeys("G"))(t, next.(Model))
			view := m.top().view()
			lines := strings.Split(view, "\n")
			last, above := lines[len(lines)-1], lines[len(lines)-2]
			if !strings.Contains(view, "▎") || !strings.Contains(last, " of ") || above != "" {
				t.Errorf("%dx%d %s: no selection or footer:\n%s", size[0], size[1], tabLabels[tab], view)
			}
		}
	}
}

// With something selected, the keys that act on it are in the hints at the
// smallest size.
func TestHints_ListTabsAt80(t *testing.T) {
	cases := []struct {
		to   Screen
		want []string
	}{
		{ScreenAudit, []string{"d remove", "/ filter", "? keys"}},
		{ScreenKnownHosts, []string{"enter details", "/ filter", "d forget", "? keys"}},
		{ScreenBackup, []string{"a new backup", "r restore", "d delete", "? keys"}},
	}
	for _, tc := range cases {
		m := crowdedModel(t)
		next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
		m = stepThen(stepGoTo(tc.to), stepLoad)(t, next.(Model))
		lines := strings.Split(m.View(), "\n")
		bar := strings.Join(strings.Fields(lines[len(lines)-2]), " ")
		for _, w := range tc.want {
			if !strings.Contains(bar, w) {
				t.Errorf("%s: hint bar lacks %q: %q", tabLabels[tc.to], w, bar)
			}
		}
	}
}
