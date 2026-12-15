package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
)

// crowdedModel is a program with long paths and more keys, findings, hosts,
// known hosts and backups than any screen can show at once.
func crowdedModel(t *testing.T) Model {
	t.Helper()
	home := filepath.Join(t.TempDir(), strings.Repeat("a-rather-long-directory-name/", 3))
	sshDir := filepath.Join(home, ".ssh")
	vaultDir := filepath.Join(home, ".keyward")
	backups := filepath.Join(vaultDir, "backups")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backups, 0o700); err != nil {
		t.Fatal(err)
	}

	var ks []keys.Key
	var results []audit.AuditResult
	var cfgText, khText strings.Builder
	const khKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	for i := range 30 {
		priv := filepath.Join(sshDir, fmt.Sprintf("id_deploy_key_for_service_number_%02d", i))
		k := keys.Key{
			PrivateKeyPath: priv,
			PublicKeyPath:  priv + ".pub",
			Algorithm:      "ecdsa-sha2-nistp521",
			BitSize:        521,
			Comment:        "a comment long enough to reach the right edge of a narrow terminal window",
			Fingerprint:    fmt.Sprintf("SHA256:%043d", i),
			ModifiedAt:     time.Now(),
		}
		if i == 0 {
			k.PrivateKeyPath, k.UnparsedPrivatePath = "", priv
		}
		ks = append(ks, k)
		results = append(results, audit.AuditResult{
			KeyPath:  k.IdentityPath(),
			Severity: audit.Warning,
			Category: audit.CategoryKey,
			Message:  "a finding message long enough to reach the right edge of a narrow terminal window",
			Fix:      "a fix long enough to reach the right edge of a narrow terminal window as well",
		})
		fmt.Fprintf(&cfgText, "Host service-%02d.internal.example.com\n    HostName 10.0.0.%d\n    IdentityFile %s\n\n", i, i, priv)
		marker := ""
		if i%3 == 0 {
			marker = "@cert-authority "
		}
		fmt.Fprintf(&khText, "%shost-%02d.a-rather-long-subdomain.example.com %s\n", marker, i, khKey)
		name := fmt.Sprintf("2026-01-%02d_00-00-00.tar.age", i%28+1)
		if err := os.WriteFile(filepath.Join(backups, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfgText.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte(khText.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.ParseBytes(filepath.Join(sshDir, "config"), []byte(cfgText.String()))
	report := audit.AuditReport{Results: results, Points: 40, Grade: audit.GradeD, WarningCount: len(results)}
	m := New(ks, &cfg, report, sshDir, vaultDir)
	m.active = ScreenKeys
	return m
}

// frameStep is one thing done to a model before its frame is checked.
type frameStep func(t *testing.T, m Model) Model

// stepKeys presses keys through the root, without reading the disk.
func stepKeys(ks ...string) frameStep {
	return func(t *testing.T, m Model) Model {
		for _, k := range ks {
			m, _ = sendRoot(t, m, k)
		}
		return m
	}
}

// stepGoTo switches to tab s.
func stepGoTo(s Screen) frameStep {
	return func(t *testing.T, m Model) Model {
		m, _ = m.navigate(navigateMsg{to: s})
		return m
	}
}

// stepThen does steps in order.
func stepThen(steps ...frameStep) frameStep {
	return func(t *testing.T, m Model) Model {
		for _, s := range steps {
			m = s(t, m)
		}
		return m
	}
}

// stepStatus shows an error message.
func stepStatus(text string) frameStep {
	return func(t *testing.T, m Model) Model {
		m, _ = m.setStatus(statusError, text)
		return m
	}
}

// stepType types text one rune at a time.
func stepType(text string) frameStep {
	return func(t *testing.T, m Model) Model {
		for _, r := range text {
			next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
			m = next.(Model)
		}
		return m
	}
}

// frameSizes are the terminal sizes every screen mode is checked at: the
// smallest supported, two common ones, and a wide one with the details pane.
var frameSizes = [][2]int{{80, 24}, {100, 30}, {140, 40}, {220, 60}}

// frameMode is a named screen state to check at every size.
type frameMode struct {
	name string
	do   frameStep
}

// checkFrameModes builds a crowded model for each mode and size, does the
// mode's steps and checks that the frame fits the terminal exactly.
func checkFrameModes(t *testing.T, modes []frameMode) {
	t.Helper()
	for _, size := range frameSizes {
		for _, mode := range modes {
			t.Run(fmt.Sprintf("%dx%d/%s", size[0], size[1], mode.name), func(t *testing.T) {
				m := crowdedModel(t)
				next, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
				assertFrameFits(t, mode.do(t, next.(Model)), size)
			})
		}
	}
}

// assertFrameFits checks that the frame is exactly one row shorter than the
// terminal and no wider than it: a longer frame scrolls its top off, a wider
// one wraps.
func assertFrameFits(t *testing.T, m Model, size [2]int) {
	t.Helper()
	lines := strings.Split(m.View(), "\n")
	if len(lines) != size[1]-1 {
		t.Errorf("frame has %d rows, want %d", len(lines), size[1]-1)
	}
	for i, l := range lines {
		if w := lipgloss.Width(l); w > size[0] {
			t.Errorf("row %d is %d columns wide, terminal has %d: %q", i, w, size[0], l)
			break
		}
	}
}

// TestFrame_FitsTheTerminal renders every screen in its main modes at every
// size in frameSizes. A screen's own modes may live in its test file, through
// checkFrameModes.
func TestFrame_FitsTheTerminal(t *testing.T) {
	keysTo, goTo, then, status, typeText := stepKeys, stepGoTo, stepThen, stepStatus, stepType
	busy := func(t *testing.T, m Model) Model {
		next, _ := m.Update(busyMsg{label: strings.Repeat("restoring a backup with a long name ", 5), token: 1})
		return next.(Model)
	}
	unsaved := func(t *testing.T, m Model) Model {
		m.cfg.Modified = true
		return m
	}
	end := strings.Fields(strings.Repeat("down ", 40))
	long := "/Users/someone/Downloads/projects/archive/old-laptop/.ssh/id_ed25519_backup_2019"
	detail := then(goTo(ScreenKeys), keysTo("down", "enter"))

	checkFrameModes(t, []frameMode{
		{"keys", goTo(ScreenKeys)},
		{"keys at the end", then(goTo(ScreenKeys), keysTo(end...))},
		{"keys searching", then(goTo(ScreenKeys), keysTo("/", "d"))},
		{"keys import long path", then(goTo(ScreenKeys), keysTo("i"), typeText(long))},
		{"keys searching long", then(goTo(ScreenKeys), keysTo("/"), typeText(long))},
		{"keys long filter", then(goTo(ScreenKeys), keysTo("/"), typeText(long), keysTo("enter"))},
		{"keys long error", then(goTo(ScreenKeys), status(strings.Repeat("a long error message ", 20)))},
		{"keys help", then(goTo(ScreenKeys), keysTo("?"))},
		{"generate", then(goTo(ScreenKeys), keysTo("a"))},
		{"generate rsa", then(goTo(ScreenKeys), keysTo("a", "right"))},
		{"detail", detail},
		{"detail unrecognized", then(goTo(ScreenKeys), keysTo("enter"))},
		{"detail delete question", then(goTo(ScreenKeys), keysTo("enter", "d"))},
		{"detail rotate form", then(detail, keysTo("r"))},
		{"detail edit", then(detail, keysTo("e"))},
		{"detail scrolled to the end", then(detail, keysTo(end...))},
		{"audit", goTo(ScreenAudit)},
		{"audit at the end", then(goTo(ScreenAudit), keysTo(end...))},
		{"config", goTo(ScreenConfig)},
		{"config params", then(goTo(ScreenConfig), keysTo("enter"))},
		{"config at the end", then(goTo(ScreenConfig), keysTo(end...))},
		{"config filter", then(goTo(ScreenConfig), keysTo("/", "s"))},
		{"config long filter", then(goTo(ScreenConfig), keysTo("/"), typeText(long))},
		{"config long filter applied", then(goTo(ScreenConfig), keysTo("/"), typeText(long), keysTo("enter"))},
		{"config quit question", then(goTo(ScreenConfig), unsaved, keysTo("q"))},
		{"known hosts", goTo(ScreenKnownHosts)},
		{"known hosts at the end", then(goTo(ScreenKnownHosts), keysTo(end...))},
		{"known hosts forget question", then(goTo(ScreenKnownHosts), keysTo("d"))},
		{"backup", goTo(ScreenBackup)},
		{"backup at the end", then(goTo(ScreenBackup), keysTo(end...))},
		{"backup busy", then(goTo(ScreenBackup), busy)},
		{"settings", goTo(ScreenSettings)},
		{"settings password", then(goTo(ScreenSettings), keysTo("enter", "enter", "enter", "enter"))},
		{"settings missing ssh dir", then(goTo(ScreenSettings), keysTo("down", "enter", "ctrl+u"),
			typeText("/"+strings.Repeat("no-such-directory/", 8)), keysTo("enter"))},
	})
}

// Below the smallest size the frame is replaced by a notice that fits, and
// only q (or ctrl+c) does anything.
func TestFrame_TooSmall(t *testing.T) {
	for _, size := range [][2]int{{79, 24}, {80, 23}, {40, 10}} {
		m := crowdedModel(t)
		next, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		m = next.(Model)
		v := m.View()
		if !strings.Contains(strings.Join(strings.Fields(strings.NewReplacer("│", " ", "╭", " ", "╮", " ", "╰", " ", "╯", " ", "─", " ").Replace(v)), " "), "keyward needs at least 80x24") {
			t.Errorf("%dx%d: no notice:\n%s", size[0], size[1], v)
		}
		lines := strings.Split(v, "\n")
		if len(lines) > size[1] {
			t.Errorf("%dx%d: notice is %d rows", size[0], size[1], len(lines))
		}
		for _, l := range lines {
			if lipgloss.Width(l) > size[0] {
				t.Errorf("%dx%d: notice row is %d wide: %q", size[0], size[1], lipgloss.Width(l), l)
			}
		}
		if after, _ := sendRoot(t, m, "tab"); after.active != m.active {
			t.Errorf("%dx%d: tab switched screens behind the notice", size[0], size[1])
		}
		if _, cmd := m.Update(k("q")); cmd == nil {
			t.Errorf("%dx%d: q should quit", size[0], size[1])
		}
	}
}

func TestDetail_ScrollsWhenTallerThanTheScreen(t *testing.T) {
	m := crowdedModel(t)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m, _ = next.(Model).navigate(navigateMsg{to: ScreenKeys})
	m, _ = sendRoot(t, m, "down")
	m, _ = sendRoot(t, m, "enter")
	if v := m.View(); !strings.Contains(v, "Algorithm") || strings.Contains(v, "fix:") {
		t.Fatalf("detail should open at the top:\n%s", v)
	}
	for range 40 {
		m, _ = sendRoot(t, m, "down")
	}
	if v := m.View(); !strings.Contains(v, "fix:") || strings.Contains(v, "Algorithm") {
		t.Fatalf("down should reach the findings:\n%s", v)
	}
	for range 40 {
		m, _ = sendRoot(t, m, "up")
	}
	if v := m.View(); !strings.Contains(v, "Algorithm") {
		t.Fatalf("up should return to the top:\n%s", v)
	}
}

// At 80 columns the hint bar keeps the keys that matter on each screen, and
// always the ? that lists the rest.
func TestHints_KeepScreenKeysAt80(t *testing.T) {
	cases := []struct {
		name string
		to   Screen
		keys []string
		want []string
	}{
		{"keys", ScreenKeys, nil, []string{"enter open", "/ filter", "a new key", "i import", "? keys"}},
		{"detail", ScreenKeys, []string{"down", "enter"}, []string{"c copy pubkey", "d delete", "esc back", "? keys"}},
		{"config hosts", ScreenConfig, nil, []string{"/ filter", "s save", "? keys"}},
		{"config params", ScreenConfig, []string{"enter"}, []string{"a add", "e edit", "t toggle", "s save", "? keys"}},
		{"known hosts", ScreenKnownHosts, nil, []string{"d forget", "? keys"}},
		{"backup", ScreenBackup, nil, []string{"b backup", "r restore", "d delete", "? keys"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := crowdedModel(t)
			next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
			m, _ = next.(Model).navigate(navigateMsg{to: tc.to})
			for _, key := range tc.keys {
				m, _ = sendRoot(t, m, key)
			}
			lines := strings.Split(m.View(), "\n")
			bar := strings.Join(strings.Fields(lines[len(lines)-2]), " ")
			for _, w := range tc.want {
				if !strings.Contains(bar, w) {
					t.Errorf("hint bar lacks %q: %q", w, bar)
				}
			}
		})
	}
}
