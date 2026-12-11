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
		fmt.Fprintf(&khText, "host-%02d.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI%043d\n", i, i)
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

// TestFrame_FitsTheTerminal renders every screen at several terminal sizes and
// checks that the frame is exactly one row shorter than the terminal and no
// wider than it: a longer frame scrolls its top off, a wider one wraps.
func TestFrame_FitsTheTerminal(t *testing.T) {
	type step func(t *testing.T, m Model) Model
	keysTo := func(ks ...string) step {
		return func(t *testing.T, m Model) Model {
			for _, k := range ks {
				m, _ = sendRoot(t, m, k)
			}
			return m
		}
	}
	goTo := func(s Screen, idx int) step {
		return func(t *testing.T, m Model) Model {
			m, _ = m.navigate(navigateMsg{to: s, keyIndex: idx})
			return m
		}
	}
	then := func(a, b step) step {
		return func(t *testing.T, m Model) Model { return b(t, a(t, m)) }
	}
	status := func(text string) step {
		return func(t *testing.T, m Model) Model {
			m, _ = m.setStatus(statusError, text)
			return m
		}
	}
	typeText := func(text string) step {
		return func(t *testing.T, m Model) Model {
			for _, r := range text {
				next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
				m = next.(Model)
			}
			return m
		}
	}
	end := strings.Repeat("down ", 40)

	screens := []struct {
		name string
		do   step
	}{
		{"keys", goTo(ScreenKeys, 0)},
		{"keys at the end", then(goTo(ScreenKeys, 0), keysTo(strings.Fields(end)...))},
		{"keys searching", then(goTo(ScreenKeys, 0), keysTo("/", "d"))},
		{"keys long error", then(goTo(ScreenKeys, 0), status(strings.Repeat("a long error message ", 20)))},
		{"detail", goTo(ScreenDetail, 1)},
		{"detail unrecognized", goTo(ScreenDetail, 0)},
		{"detail delete prompt", then(goTo(ScreenDetail, 0), keysTo("d"))},
		{"detail rotate form", then(goTo(ScreenDetail, 1), keysTo("r"))},
		{"detail edit", then(goTo(ScreenDetail, 1), keysTo("e"))},
		{"audit", goTo(ScreenAudit, 0)},
		{"audit at the end", then(goTo(ScreenAudit, 0), keysTo(strings.Fields(end)...))},
		{"config", goTo(ScreenConfig, 0)},
		{"config params", then(goTo(ScreenConfig, 0), keysTo("enter"))},
		{"config at the end", then(goTo(ScreenConfig, 0), keysTo(strings.Fields(end)...))},
		{"config filter", then(goTo(ScreenConfig, 0), keysTo("/", "s"))},
		{"generate", goTo(ScreenGenerate, 0)},
		{"generate rsa", then(goTo(ScreenGenerate, 0), keysTo("right"))},
		{"known hosts", goTo(ScreenKnownHosts, 0)},
		{"known hosts at the end", then(goTo(ScreenKnownHosts, 0), keysTo(strings.Fields(end)...))},
		{"detail scrolled to the end", then(goTo(ScreenDetail, 1), keysTo(strings.Fields(end)...))},
		{"backup", goTo(ScreenBackup, 0)},
		{"backup at the end", then(goTo(ScreenBackup, 0), keysTo(strings.Fields(end)...))},
		{"settings", goTo(ScreenSettings, 0)},
		{"settings password", then(goTo(ScreenSettings, 0), keysTo("enter", "enter", "enter", "enter"))},
		{"settings missing ssh dir", then(goTo(ScreenSettings, 0), then(keysTo("down", "enter", "ctrl+u"),
			then(typeText("/"+strings.Repeat("no-such-directory/", 8)), keysTo("enter"))))},
	}
	sizes := [][2]int{{80, 24}, {100, 30}, {118, 40}}

	for _, size := range sizes {
		for _, sc := range screens {
			t.Run(fmt.Sprintf("%dx%d/%s", size[0], size[1], sc.name), func(t *testing.T) {
				m := crowdedModel(t)
				next, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
				m = sc.do(t, next.(Model))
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
			})
		}
	}
}

func TestDetail_ScrollsWhenTallerThanTheScreen(t *testing.T) {
	m := crowdedModel(t)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m, _ = next.(Model).navigate(navigateMsg{to: ScreenDetail, keyIndex: 1})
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
