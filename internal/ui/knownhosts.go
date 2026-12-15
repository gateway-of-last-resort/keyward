package ui

import (
	"errors"
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/knownhosts"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// knownHostsModel renders the known_hosts viewer screen: a scrollable list of
// entries with a two-step "forget" (delete) action.
type knownHostsModel struct {
	width, height int
	entries       []knownhosts.Entry
	cursor        int
	offset        int // first visible row; see scrollOffset
	sshDir        string
	path          string
}

func newKnownHostsModel(entries []knownhosts.Entry, sshDir, path string) knownHostsModel {
	return knownHostsModel{entries: entries, sshDir: sshDir, path: path}
}

// khForgotMsg is emitted after an entry is removed from known_hosts, or when the
// file changed underneath the screen (err is then ErrEntryChanged and the list
// must be re-read so the user sees what is actually there).
type khForgotMsg struct {
	host string
	err  error
}

// forgetHostCmd removes entry e from the known_hosts file.
func forgetHostCmd(path string, e knownhosts.Entry) tea.Cmd {
	host := khHostLabel(e)
	return func() tea.Msg {
		err := app.ForgetHost(path, e)
		if errors.Is(err, knownhosts.ErrEntryChanged) {
			return khForgotMsg{host: host, err: err}
		}
		if err != nil {
			return errMsg{err}
		}
		return khForgotMsg{host: host}
	}
}

func (m knownHostsModel) update(msg tea.Msg) (knownHostsModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.entries)-1 {
				m.cursor++
			}
		case "d":
			if len(m.entries) == 0 {
				return m, nil
			}
			e := m.entries[m.cursor]
			return m, askConfirm(fmt.Sprintf("forget %s?", khHostLabel(e)), "forget", forgetHostCmd(m.path, e))
		}
	}
	return m, nil
}

// listRows is the number of entry rows that fit: height minus header (1) minus
// the confirm/hint line (2).
func (m knownHostsModel) listRows() int { return max(m.height-3, 1) }

// syncScroll stores the scroll window for the current cursor.
func (m knownHostsModel) syncScroll() knownHostsModel {
	m.offset = scrollOffset(m.offset, m.cursor, m.listRows(), len(m.entries))
	return m
}

// khHostLabel returns a short display label for an entry's host field.
func khHostLabel(e knownhosts.Entry) string {
	if e.Hashed {
		return "(hashed host)"
	}
	if len(e.Hosts) == 0 {
		return "(unknown)"
	}
	if len(e.Hosts) == 1 {
		return kit.StripControl(e.Hosts[0])
	}
	return fmt.Sprintf("%s +%d", kit.StripControl(e.Hosts[0]), len(e.Hosts)-1)
}

// --- known_hosts column widths ---

const (
	khColHost    = 34
	khColHostMin = 16
	khColType    = 20
	khColFP      = 50 // "SHA256:" plus 43 base64 characters
)

// columns splits the window between Host and Fingerprint: the host column
// gives way first, down to khColHostMin, then the fingerprint is cut.
func (m knownHostsModel) columns() (host, fp int) {
	rest := m.width - (2 + 2 + khColType + 2)
	host = min(max(rest-khColFP, khColHostMin), khColHost)
	return host, max(rest-host, 8)
}

func (m knownHostsModel) view() string {
	var sb strings.Builder

	hostW, _ := m.columns()
	hdr := fmt.Sprintf("  %-*s  %-*s  %s", hostW, "Host", khColType, "Key Type", "Fingerprint")
	sb.WriteString(sectionHeaderStyle.PaddingLeft(0).Width(m.width).Render(hdr) + "\n")

	if len(m.entries) == 0 {
		sb.WriteString(dimStyle.Render("  no known_hosts entries") + "\n")
		return sb.String()
	}

	maxRows := m.listRows()
	start := scrollOffset(m.offset, m.cursor, maxRows, len(m.entries))
	end := start + maxRows
	if end > len(m.entries) {
		end = len(m.entries)
	}

	for i := start; i < end; i++ {
		sb.WriteString(m.renderRow(m.entries[i], i == m.cursor) + "\n")
	}

	if len(m.entries) > maxRows {
		fmt.Fprintf(&sb, "%s\n", dimStyle.Render(fmt.Sprintf(
			"  %d–%d of %d", start+1, end, len(m.entries),
		)))
	}

	return sb.String()
}

func (m knownHostsModel) renderRow(e knownhosts.Entry, selected bool) string {
	hostW, fpW := m.columns()
	host := kit.FitRight(khHostLabel(e), hostW)
	keyType := kit.Pad(e.KeyType, khColType)

	fp := e.Fingerprint
	if e.Marker != "" {
		marker := "@" + e.Marker
		fp = khMarkerStyle[e.Marker].Render(marker) + "  " + kit.FitRight(fp, max(fpW-len(marker)-2, 2))
	} else {
		fp = kit.FitRight(fp, fpW)
	}

	body := fmt.Sprintf("%-*s  %-*s  %s", hostW, host, khColType, keyType, fp)

	if selected {
		return selectedRow(body)
	}
	return "  " + body
}

// ── screen ───────────────────────────────────────────────────────────────────

func (m knownHostsModel) setSize(w, h int) screen {
	m.width, m.height = w, h
	return m.syncScroll()
}

func (m knownHostsModel) handle(msg tea.Msg) (screen, tea.Cmd) {
	next, cmd := m.update(msg)
	return next.syncScroll(), cmd
}

func (m knownHostsModel) bindings() []key.Binding {
	return []key.Binding{kit.KeyMove.Bind("move"), kit.KeyDelete.Bind("forget")}
}

func (m knownHostsModel) capturing() bool { return false }

func (m knownHostsModel) inputLine(int) string { return "" }

func (m knownHostsModel) summary() string { return fmt.Sprintf("%d entries", len(m.entries)) }

func (m knownHostsModel) refresh(d *appData) screen {
	m.entries, m.sshDir, m.path = d.knownHosts, d.sshDir, app.KnownHostsPath(d.sshDir)
	m.cursor = min(m.cursor, max(len(m.entries)-1, 0))
	return m.syncScroll()
}
