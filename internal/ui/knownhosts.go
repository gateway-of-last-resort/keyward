package ui

import (
	"errors"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/knownhosts"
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
	confirmForget bool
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
			m.confirmForget = false
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			m.confirmForget = false
			if m.cursor < len(m.entries)-1 {
				m.cursor++
			}
		case "d":
			if len(m.entries) == 0 {
				return m, nil
			}
			if !m.confirmForget {
				m.confirmForget = true
				return m, nil
			}
			m.confirmForget = false
			return m, forgetHostCmd(m.path, m.entries[m.cursor])
		case "esc":
			if m.confirmForget {
				m.confirmForget = false
				return m, nil
			}
			return m, navigate(ScreenKeys)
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

// hints returns the status-bar key hints, switching to the answer keys while a
// forget is pending.
func (m knownHostsModel) hints() string {
	if m.confirmForget {
		return "d  confirm forget  ·  esc  cancel"
	}
	return screenHint(ScreenKnownHosts)
}

// confirmPrompt is the pending forget question, shown in the message area; the
// keys that answer it are in the hints right below.
func (m knownHostsModel) confirmPrompt() string {
	if !m.confirmForget || m.cursor >= len(m.entries) {
		return ""
	}
	return fmt.Sprintf("forget %s?", khHostLabel(m.entries[m.cursor]))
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
		return safeDisplay(e.Hosts[0])
	}
	return fmt.Sprintf("%s +%d", safeDisplay(e.Hosts[0]), len(e.Hosts)-1)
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

var khMarkerStyle = map[string]lipgloss.Style{
	"revoked":        lipgloss.NewStyle().Foreground(colRed).Bold(true),
	"cert-authority": lipgloss.NewStyle().Foreground(colCyan).Bold(true),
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
	host := fitRight(khHostLabel(e), hostW)
	keyType := pad(e.KeyType, khColType)

	fp := e.Fingerprint
	if e.Marker != "" {
		marker := "@" + e.Marker
		fp = khMarkerStyle[e.Marker].Render(marker) + "  " + fitRight(fp, max(fpW-len(marker)-2, 2))
	} else {
		fp = fitRight(fp, fpW)
	}

	body := fmt.Sprintf("%-*s  %-*s  %s", hostW, host, khColType, keyType, fp)

	if selected {
		return selectedRow(body)
	}
	return "  " + body
}
