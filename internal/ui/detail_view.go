package ui

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

const (
	detailLabelWidth = 16
	detailTimeFormat = "2006-01-02 15:04"
	certSuffix       = "-cert-v01@openssh.com"
)

// view shows the part of the body that fits, with the footer under a part.
func (m keyDetailModel) view() string {
	lines := m.bodyLines()
	rows := kit.ListRows(len(lines), m.height)
	start := max(min(m.scroll, len(lines)-rows), 0)
	end := min(start+rows, len(lines))
	footer := kit.Footer(kit.Indicator(start, end, len(lines)))
	return strings.Join(append(slices.Clone(lines[start:end]), footer...), "\n")
}

// maxScroll is the scroll that shows the last row, 0 while the body fits.
func (m keyDetailModel) maxScroll() int {
	n := len(m.bodyLines())
	return max(n-kit.ListRows(n, m.height), 0)
}

func (m keyDetailModel) bodyLines() []string {
	lines := []string{kit.Section(detailName(m.key), m.width)}
	lines = append(lines, m.keyRows()...)
	lines = append(lines, m.metadataRows()...)
	return append(lines, m.findingRows()...)
}

// detailName is the key's file name, as titles and progress messages call it.
func detailName(k keys.Key) string {
	return kit.StripControl(filepath.Base(k.IdentityPath()))
}

// detailAlgorithm is the short name of a key type: "ed25519", "rsa".
func detailAlgorithm(keyType string) string {
	name, cert := strings.CutSuffix(keyType, certSuffix)
	name, hardware := strings.CutPrefix(strings.TrimSuffix(name, "@openssh.com"), "sk-")
	switch name = strings.TrimPrefix(name, "ssh-"); {
	case strings.HasPrefix(name, "ecdsa-sha2-"):
		name = "ecdsa"
	case name == "dss":
		name = "dsa"
	}
	if hardware {
		name += "-sk"
	}
	if cert {
		name += " certificate"
	}
	return kit.Dash(name)
}

func detailIsCert(k keys.Key) bool { return strings.HasSuffix(k.Algorithm, certSuffix) }

// detailField is one labelled value: plain text and the style it is drawn in.
type detailField struct {
	label, text string
	style       lipgloss.Style
}

func (f detailField) row(width int) string {
	text := kit.FitRight(f.text, kit.KVWidth(detailLabelWidth, width))
	return kit.KV(f.label, f.style.Render(text), detailLabelWidth)
}

// wrapped draws the field over as many rows as its value needs.
func (f detailField) wrapped(width int) []string {
	var out []string
	label := f.label
	for _, l := range kit.Wrap(f.text, kit.KVWidth(detailLabelWidth, width)) {
		out = append(out, kit.KV(label, f.style.Render(l), detailLabelWidth))
		label = ""
	}
	return out
}

// keyRows is one column in a fixed order, the same as the key list's panel.
func (m keyDetailModel) keyRows() []string {
	k := m.key
	value := func(label, text string) detailField { return detailField{label, text, detailValueStyle} }

	bits := "-"
	if k.BitSize > 0 {
		bits = strconv.Itoa(k.BitSize)
	}
	// ModifiedAt is only read off a private file that parsed.
	modified := "-"
	if !k.ModifiedAt.IsZero() {
		modified = k.ModifiedAt.Format(detailTimeFormat)
	}
	lines := []string{
		value("Algorithm", detailAlgorithm(k.Algorithm)).row(m.width),
		value("Bit size", bits).row(m.width),
	}
	lines = append(lines, value("Comment", kit.Dash(kit.StripControl(k.Comment))).wrapped(m.width)...)
	lines = append(lines,
		value("Fingerprint", kit.Dash(k.Fingerprint)).row(m.width),
		value("Passphrase", kit.YesNo(k.HasPassphrase, k.PrivateKeyPath != "")).row(m.width),
	)
	lines = append(lines, m.agentRows()...)
	lines = append(lines,
		value("Modified", modified).row(m.width),
		m.privatePathRow(),
		kit.KV("Public path", detailValueStyle.Render(m.path(k.PublicKeyPath, 0)), detailLabelWidth),
	)
	return append(lines, m.hostsRow().wrapped(m.width)...)
}

// agentRows is the ssh-agent row. Its value comes styled, so lipgloss wraps it
// rather than kit.Wrap.
func (m keyDetailModel) agentRows() []string {
	width := kit.KVWidth(detailLabelWidth, m.width)
	value := detailValueStyle.Width(width).Render(agentField(m.agent, m.key.Fingerprint))
	var out []string
	label := "ssh-agent"
	for _, l := range strings.Split(value, "\n") {
		out = append(out, kit.KV(label, l, detailLabelWidth))
		label = ""
	}
	return out
}

// path is p as a details value, leaving used cells free after it.
func (m keyDetailModel) path(p string, used int) string {
	room := kit.KVWidth(detailLabelWidth, m.width) - used
	return kit.Dash(kit.FitLeft(kit.StripControl(kit.DisplayPath(p)), room))
}

func (m keyDetailModel) privatePathRow() string {
	const unrecognized = "  (not recognized)"
	var v string
	switch {
	case m.key.PrivateKeyPath != "":
		v = detailValueStyle.Render(m.path(m.key.PrivateKeyPath, 0))
	case m.key.UnparsedPrivatePath != "":
		v = detailValueStyle.Render(m.path(m.key.UnparsedPrivatePath, len(unrecognized))) +
			warnMsgStyle.Render(unrecognized)
	case detailIsCert(m.key):
		v = detailValueStyle.Render("-") + dimStyle.Render("  (certificate)")
	default:
		v = detailValueStyle.Render("-") + dimStyle.Render("  (public key only)")
	}
	return kit.KV("Private path", v, detailLabelWidth)
}

func (m keyDetailModel) hostsRow() detailField {
	switch {
	case m.hosts != kit.None(""):
		return detailField{"Hosts", kit.Dash(m.hosts), detailValueStyle}
	case !m.key.IsPublicOnly && keys.IsDefaultIdentity(m.key.IdentityPath()):
		return detailField{"Hosts", "default key: ssh offers it to hosts without IdentityFile", dimStyle}
	}
	return detailField{"Hosts", m.hosts, dimStyle}
}

func (m keyDetailModel) metadataRows() []string {
	// Metadata is stored under the fingerprint.
	if m.key.Fingerprint == "" {
		return nil
	}
	var tags, note []string
	rotated := "-"
	if m.meta != nil {
		for _, t := range m.meta.Tags {
			tags = append(tags, kit.StripControl(t))
		}
		if m.meta.Note != "" {
			for _, l := range strings.Split(m.meta.Note, "\n") {
				note = append(note, kit.StripControl(l))
			}
		}
		if !m.meta.LastRotatedAt.IsZero() {
			rotated = m.meta.LastRotatedAt.Format(detailTimeFormat)
		}
	}
	list := func(label string, items []string, sep string) detailField {
		if len(items) == 0 {
			return detailField{label, "none", dimStyle}
		}
		return detailField{label, strings.Join(items, sep), detailValueStyle}
	}
	lines := []string{"", kit.Section("Metadata", m.width)}
	lines = append(lines, list("Tags", tags, ", ").wrapped(m.width)...)
	lines = append(lines, list("Note", note, "\n").wrapped(m.width)...)
	return append(lines, detailField{"Last rotated", rotated, detailValueStyle}.row(m.width))
}

var detailTones = map[audit.Severity]kit.Tone{
	audit.Critical: kit.ToneDanger,
	audit.Warning:  kit.ToneWarning,
	audit.Info:     kit.ToneInfo,
}

func (m keyDetailModel) findingRows() []string {
	lines := []string{"", kit.Section("Findings", m.width)}
	if len(m.findings) == 0 {
		return append(lines, " "+dimStyle.Render("none"))
	}
	const indent = kit.BadgeWidth + 1
	const fixLabel = "fix  "
	room := max(m.width-indent-kit.RightMargin, len(fixLabel)+1)
	pad := strings.Repeat(" ", indent)
	for _, f := range m.findings {
		head := kit.Badge(detailTones[f.Severity], string(f.Severity)) + " "
		for _, l := range kit.Wrap(kit.StripControl(f.Message), room) {
			lines = append(lines, head+detailValueStyle.Render(l))
			head = pad
		}
		if f.Fix == "" {
			continue
		}
		label := fixLabel
		for _, l := range kit.Wrap(kit.StripControl(f.Fix), room-len(fixLabel)) {
			lines = append(lines, pad+dimStyle.Render(label+l))
			label = strings.Repeat(" ", len(fixLabel))
		}
	}
	return lines
}
