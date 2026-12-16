package ui

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/gateway-of-last-resort/keyward/internal/app"
	"github.com/gateway-of-last-resort/keyward/internal/storage"
)

// detailStepData gives the crowded model what the details and their forms need
// to show everything: a key that can be rotated and has metadata, a
// certificate, one key loaded in the agent.
func detailStepData(t *testing.T, m Model) Model {
	t.Helper()
	m.agent = app.Agent{Available: true, Loaded: map[string]bool{m.keys[3].Fingerprint: true}}
	m.keys = slices.Clone(m.keys)
	m.keys[1].Algorithm, m.keys[1].BitSize, m.keys[1].HasPassphrase = "ssh-ed25519", 256, true
	cert := &m.keys[2]
	cert.PrivateKeyPath, cert.IsPublicOnly = "", true
	cert.Algorithm, cert.BitSize, cert.ModifiedAt = "ssh-ed25519-cert-v01@openssh.com", 0, time.Time{}
	m.store = &storage.Store{Keys: map[string]storage.KeyMetadata{
		m.keys[1].Fingerprint: {
			Fingerprint:   m.keys[1].Fingerprint,
			Tags:          append(slices.Clone(predefinedTags), "restored-from-elsewhere"),
			Note:          strings.Repeat("a long note about this key ", 12) + "\nand a second line",
			LastRotatedAt: time.Now(),
		},
	}}
	return m.refreshAll()
}

// detailStepTopIs fails the mode when its steps did not reach screen T.
func detailStepTopIs[T screen]() frameStep {
	return func(t *testing.T, m Model) Model {
		topIs[T](t, m)
		return m
	}
}

// detailStepSend delivers msg to the root, as a finished command would.
func detailStepSend(msg tea.Msg) frameStep {
	return func(t *testing.T, m Model) Model {
		next, cmd := m.Update(msg)
		return applyUI(next.(Model), cmd)
	}
}

func TestFrame_KeyDetails(t *testing.T) {
	// open shows the details of the i-th key, then presses keys.
	open := func(i int, presses ...string) frameStep {
		ks := append(slices.Repeat([]string{"down"}, i), "enter")
		return stepThen(detailStepData, stepGoTo(ScreenKeys), stepKeys(append(ks, presses...)...))
	}
	details := func(i int, presses ...string) frameStep {
		return stepThen(open(i, presses...), detailStepTopIs[keyDetailModel]())
	}
	rotate := func(presses ...string) frameStep {
		return stepThen(open(1, append([]string{"r"}, presses...)...), detailStepTopIs[rotateFormModel]())
	}
	agent := func(presses ...string) frameStep {
		return stepThen(open(1, append([]string{"A"}, presses...)...), detailStepTopIs[agentForm]())
	}
	meta := func(presses ...string) frameStep {
		return stepThen(open(1, append([]string{"e"}, presses...)...), detailStepTopIs[metaFormModel]())
	}
	long := errors.New(strings.Repeat("a very long reason ", 20))
	wrongPass := &app.FieldError{Field: app.FieldPassphrase, Err: long}
	noAgent := func(t *testing.T, m Model) Model {
		m.agent = app.Agent{Note: long.Error()}
		return m.refreshAll()
	}

	checkFrameModes(t, []frameMode{
		{"details", details(1)},
		{"details end", details(1, slices.Repeat([]string{"down"}, 60)...)},
		{"details unrecognized", details(0)},
		{"details certificate", details(2)},
		{"details loaded", details(3)},
		{"details without agent", stepThen(details(1), noAgent)},
		{"details notice", stepThen(details(2), stepKeys("r"))},
		{"details help", details(1, "?")},
		{"details delete question", details(1, "d")},
		{"rotate", rotate()},
		{"rotate mismatch", rotate("tab", "a", "tab", "b", "tab", "enter")},
		{"rotate empty warning", rotate("tab", "tab", "tab", "enter")},
		{"rotate failed", stepThen(rotate(), detailStepSend(detailResultMsg{errMsg{long}}))},
		{"rotate field error", stepThen(rotate(), detailStepSend(detailResultMsg{errMsg{wrongPass}}))},
		{"rotate busy", stepThen(rotate(), detailStepSend(busyMsg{label: long.Error(), token: 1}))},
		{"agent", agent()},
		{"agent empty", agent("tab", "enter")},
		{"agent failed", stepThen(agent(), detailStepSend(errMsg{long}))},
		{"agent wrong passphrase", stepThen(agent(), detailStepSend(errMsg{wrongPass}))},
		{"metadata", meta()},
		{"metadata note", meta("down")},
		{"metadata button", meta(slices.Repeat([]string{"tab"}, 3)...)},
		{"metadata long line", stepThen(meta("down"), stepType(strings.Repeat("x", 300)))},
	})
}
