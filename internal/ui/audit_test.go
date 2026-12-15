package ui

import (
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/audit"
)

// Each finding names its file, so findings with the same message on different
// keys can be told apart, and the selected one shows the whole path.
func TestAudit_ShowsTheFileOfEachFinding(t *testing.T) {
	m := newAuditModel(audit.AuditReport{Results: []audit.AuditResult{
		{KeyPath: "/home/u/.ssh/id_a", Severity: audit.Critical, Message: "Private key must have passphrase"},
		{KeyPath: "/home/u/.ssh/id_b", Severity: audit.Critical, Message: "Private key must have passphrase"},
		{Severity: audit.Info, Message: "ssh-agent not running"},
	}})
	m.width, m.height = 80, 24

	view := m.view()
	for _, want := range []string{"id_a", "id_b", "file: /home/u/.ssh/id_a"} {
		if !strings.Contains(view, want) {
			t.Errorf("view lacks %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "file: /home/u/.ssh/id_b") {
		t.Errorf("only the selected finding shows its path:\n%s", view)
	}

	m, _ = m.update(k("down"))
	m, _ = m.update(k("down"))
	if view := m.view(); strings.Contains(view, "file:") {
		t.Errorf("a finding about no file has no file line:\n%s", view)
	}
	_, cmd := m.update(k("c"))
	if cmd == nil {
		t.Fatal("c on a finding without a file should explain why nothing was copied")
	}
	if msg, ok := cmd().(statusMsg); !ok || msg.level != statusNotice {
		t.Errorf("c on a finding without a file: got %#v, want a notice", cmd())
	}
}
