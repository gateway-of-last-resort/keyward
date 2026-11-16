package ui

import (
	"strings"
	"testing"
)

// The search and filter fields are typed where messages are read: at the bottom
// of the screen in the message area, not inside the list.
func TestInputLine_LivesInTheMessageArea(t *testing.T) {
	m := fullModel(t)
	if len(m.messageLines()) != 0 {
		t.Fatalf("message area should start empty: %q", m.messageLines())
	}

	next, _ := m.Update(k("/"))
	m = next.(Model)
	next, _ = m.Update(k("rsa"))
	m = next.(Model)
	lines := m.messageLines()
	if len(lines) != 1 || !strings.Contains(lines[0], "rsa") {
		t.Fatalf("search field should be the message area's line: %q", lines)
	}
	if strings.Contains(m.keyList.view(), "/ rsa") {
		t.Error("the key list body still draws the search field")
	}

	// A message and the field show together, the field last.
	m, _ = m.setStatus(statusNotice, "heads up")
	lines = m.messageLines()
	if len(lines) != 2 || !strings.Contains(lines[0], "heads up") || !strings.Contains(lines[1], "rsa") {
		t.Fatalf("status then field expected: %q", lines)
	}

	next, _ = m.Update(k("enter"))
	m = next.(Model)
	if got := m.messageLines(); len(got) != 2 || !strings.Contains(got[1], "filter: rsa") {
		t.Fatalf("a kept filter stays noted in the message area: %q", got)
	}
}
