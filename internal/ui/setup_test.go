package ui

import (
	"strings"
	"testing"
)

func TestSetup_EmptyPassword(t *testing.T) { // §1.2
	m := newSetupModel(t.TempDir(), "master.key")
	m, _ = m.update(k("enter")) // pass -> conf
	m, _ = m.update(k("enter")) // submit
	if m.formErr == nil || !strings.Contains(m.formErr.Error(), "must not be empty") {
		t.Fatalf("expected empty-password error; got %v", m.formErr)
	}
}

func TestSetup_PasswordsMismatch(t *testing.T) { // §1.3
	m := newSetupModel(t.TempDir(), "master.key")
	m, _ = m.update(k("hunter2")) // type into pass (focused 0)
	m, _ = m.update(k("tab"))     // -> conf
	m, _ = m.update(k("nope"))    // type into conf
	m, _ = m.update(k("enter"))   // submit (focused 1)
	if m.formErr == nil || !strings.Contains(m.formErr.Error(), "do not match") {
		t.Fatalf("expected mismatch error; got %v", m.formErr)
	}
	if m.confInput.Value() != "" {
		t.Fatalf("confirm field should be cleared after mismatch; got %q", m.confInput.Value())
	}
}

func TestSetup_FocusNavigation(t *testing.T) { // §1.4
	m := newSetupModel(t.TempDir(), "master.key")
	if m.focused != 0 {
		t.Fatalf("initial focus = %d, want 0", m.focused)
	}
	m, _ = m.update(k("tab"))
	if m.focused != 1 {
		t.Fatalf("after tab focus = %d, want 1", m.focused)
	}
	m, _ = m.update(k("shift+tab"))
	if m.focused != 0 {
		t.Fatalf("after shift+tab focus = %d, want 0", m.focused)
	}
}

func TestUnlock_EmptyPassword(t *testing.T) { // §2.3
	m := newUnlockModel(t.TempDir(), "master.key")
	m, _ = m.update(k("enter"))
	if m.formErr == nil || !strings.Contains(m.formErr.Error(), "must not be empty") {
		t.Fatalf("expected empty-password error; got %v", m.formErr)
	}
}
