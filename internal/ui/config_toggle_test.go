package ui

import (
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

// A comment that is not a commented-out parameter stays a comment, and the
// refused toggle must not mark the config as changed.
func TestConfig_RefusedToggleLeavesConfigUnmodified(t *testing.T) {
	c := config.ParseBytes("/ssh/config", []byte("Host a\n    # just a note\n"))
	m := newConfigModel(&c, "/ssh", t.TempDir())
	m, _ = m.update(k("enter"))
	m, cmd := m.update(k("t"))
	if m.cfg.Modified {
		t.Error("a refused toggle marked the config as modified")
	}
	if cmd == nil {
		t.Error("a refused toggle should say why")
	}
}
