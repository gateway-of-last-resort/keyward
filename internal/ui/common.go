package ui

// Helpers used by more than one screen. They live outside the screen files so
// one screen's rewrite cannot break another.

import (
	"path/filepath"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
	"github.com/gateway-of-last-resort/keyward/internal/ui/kit"
)

// filterNote is the line that shows a filter in effect, with the head of the
// query cut so the line fits a message area width wide.
func filterNote(query string, width int) string {
	const hint = "   (/ to edit · esc clear)"
	room := width - 1 - len("filter: ") - len([]rune(hint))
	return dimStyle.Render("filter: " + kit.FitLeft(query, max(room, 8)) + hint)
}

// errorLines wraps a form error to width, cut to at most n lines.
func errorLines(err error, width, n int) []string {
	lines := kit.Wrap("✗  "+err.Error(), width)
	if len(lines) > n {
		lines = lines[:n]
		lines[n-1] = kit.FitRight(lines[n-1]+"…", width)
	}
	return lines
}

// keyHosts names the config blocks whose IdentityFile points at k, private or
// public file. The Global block applies to every host.
func keyHosts(cfg *config.Config, k keys.Key) []string {
	if cfg == nil {
		return nil
	}
	paths := map[string]bool{}
	for _, p := range []string{k.PrivateFilePath(), k.PublicKeyPath} {
		if p != "" {
			paths[filepath.Clean(p)] = true
		}
	}
	var hosts []string
	add := func(b *config.Block, name string) {
		values, _ := config.GetParam(b, "IdentityFile")
		for _, v := range values {
			if p, ok := config.ExpandPath(v); ok && paths[filepath.Clean(p)] {
				hosts = append(hosts, name)
				return
			}
		}
	}
	add(&cfg.Global, "all hosts")
	for i := range cfg.Blocks {
		b := &cfg.Blocks[i]
		name := b.Pattern
		if b.IsMatch {
			name = "Match " + name
		}
		add(b, name)
	}
	return hosts
}
