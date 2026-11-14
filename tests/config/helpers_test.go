package config_test

import (
	"strings"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

func findBlock(c *config.Config, pattern string) *config.Block {
	for i := range c.Blocks {
		if c.Blocks[i].Pattern == pattern {
			return &c.Blocks[i]
		}
	}
	return nil
}

// setParam edits the first matching parameter the way the TUI does: it sets
// Value and clears Raw so the writer rebuilds the line.
func setParam(b *config.Block, key, value string) bool {
	for i := range b.Tokens {
		if b.Tokens[i].Type == config.PARAM && strings.EqualFold(b.Tokens[i].Key, key) {
			b.Tokens[i].Value = value
			b.Tokens[i].Raw = ""
			return true
		}
	}
	return false
}
