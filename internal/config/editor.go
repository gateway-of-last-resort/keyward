package config

import (
	"slices"
	"strings"
)

// AddBlock appends a new Host block with the given pattern and sets Modified.
func AddBlock(c *Config, pattern string) {
	pattern = sanitize(pattern)
	hostToken := Token{
		Type:  HOST,
		Key:   "Host",
		Sep:   " ",
		Value: pattern,
	}
	hostBlock := Block{
		Pattern: pattern,
		Tokens:  []Token{hostToken},
	}

	c.Blocks = append(c.Blocks, hostBlock)
	c.Modified = true
}

// RemoveBlock deletes the block at idx and sets Modified. Blocks are addressed
// by position, not pattern: patterns repeat (two "Host *" blocks are common).
// Returns false if idx is out of range.
func RemoveBlock(c *Config, idx int) bool {
	if idx < 0 || idx >= len(c.Blocks) {
		return false
	}
	c.Blocks = slices.Delete(c.Blocks, idx, idx+1)
	c.Modified = true
	return true
}

// DuplicateBlock inserts a copy of the block at idx with newPattern right
// after it: ssh takes the first value it finds, so a copy placed after a later
// "Host *" would not behave like the original. Returns false if idx is out of
// range.
func DuplicateBlock(c *Config, idx int, newPattern string) bool {
	if idx < 0 || idx >= len(c.Blocks) {
		return false
	}
	newPattern = sanitize(newPattern)
	newBlock := c.Blocks[idx]
	newBlock.Tokens = append([]Token{}, c.Blocks[idx].Tokens...)
	newBlock.Pattern = newPattern
	for i := range newBlock.Tokens {
		if newBlock.Tokens[i].Type == HOST || newBlock.Tokens[i].Type == MATCH {
			newBlock.Tokens[i].Value = newPattern
			newBlock.Tokens[i].Raw = ""
			break
		}
	}
	c.Blocks = slices.Insert(c.Blocks, idx+1, newBlock)
	c.Modified = true
	return true
}

// MoveBlock repositions the block at idx to toIdx (clamped to valid range).
// Returns false if idx is out of range.
func MoveBlock(c *Config, idx, toIdx int) bool {
	if idx < 0 || idx >= len(c.Blocks) {
		return false
	}
	toIdx = max(0, min(toIdx, len(c.Blocks)-1))
	movedBlock := c.Blocks[idx]
	c.Blocks = slices.Delete(c.Blocks, idx, idx+1)
	c.Blocks = slices.Insert(c.Blocks, toIdx, movedBlock)
	c.Modified = true
	return true
}

// Search returns blocks whose Pattern, HostName, or User contains query (case-insensitive).
func Search(c *Config, query string) []*Block {

	found := []*Block{}

	for i := range c.Blocks {
		matched := false

		if strings.Contains(strings.ToLower(c.Blocks[i].Pattern), strings.ToLower(query)) {
			matched = true
		}
		if !matched {

			hosts, hostFound := GetParam(&c.Blocks[i], "HostName")

			if hostFound {
				for _, host := range hosts {
					if strings.Contains(strings.ToLower(host), strings.ToLower(query)) {
						matched = true
					}
				}
			}
		}
		if !matched {
			users, userFound := GetParam(&c.Blocks[i], "User")

			if userFound {
				for _, user := range users {
					if strings.Contains(strings.ToLower(user), strings.ToLower(query)) {
						matched = true
					}
				}
			}
		}

		if matched {
			found = append(found, &c.Blocks[i])
		}

	}
	return found
}
