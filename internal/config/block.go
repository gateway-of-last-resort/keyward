package config

import (
	"slices"
	"strings"
)

// GetParam returns all values for key in b (case-insensitive). A key may appear more than once.
func GetParam(b *Block, key string) ([]string, bool) {
	var values []string

	for _, token := range b.Tokens {
		if token.Type == PARAM && strings.EqualFold(key, token.Key) {
			values = append(values, token.Value)
		}
	}

	return values, len(values) > 0
}

// GetParamWithLine is like GetParam but also returns the line number of each occurrence.
func GetParamWithLine(b *Block, key string) ([]ParamResult, bool) {
	var values []ParamResult

	for i, token := range b.Tokens {
		if token.Type == PARAM && strings.EqualFold(key, token.Key) {
			values = append(values, ParamResult{Value: token.Value, Line: token.LineNum, Index: i})
		}
	}

	return values, len(values) > 0
}

// AddParam appends a new key/value token after the last existing parameter in b.
func AddParam(b *Block, key string, value string) {
	var idx int

	for i := len(b.Tokens) - 1; i >= 0; i-- {
		if b.Tokens[i].Type == PARAM {
			idx = i + 1
			break
		} else if b.Tokens[i].Type == HOST || b.Tokens[i].Type == MATCH {
			idx = i + 1
			break
		}
	}

	newToken := Token{
		Type:  PARAM,
		Key:   key,
		Value: sanitize(value),
		Sep:   " ",
	}
	b.Tokens = slices.Insert(b.Tokens, idx, newToken)

}

// RemoveParamAt removes the token at index idx from b.Tokens.
func RemoveParamAt(b *Block, idx int) {
	if idx < 0 || idx >= len(b.Tokens) {
		return
	}
	b.Tokens = slices.Delete(b.Tokens, idx, idx+1)
}

// RenameHost updates the block's header token (Host or Match) and b.Pattern to
// pattern. It rewrites the Match token too, not just Host, so the on-disk line and
// b.Pattern never diverge (a Match block used to update b.Pattern in memory while
// leaving the file untouched).
func RenameHost(b *Block, pattern string) {

	pattern = sanitize(pattern)
	for i := range b.Tokens {
		if b.Tokens[i].Type == HOST || b.Tokens[i].Type == MATCH {
			b.Tokens[i].Value = pattern
			b.Tokens[i].Raw = ""
			break
		}
	}
	b.Pattern = pattern
}

// ToggleAt toggles the token at index idx (0-based into b.Tokens).
// Returns false if the token cannot be toggled.
func ToggleAt(b *Block, idx int) bool {
	if idx < 0 || idx >= len(b.Tokens) {
		return false
	}
	return toggleAt(b, idx)
}

func toggleAt(b *Block, i int) bool {
	if b.Tokens[i].Type == HOST || b.Tokens[i].Type == MATCH || b.Tokens[i].Type == EMPTY {
		return false
	}
	if b.Tokens[i].Type == PARAM {
		raw := b.Tokens[i].Raw
		if raw == "" {
			// An edited or new line has no Raw; rebuild it the way Serialize
			// would have written it, and let it take the file's line ending.
			raw = b.Tokens[i].Key + b.Tokens[i].Sep + b.Tokens[i].Value + b.Tokens[i].Comment
			if !b.IsGlobal {
				raw = "    " + raw
			}
			b.Tokens[i].fromFile = false
		}
		// The mark goes after the indent, so the line stays inside its block
		// to the eye and toggling back restores it as it was.
		body := strings.TrimLeft(raw, " \t")
		b.Tokens[i].Raw = raw[:len(raw)-len(body)] + "# " + body
		b.Tokens[i].Type = COMMENT
		b.Tokens[i].Value = ""
		b.Tokens[i].Comment = ""
		b.Tokens[i].Sep = ""
		b.Tokens[i].Key = ""
		return true
	}

	original := b.Tokens[i]
	raw := b.Tokens[i].Raw
	trimmedLeft := strings.TrimLeft(raw, " \t")
	leading := raw[:len(raw)-len(trimmedLeft)]

	var content string
	if strings.HasPrefix(trimmedLeft, "# ") {
		content = trimmedLeft[2:]
	} else if strings.HasPrefix(trimmedLeft, "#") {
		content = trimmedLeft[1:]
	} else {
		content = trimmedLeft
	}

	stripped := leading + content
	newToken := parseParam(stripped)

	if newToken.Key == "" || !isValidSSHKeyword(newToken.Key) || IsBlockKeyword(newToken.Key) {
		b.Tokens[i] = original
		return false
	}

	b.Tokens[i].Raw = stripped
	b.Tokens[i].Key = newToken.Key
	b.Tokens[i].Sep = newToken.Sep
	b.Tokens[i].Value = newToken.Value
	b.Tokens[i].Comment = newToken.Comment
	b.Tokens[i].Type = PARAM
	return true
}
