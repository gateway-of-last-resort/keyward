package config

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

// accumulatingKeys may be given several times and every value counts, so a
// later one is never shadowed by an earlier block.
var accumulatingKeys = map[string]struct{}{
	"identityfile": {}, "certificatefile": {}, "localforward": {}, "remoteforward": {},
	"dynamicforward": {}, "sendenv": {}, "setenv": {}, "include": {}, "permitremoteopen": {},
}

// StatFunc reports on a file the way os.Stat does. The validator takes one so a
// caller re-validating on every key press can answer from a cache.
type StatFunc func(path string) (os.FileInfo, error)

// ValidateBlock checks a single block for common misconfigurations.
func ValidateBlock(b *Block) []ValidationResult {
	return validateBlock(b, os.Stat)
}

func validateBlock(b *Block, stat StatFunc) []ValidationResult {
	var results []ValidationResult
	add := func(p ParamResult, field, message string, level ValidationLevel) {
		results = append(results, ValidationResult{
			Block: b, TokenIdx: p.Index, Line: p.Line, Field: field, Message: message, Level: level,
		})
	}
	first := func(key string) (ParamResult, bool) {
		params, found := GetParamWithLine(b, key)
		if !found {
			return ParamResult{}, false
		}
		return params[0], true
	}

	if port, ok := first("Port"); ok {
		n, err := strconv.Atoi(Unquote(port.Value))
		switch {
		case err != nil:
			add(port, "Port", "Port must be a number", LevelError)
		case n < 1 || n > 65535:
			add(port, "Port", "Port must be between 1 and 65535", LevelError)
		}
	}

	files, _ := GetParamWithLine(b, "IdentityFile")
	for _, file := range files {
		path, ok := ExpandPath(file.Value)
		if !ok {
			continue
		}
		info, err := stat(path)
		switch {
		case os.IsNotExist(err):
			add(file, "IdentityFile", "IdentityFile does not exist", LevelWarning)
		case err == nil && privateKeyTooOpen(path, info.Mode().Perm()):
			add(file, "IdentityFile", "IdentityFile is accessible by group/others", LevelWarning)
		}
	}

	if fa, ok := first("ForwardAgent"); ok && !validForwardAgent(fa.Value) {
		add(fa, "ForwardAgent", "ForwardAgent must be yes, no, an agent socket path or a $VARIABLE", LevelWarning)
	}

	if shk, ok := first("StrictHostKeyChecking"); ok {
		_, isFlag := Flag(shk.Value)
		switch v := strings.ToLower(Unquote(shk.Value)); {
		case isFlag, v == "off", v == "ask", v == "accept-new":
		default:
			add(shk, "StrictHostKeyChecking", "StrictHostKeyChecking must be yes, no, ask or accept-new", LevelWarning)
		}
	}

	if user, ok := first("User"); ok && strings.TrimSpace(user.Value) == "" {
		add(user, "User", "No user specified", LevelError)
	}
	return results
}

// privateKeyTooOpen reports whether an IdentityFile is readable beyond its
// owner. A .pub is a legitimate IdentityFile when the key lives in an agent,
// and Windows mode bits say nothing about access.
func privateKeyTooOpen(path string, perm os.FileMode) bool {
	return runtime.GOOS != "windows" && !strings.HasSuffix(path, ".pub") && perm&0o077 != 0
}

func validForwardAgent(value string) bool {
	if _, ok := Flag(value); ok {
		return true
	}
	value = Unquote(value)
	return strings.HasPrefix(value, "/") || strings.HasPrefix(value, "~") || strings.HasPrefix(value, "$")
}

// Unquote returns a one-word argument without the double quotes ssh strips
// from it, so "22" and 22 are the same port.
func Unquote(value string) string {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		return value[1 : len(value)-1]
	}
	return value
}

// Flag reads a yes/no argument the way ssh does: true and false count too.
func Flag(value string) (on, ok bool) {
	switch strings.ToLower(Unquote(value)) {
	case "yes", "true":
		return true, true
	case "no", "false":
		return false, true
	}
	return false, false
}

// DisablesHostKeyChecking reports whether a StrictHostKeyChecking value turns
// the check off.
func DisablesHostKeyChecking(value string) bool {
	on, ok := Flag(value)
	return ok && !on || strings.EqualFold(Unquote(value), "off")
}

// ValidateConfig checks every block and the relations between them: ssh takes
// the first value it obtains for a keyword, so what an earlier scope sets for
// every host silently wins over a later block.
func ValidateConfig(c *Config) []ValidationResult {
	return ValidateConfigStat(c, os.Stat)
}

// ValidateConfigStat is ValidateConfig with the IdentityFile checks answered
// by stat.
func ValidateConfigStat(c *Config, stat StatFunc) []ValidationResult {
	results := validateBlock(&c.Global, stat)

	global := map[string]bool{}
	for i, token := range c.Global.Tokens {
		if token.Type != PARAM {
			continue
		}
		global[strings.ToLower(token.Key)] = true
		if strings.EqualFold(token.Key, "StrictHostKeyChecking") && DisablesHostKeyChecking(token.Value) {
			results = append(results, ValidationResult{
				Block: &c.Global, TokenIdx: i, Line: token.LineNum, Field: "StrictHostKeyChecking",
				Message: "StrictHostKeyChecking no before the first Host applies to every host",
				Level:   LevelError,
			})
		}
	}

	byPattern := map[string]map[string]bool{}
	star := map[string]bool{}
	starSeen := false
	for bi := range c.Blocks {
		b := &c.Blocks[bi]
		isStar := !b.IsMatch && b.Pattern == "*"

		for i, token := range b.Tokens {
			switch token.Type {
			case PARAM:
				key := strings.ToLower(token.Key)
				if isStar && !starSeen && key == "stricthostkeychecking" && DisablesHostKeyChecking(token.Value) {
					results = append(results, ValidationResult{
						Block: b, TokenIdx: i, Line: token.LineNum, Field: "StrictHostKeyChecking",
						Message: "StrictHostKeyChecking no in Host * applies to every host",
						Level:   LevelError,
					})
				}
				if _, accumulates := accumulatingKeys[key]; accumulates {
					continue
				}
				var where string
				switch {
				case global[key]:
					where = "before the first Host"
				case starSeen && star[key]:
					where = "in Host * above"
				case !b.IsMatch && byPattern[b.Pattern][key]:
					where = "in Host " + b.Pattern + " above"
				default:
					continue
				}
				results = append(results, ValidationResult{
					Block: b, TokenIdx: i, Line: token.LineNum, Field: token.Key,
					Message: "has no effect: " + token.Key + " is already set " + where,
					Level:   LevelWarning,
				})
			}
		}

		// A repeated pattern is ordinary (settings split around other blocks);
		// only a value an earlier block with that pattern already set is dead.
		if !b.IsMatch {
			if byPattern[b.Pattern] == nil {
				byPattern[b.Pattern] = map[string]bool{}
			}
			for _, token := range b.Tokens {
				if token.Type == PARAM {
					byPattern[b.Pattern][strings.ToLower(token.Key)] = true
				}
			}
		}
		if isStar && !starSeen {
			starSeen = true
			for _, token := range b.Tokens {
				if token.Type == PARAM {
					star[strings.ToLower(token.Key)] = true
				}
			}
		}
		results = append(results, validateBlock(b, stat)...)
	}
	return results
}
