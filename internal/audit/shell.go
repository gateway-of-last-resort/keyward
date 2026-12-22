package audit

import (
	"fmt"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

// shellPath writes path so that it can be pasted into a POSIX shell as one
// word. Only the components that need it are quoted: the TUI shows the home
// directory as ~, which a shell does not expand inside quotes.
func shellPath(path string) string {
	if runtime.GOOS == "windows" {
		return path
	}
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = shellWord(part)
	}
	return strings.Join(parts, "/")
}

func shellWord(s string) string {
	plain, exact := true, !strings.Contains(s, "  ")
	for _, r := range s {
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			exact = false
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("_-.+,@%:=", r) {
			plain = false
		}
	}
	switch {
	case !exact:
		// The screen strips control characters and joins runs of spaces, and
		// the command would name another file.
		return ansiCWord(s)
	case plain:
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ansiCWord quotes s as $'...', spaces and every byte that is not printable
// ASCII as octal escapes. bash, zsh and ksh read it; a shell that does not finds no such
// file.
func ansiCWord(s string) string {
	var b strings.Builder
	b.WriteString("$'")
	for i := range len(s) {
		switch c := s[i]; {
		case c == '\'' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c <= 0x20 || c >= 0x7f:
			fmt.Fprintf(&b, `\%03o`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('\'')
	return b.String()
}
