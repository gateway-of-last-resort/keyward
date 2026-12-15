package app

import (
	"errors"
	"io"
	"os"
	"runtime"

	"github.com/atotto/clipboard"
	osc52 "github.com/aymanbagabas/go-osc52/v2"
	"golang.org/x/term"

	kagent "github.com/gateway-of-last-resort/keyward/internal/agent"
)

// Agent is what the ssh-agent offers right now.
type Agent struct {
	Available bool
	// Note says why the agent is not available, for the screens to show.
	Note string
	// Loaded holds the fingerprints of the keys the agent has.
	Loaded map[string]bool
}

// errAgentWindows stands for the ssh-agent support Windows does not have yet:
// OpenSSH for Windows serves its agent on a named pipe, not a unix socket.
var errAgentWindows = errors.New("ssh-agent is not supported on Windows yet")

// AgentState asks the ssh-agent for its keys. A missing agent is not an error:
// Available is false and Note says why.
func AgentState() Agent {
	if runtime.GOOS == "windows" {
		return Agent{Note: errAgentWindows.Error(), Loaded: map[string]bool{}}
	}
	loaded, err := kagent.LoadedFingerprints()
	if err != nil {
		note := err.Error()
		if os.Getenv("SSH_AUTH_SOCK") == "" {
			note = "no ssh-agent: SSH_AUTH_SOCK is not set"
		}
		return Agent{Note: note, Loaded: map[string]bool{}}
	}
	return Agent{Available: true, Loaded: loaded}
}

// ClipboardKind is how text reaches the clipboard.
type ClipboardKind int

const (
	// ClipboardNone: there is no way to copy.
	ClipboardNone ClipboardKind = iota
	// ClipboardSystem: the system clipboard (pbcopy, clip.exe, xclip, wl-copy).
	ClipboardSystem
	// ClipboardTerminal: an OSC 52 sequence asks the terminal to copy, which
	// also works over ssh. Nothing reports whether the terminal obeyed.
	ClipboardTerminal
)

// Clipboard copies text, through the system clipboard when there is one and
// the terminal otherwise.
type Clipboard struct {
	system bool
	term   io.Writer // nil when the terminal fallback is not available
}

// NewClipboard looks for a system clipboard and keeps out, which must be the
// terminal the TUI draws on, for the OSC 52 fallback. Pass nil, or a writer
// that is not a terminal, to have no fallback.
func NewClipboard(out io.Writer) Clipboard {
	c := Clipboard{system: !clipboard.Unsupported}
	if f, ok := out.(*os.File); ok && isTerminal(f) {
		c.term = f
	}
	return c
}

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// Kind is the best way this clipboard has to copy.
func (c Clipboard) Kind() ClipboardKind {
	switch {
	case c.system:
		return ClipboardSystem
	case c.term != nil:
		return ClipboardTerminal
	}
	return ClipboardNone
}

// ErrNoClipboard means neither a clipboard tool nor a terminal to ask is
// available.
var ErrNoClipboard = errors.New("no clipboard: install xclip, xsel or wl-clipboard, or run keyward in a terminal")

// Copy puts text on the clipboard and reports how. A system clipboard that
// fails (xclip without a display, say) falls back to the terminal.
func (c Clipboard) Copy(text string) (ClipboardKind, error) {
	var sysErr error
	if c.system {
		if sysErr = clipboard.WriteAll(text); sysErr == nil {
			return ClipboardSystem, nil
		}
	}
	if c.term != nil {
		if _, err := osc52.New(text).WriteTo(c.term); err != nil {
			return ClipboardNone, err
		}
		return ClipboardTerminal, nil
	}
	if sysErr != nil {
		return ClipboardNone, sysErr
	}
	return ClipboardNone, ErrNoClipboard
}
