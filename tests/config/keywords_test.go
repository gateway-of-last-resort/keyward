package config_test

import (
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
)

func TestIsValidSSHKeyword(t *testing.T) {
	tests := []struct {
		key  string
		want bool
	}{
		{"IdentityFile", true},
		{"identityfile", true},
		{"TCPKeepAlive", true},
		{"UseKeychain", true},
		{"ConnectionAttempts", true},
		{"GlobalKnownHostsFile", true},
		{"PubkeyAcceptedKeyTypes", true},
		{"NotAKeyword", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			if got := config.IsValidSSHKeyword(tt.key); got != tt.want {
				t.Errorf("IsValidSSHKeyword(%q) = %v, want %v", tt.key, got, tt.want)
			}
		})
	}
}

// A commented-out parameter can only be switched back on when its keyword is
// known, so a keyword missing from the dictionary left the line stuck.
func TestToggleAt_RestoresKeywordsAddedToTheDictionary(t *testing.T) {
	c := cfgBytes(t, "Host a\n    # TCPKeepAlive yes\n    # UseKeychain yes\n    # just a note\n")
	blk := &c.Blocks[0]
	for _, idx := range []int{1, 2} {
		if !config.ToggleAt(blk, idx) {
			t.Errorf("ToggleAt(%d) refused %q", idx, blk.Tokens[idx].Raw)
		}
	}
	if config.ToggleAt(blk, 3) {
		t.Error("a prose comment was turned into a parameter")
	}
	want := "Host a\n    TCPKeepAlive yes\n    UseKeychain yes\n    # just a note\n"
	if got := config.Serialize(&c); string(got) != want {
		t.Fatalf("got:  %q\nwant: %q", got, want)
	}
}

func TestValidateParamValue_NewBooleanKeys(t *testing.T) {
	for _, key := range []string{"TCPKeepAlive", "UseKeychain", "IdentitiesOnly"} {
		if err := config.ValidateParamValue(key, "yes"); err != nil {
			t.Errorf("%s yes: %v", key, err)
		}
		if err := config.ValidateParamValue(key, "maybe"); err == nil {
			t.Errorf("%s maybe: want an error", key)
		}
	}
}
