package ui

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gateway-of-last-resort/keyward/internal/config"
	"github.com/gateway-of-last-resort/keyward/internal/keys"
)

func TestKeyHosts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	work := keys.Key{
		PrivateKeyPath: filepath.Join(sshDir, "work"),
		PublicKeyPath:  filepath.Join(sshDir, "work.pub"),
	}

	tests := []struct {
		name string
		conf string
		want []string
	}{
		{"no config entry", "Host a\n  IdentityFile ~/.ssh/other\n", nil},
		{"tilde path", "Host a b\n  IdentityFile ~/.ssh/work\n", []string{"a b"}},
		{"public half", "Host a\n  IdentityFile ~/.ssh/work.pub\n", []string{"a"}},
		{"quoted absolute", "Host a\n  IdentityFile \"" + work.PrivateKeyPath + "\"\n", []string{"a"}},
		{"global and match", "IdentityFile ~/.ssh/work\nMatch user git\n  IdentityFile ~/.ssh/work\n",
			[]string{"all hosts", "Match user git"}},
		{"second of several", "Host a\n  IdentityFile ~/.ssh/x\n  IdentityFile ~/.ssh/work\n", []string{"a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.ParseBytes(filepath.Join(sshDir, "config"), []byte(tt.conf))
			if got := keyHosts(&cfg, work); !slices.Equal(got, tt.want) {
				t.Fatalf("keyHosts = %q, want %q", got, tt.want)
			}
		})
	}

	if got := keyHosts(nil, work); got != nil {
		t.Fatalf("keyHosts(nil) = %q, want nil", got)
	}
}

func TestDetail_HostsLine(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	cfg := config.ParseBytes(filepath.Join(sshDir, "config"), []byte("Host gh\n  IdentityFile ~/.ssh/work\n"))

	tests := []struct {
		name string
		key  keys.Key
		want string
	}{
		{"linked", keys.Key{PrivateKeyPath: filepath.Join(sshDir, "work")}, "gh"},
		{"default name", keys.Key{PrivateKeyPath: filepath.Join(sshDir, "id_ed25519")}, "default key"},
		{"unlinked", keys.Key{PrivateKeyPath: filepath.Join(sshDir, "spare")}, "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := Model{cfg: &cfg, keys: []keys.Key{tt.key}}
			d := newKeyDetailModel(tt.key, nil, nil, false).refresh(m.data()).(keyDetailModel)
			d = d.setSize(120, 40).(keyDetailModel)
			var line string
			for _, l := range strings.Split(d.view(), "\n") {
				if strings.Contains(l, "Hosts") {
					line = l
				}
			}
			if !strings.Contains(line, tt.want) {
				t.Fatalf("Hosts line = %q, want it to contain %q", line, tt.want)
			}
		})
	}
}
