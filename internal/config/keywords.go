package config

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

var validSSHKeywords = map[string]struct{}{
	"host": {}, "match": {}, "hostname": {}, "user": {}, "port": {},
	"identityfile": {}, "identityagent": {}, "addkeystoagent": {},
	"forwardagent": {}, "serveraliveinterval": {}, "serveralivecountmax": {},
	"stricthostkeychecking": {}, "userknownhostsfile": {}, "loglevel": {},
	"compression": {}, "connecttimeout": {}, "proxyjump": {}, "proxycommand": {},
	"preferredauthentications": {}, "pubkeyauthentication": {},
	"passwordauthentication": {}, "batchmode": {}, "canonicalizehostname": {},
	"controlmaster": {}, "controlpath": {}, "controlpersist": {},
	"requesttty": {}, "remoteforward": {}, "localforward": {},
	"dynamicforward": {}, "exitonforwardfailure": {}, "sendenv": {},
	"setenv": {}, "xauthlocation": {}, "forwardx11": {}, "forwardx11trusted": {},
	"gssapiauthentication": {}, "gssapidelegatecredentials": {},
	"hostbasedauthentication": {}, "enableescapecommandline": {},
	"rekeylimit": {}, "tunnel": {}, "permitlocalcommand": {},
	"localcommand": {}, "visualhostkey": {}, "hashknownhosts": {},
	"checkhostip": {}, "addressfamily": {}, "bindaddress": {},
	"cipher": {}, "ciphers": {}, "macs": {}, "hostkeyalgorithms": {},
	"kexalgorithms": {}, "pubkeyacceptedalgorithms": {},
	"hostbasedacceptedalgorithms": {},
	"identitiesonly":              {}, "certificatefile": {}, "include": {},
	"hostkeyalias": {}, "kbdinteractiveauthentication": {},
	"verifyhostkeydns": {}, "updatehostkeys": {}, "gatewayports": {},
	"remotecommand": {}, "pkcs11provider": {}, "securitykeyprovider": {},
	"numberofpasswordprompts": {},
	"canonicaldomains":        {}, "canonicalizemaxdots": {},
	"canonicalizefallbacklocal": {}, "canonicalizepermittedcnames": {},
	"fingerprinthash": {}, "streamlocalbindmask": {}, "streamlocalbindunlink": {},
	"proxyusefdpass": {}, "clearallforwardings": {}, "escapechar": {},
	"forwardx11timeout": {}, "ignoreunknown": {}, "revokedhostkeys": {},
	"syslogfacility": {}, "tunneldevice": {}, "casignaturealgorithms": {},
	"tcpkeepalive": {}, "connectionattempts": {}, "globalknownhostsfile": {},
	"ipqos": {}, "logverbose": {}, "sessiontype": {}, "stdinnull": {},
	"forkafterauthentication": {}, "knownhostscommand": {}, "requiredrsasize": {},
	"channeltimeout": {}, "obscurekeystroketiming": {}, "tag": {},
	"bindinterface": {}, "permitremoteopen": {}, "enablesshkeysign": {},
	"kbdinteractivedevices": {}, "nohostauthenticationforlocalhost": {},
	"versionaddendum": {}, "refuseconnection": {}, "warnweakcrypto": {},
	// Apple's ssh only.
	"usekeychain": {},
	// Deprecated spellings ssh still accepts.
	"pubkeyacceptedkeytypes": {}, "hostbasedkeytypes": {},
	"challengeresponseauthentication": {},
}

func isValidSSHKeyword(key string) bool {
	_, ok := validSSHKeywords[strings.ToLower(key)]
	return ok
}

// IsValidSSHKeyword reports whether key is a recognized ssh_config(5) keyword.
func IsValidSSHKeyword(key string) bool { return isValidSSHKeyword(key) }

// IsBlockKeyword reports whether key opens a block (Host or Match). Such a line
// can't live inside a block as a parameter: written out, it would start a new
// block and take every following line of the old one with it.
func IsBlockKeyword(key string) bool {
	return strings.EqualFold(key, "host") || strings.EqualFold(key, "match")
}

var numericKeys = map[string]struct{}{
	"port": {}, "serveraliveinterval": {}, "serveralivecountmax": {}, "connecttimeout": {},
	"connectionattempts": {},
}

var boolKeys = map[string]struct{}{
	"forwardx11": {}, "forwardx11trusted": {},
	"compression": {}, "batchmode": {}, "canonicalizehostname": {},
	"exitonforwardfailure": {}, "permitlocalcommand": {}, "visualhostkey": {},
	"hashknownhosts": {}, "checkhostip": {}, "gssapiauthentication": {},
	"gssapidelegatecredentials": {}, "hostbasedauthentication": {},
	"pubkeyauthentication": {}, "passwordauthentication": {},
	"tcpkeepalive": {}, "usekeychain": {}, "identitiesonly": {},
}

// boolExtra lists the words ssh accepts on top of yes and no for some of the
// boolKeys.
var boolExtra = map[string][]string{
	"canonicalizehostname": {"always"},
	"pubkeyauthentication": {"unbound", "host-bound"},
}

// ValidateParamValue returns a non-nil error if val is not acceptable for the given SSH keyword.
// Returns nil for unknown keys or keys with free-form values.
func ValidateParamValue(key, val string) error {
	if val == "" {
		return fmt.Errorf("value must not be empty")
	}
	if hasControlChars(val) {
		return ErrControlChars
	}
	low := strings.ToLower(key)
	if _, ok := numericKeys[low]; ok {
		n, err := strconv.Atoi(Unquote(val))
		if err != nil {
			return fmt.Errorf("%s must be a number", key)
		}
		if low == "port" && (n < 1 || n > 65535) {
			return fmt.Errorf("port must be between 1 and 65535")
		}
		if n < 0 {
			return fmt.Errorf("%s must be non-negative", key)
		}
	}
	if _, ok := boolKeys[low]; ok {
		extra := boolExtra[low]
		if _, ok := Flag(val); !ok && !slices.Contains(extra, strings.ToLower(Unquote(val))) {
			words := append([]string{"yes", "no"}, extra...)
			return fmt.Errorf("%s must be %s or %s", key, strings.Join(words[:len(words)-1], ", "), words[len(words)-1])
		}
	}
	switch low {
	case "forwardagent":
		if !validForwardAgent(val) {
			return fmt.Errorf("%s must be yes, no, an agent socket path or a $VARIABLE", key)
		}
	case "addkeystoagent":
		// yes, no, ask, confirm, or a lifetime such as "1h", alone or after confirm.
		words := strings.Fields(Unquote(val))
		if len(words) == 0 {
			return fmt.Errorf("value must not be empty")
		}
		switch first := strings.ToLower(words[0]); {
		case first == "yes", first == "no", first == "true", first == "false", first == "ask", first == "confirm":
		case first[0] >= '0' && first[0] <= '9':
		default:
			return fmt.Errorf("%s must be yes, no, ask, confirm or a lifetime like 1h", key)
		}
	}
	return nil
}
