package config

import (
	"errors"
	"fmt"
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"log"
	"os"
	"strings"
)

const (
	// NtlmBackendFile verifies NTLM responses against the users listed in
	// this configuration file (plain text passwords).
	NtlmBackendFile = "file"
	// NtlmBackendWinbind delegates the NTLM handshake to Samba's ntlm_auth
	// helper, which in turn asks a domain controller (pass-through
	// authentication via winbindd). The host must be joined to the domain.
	NtlmBackendWinbind = "winbind"
)

// Configuration is the configuration of rdpgw-auth.
type Configuration struct {
	// Users is the list of users for NTLM authentication. rdpgw-auth does
	// not use this list for PAM (local) authentication.
	Users []UserConfig `koanf:"users"`
	Ntlm  NtlmConfig   `koanf:"ntlm"`
}

// UserConfig holds the user name and the password of one user for NTLM
// authentication.
//
// Security: the file holds the passwords in plain text. Only the user that
// runs rdpgw-auth must be able to read it.
type UserConfig struct {
	// Username is the user name. rdpgw-auth compares it with the user name
	// that the client sends, case-sensitive. It ignores the domain that the
	// client sends.
	Username string `koanf:"username"`
	// Password is the password of the user, in plain text. rdpgw-auth
	// refuses a user with an empty password.
	Password string `koanf:"password"`
}

type NtlmConfig struct {
	// Backend selects how NTLM AUTHENTICATE messages are verified: "file"
	// (default) or "winbind".
	Backend string        `koanf:"backend"`
	Winbind WinbindConfig `koanf:"winbind"`
}

type WinbindConfig struct {
	// NtlmAuthPath is the path to Samba's ntlm_auth binary.
	NtlmAuthPath string `koanf:"ntlmauthpath"`
	// RequireMembershipOf is passed to ntlm_auth as
	// --require-membership-of. Required, so that only the members of a
	// chosen group can log on; accepts a SID or DOMAIN\Group.
	RequireMembershipOf string `koanf:"requiremembershipof"`
	// Timeout (seconds) for a single exchange with ntlm_auth.
	Timeout int `koanf:"timeout"`
	// AllowedDomains lists the NetBIOS names of the domains whose users
	// may log on. Their users are passed to the gateway without the
	// DOMAIN\ prefix; users of other domains are rejected. Bare user
	// names, which winbind reports for its own domain when "winbind use
	// default domain = yes", are always accepted.
	AllowedDomains []string `koanf:"alloweddomains"`
	// MaxHelpers caps the number of ntlm_auth processes, i.e. of NTLM
	// handshakes in progress, at any one time. A NEGOTIATE beyond the cap
	// fails at once.
	MaxHelpers int `koanf:"maxhelpers"`
}

var Conf Configuration

// Load reads the rdpgw-auth configuration file, applies defaults and
// validates the result. Invalid configuration is fatal.
func Load(configFile string) Configuration {
	c, err := load(configFile)
	if err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}
	Conf = c
	return Conf
}

func load(configFile string) (Configuration, error) {
	var c Configuration
	var k = koanf.New(".")

	k.Load(confmap.Provider(map[string]interface{}{
		"Ntlm.Backend":              NtlmBackendFile,
		"Ntlm.Winbind.NtlmAuthPath": "/usr/bin/ntlm_auth",
		"Ntlm.Winbind.Timeout":      10,
		"Ntlm.Winbind.MaxHelpers":   64,
	}, "."), nil)

	if _, err := os.Stat(configFile); os.IsNotExist(err) {
		log.Printf("Config file %s not found, skipping config file", configFile)
	} else {
		if err := k.Load(file.Provider(configFile), yaml.Parser()); err != nil {
			return c, fmt.Errorf("error loading config from file: %w", err)
		}
	}

	koanfTag := koanf.UnmarshalConf{Tag: "koanf"}
	k.UnmarshalWithConf("Users", &c.Users, koanfTag)
	k.UnmarshalWithConf("Ntlm", &c.Ntlm, koanfTag)

	return c, c.Validate()
}

// Validate checks the NTLM backend settings.
func (c *Configuration) Validate() error {
	switch c.Ntlm.Backend {
	case NtlmBackendFile:
		return nil
	case NtlmBackendWinbind:
		w := c.Ntlm.Winbind
		if w.NtlmAuthPath == "" {
			return errors.New("Ntlm.Winbind.NtlmAuthPath must be set")
		}
		// Stat follows symlinks, so a link to the binary is accepted.
		info, err := os.Stat(w.NtlmAuthPath)
		if err != nil {
			return fmt.Errorf("Ntlm.Winbind.NtlmAuthPath %q is not usable: %w", w.NtlmAuthPath, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("Ntlm.Winbind.NtlmAuthPath %q is not a regular file", w.NtlmAuthPath)
		}
		if info.Mode().Perm()&0o111 == 0 {
			return fmt.Errorf("Ntlm.Winbind.NtlmAuthPath %q is not executable", w.NtlmAuthPath)
		}
		if strings.TrimSpace(w.RequireMembershipOf) == "" {
			return errors.New("Ntlm.Winbind.RequireMembershipOf must be set: name the group (SID or DOMAIN\\Group) whose members may log on")
		}
		if w.Timeout <= 0 {
			return errors.New("Ntlm.Winbind.Timeout must be positive")
		}
		if w.MaxHelpers <= 0 {
			return errors.New("Ntlm.Winbind.MaxHelpers must be positive")
		}
		for _, d := range w.AllowedDomains {
			if strings.TrimSpace(d) == "" || strings.Contains(d, `\`) {
				return fmt.Errorf("Ntlm.Winbind.AllowedDomains entry %q is not a NetBIOS domain name", d)
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown Ntlm.Backend %q (expected %q or %q)", c.Ntlm.Backend, NtlmBackendFile, NtlmBackendWinbind)
	}
}
