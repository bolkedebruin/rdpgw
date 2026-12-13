package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaultsToFileBackend(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "rdpgw-auth.yaml", `
Users:
  - Username: alice
    Password: secret
`)
	c, err := load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Ntlm.Backend != NtlmBackendFile {
		t.Errorf("Backend = %q, want %q", c.Ntlm.Backend, NtlmBackendFile)
	}
	if len(c.Users) != 1 || c.Users[0].Username != "alice" || c.Users[0].Password != "secret" {
		t.Errorf("unexpected users: %+v", c.Users)
	}
	w := c.Ntlm.Winbind
	if w.NtlmAuthPath != "/usr/bin/ntlm_auth" || w.Timeout != 10 || len(w.AllowedDomains) != 0 || w.MaxHelpers != 64 {
		t.Errorf("unexpected winbind defaults: %+v", w)
	}
}

func TestLoadMissingFileUsesDefaults(t *testing.T) {
	c, err := load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Ntlm.Backend != NtlmBackendFile || len(c.Users) != 0 {
		t.Errorf("unexpected config: %+v", c)
	}
}

func TestLoadWinbind(t *testing.T) {
	dir := t.TempDir()
	helper := writeFile(t, dir, "ntlm_auth", "#!/bin/sh\n")
	p := writeFile(t, dir, "rdpgw-auth.yaml", `
Ntlm:
  Backend: winbind
  Winbind:
    NtlmAuthPath: `+helper+`
    RequireMembershipOf: "EXAMPLE\\RDP Users"
    Timeout: 3
    AllowedDomains: [EXAMPLE, OTHER]
    MaxHelpers: 8
`)
	c, err := load(p)
	if err != nil {
		t.Fatal(err)
	}
	want := WinbindConfig{
		NtlmAuthPath:        helper,
		RequireMembershipOf: `EXAMPLE\RDP Users`,
		Timeout:             3,
		AllowedDomains:      []string{"EXAMPLE", "OTHER"},
		MaxHelpers:          8,
	}
	if c.Ntlm.Backend != NtlmBackendWinbind || !reflect.DeepEqual(c.Ntlm.Winbind, want) {
		t.Errorf("got %+v, want backend winbind with %+v", c.Ntlm, want)
	}
}

func TestValidate(t *testing.T) {
	helper := writeFile(t, t.TempDir(), "ntlm_auth", "#!/bin/sh\n")
	cases := []struct {
		name    string
		ntlm    NtlmConfig
		wantErr string
	}{
		{"file", NtlmConfig{Backend: NtlmBackendFile}, ""},
		{"winbind ok", NtlmConfig{Backend: NtlmBackendWinbind, Winbind: WinbindConfig{NtlmAuthPath: helper, Timeout: 1, MaxHelpers: 1}}, ""},
		{"unknown backend", NtlmConfig{Backend: "ldap"}, "unknown Ntlm.Backend"},
		{"empty backend", NtlmConfig{}, "unknown Ntlm.Backend"},
		{"missing path", NtlmConfig{Backend: NtlmBackendWinbind, Winbind: WinbindConfig{Timeout: 1, MaxHelpers: 1}}, "NtlmAuthPath must be set"},
		{"nonexistent path", NtlmConfig{Backend: NtlmBackendWinbind, Winbind: WinbindConfig{NtlmAuthPath: "/nonexistent/ntlm_auth", Timeout: 1, MaxHelpers: 1}}, "is not usable"},
		{"zero timeout", NtlmConfig{Backend: NtlmBackendWinbind, Winbind: WinbindConfig{NtlmAuthPath: helper, MaxHelpers: 1}}, "Timeout must be positive"},
		{"zero max helpers", NtlmConfig{Backend: NtlmBackendWinbind, Winbind: WinbindConfig{NtlmAuthPath: helper, Timeout: 1}}, "MaxHelpers must be positive"},
		{"allowed domains", NtlmConfig{Backend: NtlmBackendWinbind, Winbind: WinbindConfig{NtlmAuthPath: helper, Timeout: 1, MaxHelpers: 1, AllowedDomains: []string{"EXAMPLE", "OTHER"}}}, ""},
		{"empty allowed domain", NtlmConfig{Backend: NtlmBackendWinbind, Winbind: WinbindConfig{NtlmAuthPath: helper, Timeout: 1, MaxHelpers: 1, AllowedDomains: []string{"EXAMPLE", " "}}}, "is not a NetBIOS domain name"},
		{"allowed domain with separator", NtlmConfig{Backend: NtlmBackendWinbind, Winbind: WinbindConfig{NtlmAuthPath: helper, Timeout: 1, MaxHelpers: 1, AllowedDomains: []string{`EXAMPLE\alice`}}}, "is not a NetBIOS domain name"},
		{"negative max helpers", NtlmConfig{Backend: NtlmBackendWinbind, Winbind: WinbindConfig{NtlmAuthPath: helper, Timeout: 1, MaxHelpers: -1}}, "MaxHelpers must be positive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Configuration{Ntlm: tc.ntlm}
			err := c.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}
