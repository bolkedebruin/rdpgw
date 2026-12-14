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

// writeHelper writes an executable stand-in for ntlm_auth.
func writeHelper(t *testing.T, dir string) string {
	t.Helper()
	p := writeFile(t, dir, "ntlm_auth", "#!/bin/sh\n")
	if err := os.Chmod(p, 0o700); err != nil {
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
	helper := writeHelper(t, dir)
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
	dir := t.TempDir()
	helper := writeHelper(t, dir)
	notExecutable := writeFile(t, dir, "not_executable", "#!/bin/sh\n")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(helper, link); err != nil {
		t.Fatal(err)
	}
	// winbind returns a valid winbind configuration changed by modify.
	winbind := func(modify func(w *WinbindConfig)) NtlmConfig {
		w := WinbindConfig{NtlmAuthPath: helper, RequireMembershipOf: "S-1-5-21-1-2-3-1104", Timeout: 1, MaxHelpers: 1}
		modify(&w)
		return NtlmConfig{Backend: NtlmBackendWinbind, Winbind: w}
	}
	cases := []struct {
		name    string
		ntlm    NtlmConfig
		wantErr string
	}{
		{"file", NtlmConfig{Backend: NtlmBackendFile}, ""},
		{"winbind ok", winbind(func(w *WinbindConfig) {}), ""},
		{"group name", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = `EXAMPLE\RDP Users` }), ""},
		{"unknown backend", NtlmConfig{Backend: "ldap"}, "unknown Ntlm.Backend"},
		{"empty backend", NtlmConfig{}, "unknown Ntlm.Backend"},
		{"missing path", winbind(func(w *WinbindConfig) { w.NtlmAuthPath = "" }), "NtlmAuthPath must be set"},
		{"nonexistent path", winbind(func(w *WinbindConfig) { w.NtlmAuthPath = "/nonexistent/ntlm_auth" }), "is not usable"},
		{"symlink to helper", winbind(func(w *WinbindConfig) { w.NtlmAuthPath = link }), ""},
		{"directory", winbind(func(w *WinbindConfig) { w.NtlmAuthPath = dir }), "is not a regular file"},
		{"not executable", winbind(func(w *WinbindConfig) { w.NtlmAuthPath = notExecutable }), "is not executable"},
		{"missing group", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = "" }), "RequireMembershipOf must be set"},
		{"blank group", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = " " }), "RequireMembershipOf must be set"},
		{"lower case SID", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = "s-1-5-32-545" }), ""},
		// What a doubled backslash in single-quoted or unquoted YAML
		// gives. The form is right; only winbind can tell that no such
		// group exists.
		{"group name, doubled backslash", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = `EXAMPLE\\RDP Users` }), ""},
		// ntlm_auth would take these for SIDs.
		{"domain starting with S-", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = `S-CORP\RDP Users` }), "is neither a SID"},
		{"domain starting with s-", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = `s-corp\RDP Users` }), "is neither a SID"},
		{"domain starting with S", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = `SALES\RDP Users` }), ""},
		{"group without domain", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = "RDP Users" }), "is neither a SID"},
		{"group with slash", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = "EXAMPLE/RDP Users" }), "is neither a SID"},
		{"group as UPN", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = "rdp-users@example.test" }), "is neither a SID"},
		{"group without name", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = `EXAMPLE\` }), "is neither a SID"},
		{"group with empty domain", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = `\RDP Users` }), "is neither a SID"},
		{"group name with space before", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = ` EXAMPLE\RDP Users` }), "is neither a SID"},
		{"group name with space after", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = `EXAMPLE\RDP Users ` }), "is neither a SID"},
		{"SID with space after", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = "S-1-5-32-545 " }), "is neither a SID"},
		{"truncated SID", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = "S-1-5" }), "is neither a SID"},
		{"SID with a letter", winbind(func(w *WinbindConfig) { w.RequireMembershipOf = "S-1-5-21-x" }), "is neither a SID"},
		{"zero timeout", winbind(func(w *WinbindConfig) { w.Timeout = 0 }), "Timeout must be positive"},
		{"zero max helpers", winbind(func(w *WinbindConfig) { w.MaxHelpers = 0 }), "MaxHelpers must be positive"},
		{"negative max helpers", winbind(func(w *WinbindConfig) { w.MaxHelpers = -1 }), "MaxHelpers must be positive"},
		{"allowed domains", winbind(func(w *WinbindConfig) { w.AllowedDomains = []string{"EXAMPLE", "OTHER"} }), ""},
		{"empty allowed domain", winbind(func(w *WinbindConfig) { w.AllowedDomains = []string{"EXAMPLE", " "} }), "is not a NetBIOS domain name"},
		{"allowed domain with separator", winbind(func(w *WinbindConfig) { w.AllowedDomains = []string{`EXAMPLE\alice`} }), "is not a NetBIOS domain name"},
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
