package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, yaml string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rdpgw.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadAnySpelling(t *testing.T) {
	// Every case of a name sets the same option, also when it differs from
	// the spelling of the default. Repeat to catch a random choice.
	p := writeConfig(t, "security:\n  verifyclientip: false\nSERVER:\n  HostSelection: any\n")
	for i := 0; i < 50; i++ {
		c, err := load(p)
		if err != nil {
			t.Fatal(err)
		}
		if c.Security.VerifyClientIp {
			t.Fatalf("run %d: security.verifyclientip is true, want false from the file", i)
		}
		if c.Server.HostSelection != "any" {
			t.Fatalf("run %d: server.hostselection is %q, want any", i, c.Server.HostSelection)
		}
	}
}

func TestLoadEnvironmentOverridesFile(t *testing.T) {
	p := writeConfig(t, "Server:\n  HostSelection: unsigned\n")
	t.Setenv("RDPGW_SERVER__HOST_SELECTION", "any")
	for i := 0; i < 50; i++ {
		c, err := load(p)
		if err != nil {
			t.Fatal(err)
		}
		if c.Server.HostSelection != "any" {
			t.Fatalf("run %d: server.hostselection is %q, want any from the environment", i, c.Server.HostSelection)
		}
	}
}

func TestLoadRefusesTwoSpellings(t *testing.T) {
	p := writeConfig(t, "Caps:\n  TokenAuth: true\ncaps:\n  tokenauth: false\n")
	_, err := load(p)
	if err == nil || !strings.Contains(err.Error(), "caps.tokenauth") {
		t.Fatalf("load accepted caps.tokenauth set twice, err = %v", err)
	}
}

func TestLoadRefusesTwoSpellingsInEnvironment(t *testing.T) {
	p := writeConfig(t, "")
	t.Setenv("RDPGW_CAPS__TOKEN_AUTH", "true")
	t.Setenv("RDPGW_CAPS__TOKENAUTH", "false")
	_, err := load(p)
	if err == nil || !strings.Contains(err.Error(), "caps.tokenauth") {
		t.Fatalf("load accepted caps.tokenauth set twice, err = %v", err)
	}
}

func TestLoadRefusesWrongType(t *testing.T) {
	p := writeConfig(t, "Caps:\n  TokenAuth: maybe\n")
	if _, err := load(p); err == nil {
		t.Fatal("load accepted caps.tokenauth: maybe")
	}
}

func TestLoadRefusesPlaceholderKey(t *testing.T) {
	for _, key := range []string{"prettypleasereplacemeinproductio", "your-32-character-encryption-key"} {
		p := writeConfig(t, "Security:\n  PAATokenSigningKey: "+key+"\n")
		if _, err := load(p); err == nil {
			t.Errorf("load accepted the placeholder key %q", key)
		}
	}
}

func TestCheckHeaderTokenAuth(t *testing.T) {
	cases := []struct {
		auth      []string
		tokenAuth bool
		wantErr   bool
	}{
		{[]string{"header"}, true, false},
		{[]string{"header"}, false, true},
		{[]string{"header", "ntlm"}, false, false},
		{[]string{"header", "local"}, false, false},
		{[]string{"header", "kerberos"}, false, false},
		{[]string{"local"}, false, false},
	}
	for _, tc := range cases {
		c := &Configuration{}
		c.Server.Authentication = tc.auth
		c.Caps.TokenAuth = tc.tokenAuth
		err := checkHeaderTokenAuth(c)
		if (err != nil) != tc.wantErr {
			t.Errorf("auth %v, tokenauth %v: err = %v, want error %v", tc.auth, tc.tokenAuth, err, tc.wantErr)
		}
	}
}

func TestLoadEnvironmentSpaces(t *testing.T) {
	p := writeConfig(t, "")
	t.Setenv("RDPGW_CLIENT__USERNAME_TEMPLATE", "{{ username }}")
	t.Setenv("RDPGW_SERVER__AUTHENTICATION", "local  ntlm")
	t.Setenv("RDPGW_SERVER__ALLOWED_DESTINATION_PORTS", "3389 3390")
	c, err := load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Client.UsernameTemplate != "{{ username }}" {
		t.Errorf("client.usernametemplate = %q", c.Client.UsernameTemplate)
	}
	if strings.Join(c.Server.Authentication, ",") != "local,ntlm" {
		t.Errorf("server.authentication = %q", c.Server.Authentication)
	}
	if len(c.Server.AllowedDestinationPorts) != 2 || c.Server.AllowedDestinationPorts[1] != 3390 {
		t.Errorf("server.alloweddestinationports = %v", c.Server.AllowedDestinationPorts)
	}
}
