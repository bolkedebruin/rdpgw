package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadNtlmSection(t *testing.T) {
	f := filepath.Join(t.TempDir(), "rdpgw-auth.yaml")
	yaml := `Users:
  - Username: "alice"
    Password: "secret"
Ntlm:
  ServerName: "GATEWAY1"
  DomainName: "EXAMPLE"
  DnsServerName: "gateway1.example.com"
  DnsDomainName: "example.com"
  DnsTreeName: "example.com"
`
	if err := os.WriteFile(f, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	c := Load(f)
	if len(c.Users) != 1 || c.Users[0].Username != "alice" {
		t.Errorf("users not loaded: %+v", c.Users)
	}
	want := NtlmConfig{
		ServerName:    "GATEWAY1",
		DomainName:    "EXAMPLE",
		DnsServerName: "gateway1.example.com",
		DnsDomainName: "example.com",
		DnsTreeName:   "example.com",
	}
	if c.Ntlm != want {
		t.Errorf("ntlm config %+v, want %+v", c.Ntlm, want)
	}
}
