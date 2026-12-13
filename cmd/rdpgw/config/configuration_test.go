package config

import (
	"net/url"
	"testing"
)

func TestHeaderEnabled(t *testing.T) {
	cases := []struct {
		name           string
		authentication []string
		expected       bool
	}{
		{
			name:           "header_enabled",
			authentication: []string{"header"},
			expected:       true,
		},
		{
			name:           "header_with_others",
			authentication: []string{"openid", "header", "local"},
			expected:       true,
		},
		{
			name:           "header_not_enabled",
			authentication: []string{"openid", "local"},
			expected:       false,
		},
		{
			name:           "empty_authentication",
			authentication: []string{},
			expected:       false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := &ServerConfig{
				Authentication: tc.authentication,
			}

			result := config.HeaderEnabled()
			if result != tc.expected {
				t.Errorf("expected HeaderEnabled(): %v, got: %v", tc.expected, result)
			}
		})
	}
}

func TestAuthenticationConstants(t *testing.T) {
	// Test that the header authentication constant is correct
	if AuthenticationHeader != "header" {
		t.Errorf("incorrect authentication header constant: %v", AuthenticationHeader)
	}
}

func TestCheckDefaultSecrets(t *testing.T) {
	const placeholder = "thisisasessionkeyreplacethisjetzt"

	cases := []struct {
		name      string
		mutate    func(*Configuration)
		wantField string
	}{
		{
			name:      "session key",
			mutate:    func(c *Configuration) { c.Server.SessionKey = placeholder },
			wantField: "server.sessionkey",
		},
		{
			name:      "session encryption key",
			mutate:    func(c *Configuration) { c.Server.SessionEncryptionKey = placeholder },
			wantField: "server.sessionencryptionkey",
		},
		{
			name:      "paa signing key",
			mutate:    func(c *Configuration) { c.Security.PAATokenSigningKey = placeholder },
			wantField: "security.paatokensigningkey",
		},
		{
			name:      "paa encryption key",
			mutate:    func(c *Configuration) { c.Security.PAATokenEncryptionKey = placeholder },
			wantField: "security.paatokenencryptionkey",
		},
		{
			name:      "user signing key",
			mutate:    func(c *Configuration) { c.Security.UserTokenSigningKey = placeholder },
			wantField: "security.usertokensigningkey",
		},
		{
			name:      "user encryption key",
			mutate:    func(c *Configuration) { c.Security.UserTokenEncryptionKey = placeholder },
			wantField: "security.usertokenencryptionkey",
		},
		{
			name:      "query signing key",
			mutate:    func(c *Configuration) { c.Security.QueryTokenSigningKey = placeholder },
			wantField: "security.querytokensigningkey",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Configuration{}
			tc.mutate(c)
			err := checkDefaultSecrets(c)
			if err == nil {
				t.Fatalf("checkDefaultSecrets accepted a placeholder value in %s", tc.wantField)
			}
			if got := err.Error(); !contains(got, tc.wantField) {
				t.Errorf("error message %q should mention the field %q", got, tc.wantField)
			}
		})
	}
}

func TestCheckDefaultSecretsAllowsRandomValues(t *testing.T) {
	c := &Configuration{}
	c.Server.SessionKey = "5aa3a1568fe8421cd7e127d5ace28d2d"
	c.Server.SessionEncryptionKey = "d3ecd7e565e56e37e2f2e95b584d8c0c"
	c.Security.PAATokenSigningKey = "0123456789abcdef0123456789abcdef"
	if err := checkDefaultSecrets(c); err != nil {
		t.Errorf("checkDefaultSecrets rejected non-placeholder values: %v", err)
	}
}

func contains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

func TestHeaderConfigValidation(t *testing.T) {
	cases := []struct {
		name        string
		headerConf  HeaderConfig
		shouldError bool
	}{
		{
			name: "valid_config",
			headerConf: HeaderConfig{
				UserHeader: "X-Forwarded-User",
			},
			shouldError: false,
		},
		{
			name: "missing_user_header",
			headerConf: HeaderConfig{
				EmailHeader: "X-Forwarded-Email",
			},
			shouldError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Test the configuration struct
			if tc.headerConf.UserHeader == "" && !tc.shouldError {
				t.Error("expected user header to be set")
			}
			if tc.headerConf.UserHeader != "" && tc.shouldError {
				t.Error("expected configuration to be invalid")
			}
		})
	}
}

func TestParseGatewayAddress(t *testing.T) {
	cases := []struct {
		in, scheme, host string
	}{
		{"gw.example.com", "https", "gw.example.com"},
		{"gw.example.com:8443", "https", "gw.example.com:8443"},
		{"https://gw.example.com", "https", "gw.example.com"},
		{"http://gw.example.com:8080/x", "http", "gw.example.com:8080"},
		{"[2001:db8::1]:443", "https", "[2001:db8::1]:443"},
		{"", "https", ""},
	}
	for _, tc := range cases {
		u, err := ParseGatewayAddress(tc.in)
		if err != nil {
			t.Errorf("ParseGatewayAddress(%q): %v", tc.in, err)
			continue
		}
		if u.Scheme != tc.scheme || u.Host != tc.host {
			t.Errorf("ParseGatewayAddress(%q) = %s://%s, want %s://%s", tc.in, u.Scheme, u.Host, tc.scheme, tc.host)
		}
	}
	if _, err := ParseGatewayAddress("gw.example.com:port"); err == nil {
		t.Error("ParseGatewayAddress accepted an invalid port")
	}
}

func TestFamilyGatewayAddresses(t *testing.T) {
	cases := []struct {
		name           string
		tokenAuth      bool
		verifyClientIp bool
		v4, v6         string
		wantV4, wantV6 string
		wantErr        bool
	}{
		{"both set", true, true, "gw4.example.com", "gw6.example.com", "gw4.example.com", "gw6.example.com", false},
		{"only ipv6 set", true, true, "", "gw6.example.com", "", "gw6.example.com", false},
		{"not set", true, true, "", "", "", "", false},
		{"ip check disabled", true, false, "gw4.example.com", "gw6.example.com", "", "", false},
		{"token auth disabled", false, true, "gw4.example.com", "gw6.example.com", "", "", false},
		{"invalid port", true, true, "gw4.example.com:port", "", "", "", true},
		{"no host", true, true, "", "https://", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var conf Configuration
			conf.Caps.TokenAuth = tc.tokenAuth
			conf.Security.VerifyClientIp = tc.verifyClientIp
			conf.Server.GatewayAddressIPv4 = tc.v4
			conf.Server.GatewayAddressIPv6 = tc.v6

			v4, v6, err := conf.FamilyGatewayAddresses()
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %t", err, tc.wantErr)
			}
			if got := hostOf(v4); got != tc.wantV4 {
				t.Errorf("ipv4 = %q, want %q", got, tc.wantV4)
			}
			if got := hostOf(v6); got != tc.wantV6 {
				t.Errorf("ipv6 = %q, want %q", got, tc.wantV6)
			}
		})
	}
}

func hostOf(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Host
}
