package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/config"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := findRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// TestConfigurationDocUpToDate fails when docs/configuration.md differs
// from the output of configdoc. Run go generate ./... to fix it.
func TestConfigurationDocUpToDate(t *testing.T) {
	root := repoRoot(t)
	want, err := generate(root)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, "docs", "configuration.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("docs/configuration.md is out of date. Run: go generate ./...")
	}
}

func TestEnvWords(t *testing.T) {
	for in, want := range map[string]string{
		"HostSelection":      "HOST_SELECTION",
		"PAATokenSigningKey": "PAA_TOKEN_SIGNING_KEY",
		"GatewayAddressIPv4": "GATEWAY_ADDRESS_IPV4",
		"Krb5Conf":           "KRB5_CONF",
		"OpenId":             "OPEN_ID",
		"Tls":                "TLS",
		"VerifyClientIp":     "VERIFY_CLIENT_IP",
		"UserIdHeader":       "USER_ID_HEADER",
	} {
		if got := envWords(in); got != want {
			t.Errorf("envWords(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAnchor(t *testing.T) {
	for in, want := range map[string]string{
		"Server.HostSelection": "serverhostselection",
		"Users[].Username":     "usersusername",
		"OpenId.ProviderUrl":   "openidproviderurl",
	} {
		if got := anchor(in); got != want {
			t.Errorf("anchor(%q) = %q, want %q", in, got, want)
		}
	}
}

// loadWithEnv runs config.Load with no config file and the given
// environment variables.
func loadWithEnv(t *testing.T, env map[string]string) config.Configuration {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
	}
	defer func() {
		for k := range env {
			os.Unsetenv(k)
		}
	}()
	config.Conf = config.Configuration{}
	return config.Load(filepath.Join(t.TempDir(), "missing.yaml"))
}

// fieldByPath returns the field of c for a key such as Server.HostSelection.
func fieldByPath(c *config.Configuration, sectionField, field string) reflect.Value {
	return reflect.ValueOf(c).Elem().FieldByName(sectionField).FieldByName(field)
}

// testValue returns an environment value and the value that Load must
// decode for a key. String values have 32 characters, so that Load keeps
// the secret keys. Booleans get the opposite of the default.
func testValue(k key, i int) (string, interface{}) {
	switch k.GoType {
	case "string":
		v := fmt.Sprintf("v%031d", i)
		return v, v
	case "int":
		// Load rejects a client ip prefix outside the valid range.
		switch k.Field {
		case "ClientIpPrefixV4":
			return "24", 24
		case "ClientIpPrefixV6":
			return "64", 64
		}
		return strconv.Itoa(1000 + i), 1000 + i
	case "bool":
		if k.HasDef && k.Default == "true" {
			return "false", false
		}
		return "true", true
	case "[]string":
		return "a b", []string{"a", "b"}
	case "[]int":
		return "3389 3390", []int{3389, 3390}
	}
	panic(k.GoType)
}

// TestEnvironmentVariables checks that the environment variable on the
// page sets its key: config.Load must decode the value into the field.
func TestEnvironmentVariables(t *testing.T) {
	gw, err := readConfig(repoRoot(t), rdpgwConfigFile, "rdpgw")
	if err != nil {
		t.Fatal(err)
	}
	if gw.EnvPrefix != "RDPGW_" {
		t.Fatalf("env prefix %q", gw.EnvPrefix)
	}
	n := 0
	for _, s := range gw.Sections {
		for i, k := range s.Keys {
			n++
			// The variable must make exactly the spelling of the default
			// key. Otherwise Load uses the variable or the default at random.
			if k.HasDef {
				got := config.ToCamel(strings.Replace(strings.ToLower(strings.TrimPrefix(k.Env, "RDPGW_")), "__", ".", -1))
				if got != k.Path {
					t.Errorf("%s maps to %s, the default uses %s", k.Env, got, k.Path)
				}
			}
			envVal, want := testValue(k, i)
			// Load stops for some values. These settings keep it running.
			env := map[string]string{"RDPGW_SERVER__AUTHENTICATION": "none"}
			if k.Path == "Server.Authentication" {
				envVal, want = "local ntlm", []string{"local", "ntlm"}
			}
			env[k.Env] = envVal
			// Repeat: a wrong spelling gives a random result.
			for r := 0; r < 5; r++ {
				c := loadWithEnv(t, env)
				got := fieldByPath(&c, s.Field, k.Field).Interface()
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s=%q: %s = %#v, want %#v", k.Env, envVal, k.Path, got, want)
					break
				}
			}
		}
	}
	if n < 50 {
		t.Fatalf("only %d keys found", n)
	}
}

// TestEnvironmentFacts checks statements of the page about environment
// variables.
func TestEnvironmentFacts(t *testing.T) {
	// One item makes a list with one entry.
	c := loadWithEnv(t, map[string]string{"RDPGW_SERVER__AUTHENTICATION": "local"})
	if !reflect.DeepEqual(c.Server.Authentication, []string{"local"}) {
		t.Errorf("single item: %#v", c.Server.Authentication)
	}
	// Commas do not split.
	c = loadWithEnv(t, map[string]string{"RDPGW_SERVER__AUTHENTICATION": "local,ntlm"})
	if !reflect.DeepEqual(c.Server.Authentication, []string{"local,ntlm"}) {
		t.Errorf("comma: %#v", c.Server.Authentication)
	}
	// A string value with a space makes rdpgw stop at start. config.Load
	// exits, so that case is tested in the config package.
	// Case and underscores in names are not important.
	c = loadWithEnv(t, map[string]string{
		"RDPGW_SERVER__AUTHENTICATION": "none",
		"RDPGW_OPENID__CLIENT_ID":      "x",
	})
	if c.OpenId.ClientId != "x" {
		t.Errorf("RDPGW_OPENID__CLIENT_ID did not set OpenId.ClientId: %q", c.OpenId.ClientId)
	}
}

func loadYAML(t *testing.T, yaml string, env map[string]string) config.Configuration {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rdpgw.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	defer func() {
		for k := range env {
			os.Unsetenv(k)
		}
	}()
	config.Conf = config.Configuration{}
	return config.Load(p)
}

// TestYAMLSpelling checks the statements of the page about the spelling
// of keys in the YAML file and about the environment.
func TestYAMLSpelling(t *testing.T) {
	const auth = "Server:\n  Authentication: none\n"
	for i := 0; i < 10; i++ {
		// Every spelling replaces the default.
		if c := loadYAML(t, auth+"  HostSelection: any\n", nil); c.Server.HostSelection != "any" {
			t.Fatalf("HostSelection: got %q", c.Server.HostSelection)
		}
		if c := loadYAML(t, auth+"  hostselection: any\n", nil); c.Server.HostSelection != "any" {
			t.Fatalf("hostselection: got %q", c.Server.HostSelection)
		}
		if c := loadYAML(t, "SERVER:\n  authentication: none\n  hostSelection: any\n", nil); c.Server.HostSelection != "any" {
			t.Fatalf("lower-case section: got %q", c.Server.HostSelection)
		}
		// The environment replaces a file value.
		if c := loadYAML(t, auth+"  HostSelection: unsigned\n", map[string]string{"RDPGW_SERVER__HOST_SELECTION": "any"}); c.Server.HostSelection != "any" {
			t.Fatalf("env over HostSelection: got %q", c.Server.HostSelection)
		}
	}
}

// TestNestedStruct checks that the fields of a struct in a section become
// keys with a longer path, and that a default can be a string constant.
func TestNestedStruct(t *testing.T) {
	const src = `package config

const modeFile = "file"

type Configuration struct {
	// Auth has the settings for authentication.
	Auth AuthConfig ` + "`koanf:\"auth\"`" + `
}

type AuthConfig struct {
	// Mode selects the mode.
	Mode string ` + "`koanf:\"mode\"`" + `
	// Helper has the settings of the helper.
	Helper HelperConfig ` + "`koanf:\"helper\"`" + `
}

type HelperConfig struct {
	// Path is the path of the helper.
	Path string ` + "`koanf:\"path\"`" + `
	// Timeout is the time in seconds.
	Timeout int ` + "`koanf:\"timeout\"`" + `
}

func load() {
	k.Load(confmap.Provider(map[string]interface{}{
		"Auth.Mode":           modeFile,
		"Auth.Helper.Path":    "/usr/bin/helper",
		"Auth.Helper.Timeout": 4,
	}, "."), nil)
	k.UnmarshalWithConf("Auth", &c.Auth, tag)
}
`
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "configuration.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := readConfig(root, "configuration.go", "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Sections) != 1 {
		t.Fatalf("got %d sections, want 1", len(p.Sections))
	}
	type want struct{ path, def string }
	wants := []want{
		{"Auth.Mode", `"file"`},
		{"Auth.Helper.Path", `"/usr/bin/helper"`},
		{"Auth.Helper.Timeout", "4"},
	}
	keys := p.Sections[0].Keys
	if len(keys) != len(wants) {
		t.Fatalf("got %d keys, want %d: %+v", len(keys), len(wants), keys)
	}
	for i, w := range wants {
		if keys[i].Path != w.path || !keys[i].HasDef || keys[i].Default != w.def {
			t.Errorf("key %d: got path %q, default %q (%v), want %q, %q", i, keys[i].Path, keys[i].Default, keys[i].HasDef, w.path, w.def)
		}
	}
	if len(p.UnusedDefaults) != 0 {
		t.Errorf("unused defaults: %v", p.UnusedDefaults)
	}
	if got := anchor("Auth.Helper.Path"); got != "authhelperpath" {
		t.Errorf("anchor = %q", got)
	}
}
