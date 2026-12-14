package config

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	authconfig "github.com/bolkedebruin/rdpgw/cmd/auth/config"
	"github.com/knadh/koanf/parsers/yaml"
)

// The example configurations ship with placeholder secrets. A key that is
// not 32 characters long makes Load replace it with a random key, so the
// test swaps each placeholder for a valid key and then checks that the key
// ended up in the field the example meant.
const (
	examplePlaceholder = "REPLACE-ME-openssl-rand-hex-16"
	exampleTestKey     = "0123456789abcdef0123456789abcdef"
	exampleFileEnv     = "RDPGW_EXAMPLES_TEST_FILE"
)

// rdpgwExample is an rdpgw configuration in the repository that must load
// with the real loader. The path is relative to this package.
type rdpgwExample struct {
	path           string
	authentication []string
	tokenAuth      bool
}

var rdpgwExamples = []rdpgwExample{
	{"../../../examples/rdpgw-openid.yaml", []string{"openid"}, true},
	{"../../../examples/rdpgw-kerberos.yaml", []string{"kerberos"}, false},
	{"../../../examples/rdpgw-ntlm.yaml", []string{"ntlm"}, false},
	{"../../../examples/rdpgw-local.yaml", []string{"local"}, false},
	{"../../../examples/rdpgw-header.yaml", []string{"header"}, true},
	{"../../../dev/docker/rdpgw.yaml", []string{"openid"}, true},
}

// rdpgwAuthExamples are rdpgw-auth configurations in the repository.
var rdpgwAuthExamples = []string{
	"../../../examples/rdpgw-auth-ntlm.yaml",
}

// TestExamplesListed fails when an example file is not in the lists above,
// so that a new example cannot skip this test.
func TestExamplesListed(t *testing.T) {
	files, err := filepath.Glob("../../../examples/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, e := range rdpgwExamples {
		listed[e.path] = true
	}
	for _, p := range rdpgwAuthExamples {
		listed[p] = true
	}
	for _, f := range files {
		if !listed[filepath.ToSlash(f)] {
			t.Errorf("%s is not tested: add it to rdpgwExamples or rdpgwAuthExamples", f)
		}
	}
	if len(files) == 0 {
		t.Fatal("no examples found")
	}
}

// TestExampleKeysExist checks every key of every rdpgw example against the
// Configuration struct. Load ignores unknown keys, and it reads section
// names case-sensitively ("Client", not "client") but the keys in a
// section case-insensitively.
func TestExampleKeysExist(t *testing.T) {
	for _, e := range rdpgwExamples {
		t.Run(filepath.Base(e.path), func(t *testing.T) {
			raw := readYAML(t, e.path)
			sections := koanfFields(reflect.TypeOf(Configuration{}))
			for name, value := range raw {
				field, ok := sectionField(name)
				if !ok {
					t.Errorf("unknown section %q (section names are case-sensitive)", name)
					continue
				}
				keys, ok := value.(map[string]interface{})
				if !ok {
					t.Errorf("section %q is not a map", name)
					continue
				}
				known := koanfFields(sections[strings.ToLower(field)])
				for key := range keys {
					if _, ok := known[strings.ToLower(key)]; !ok {
						t.Errorf("unknown key %s.%s", name, key)
					}
				}
			}
		})
	}
}

// TestExamplesLoad loads every rdpgw example with Load in a child process,
// because Load stops the process on an invalid configuration.
func TestExamplesLoad(t *testing.T) {
	for _, e := range rdpgwExamples {
		t.Run(filepath.Base(e.path), func(t *testing.T) {
			src, err := os.ReadFile(e.path)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "rdpgw.yaml")
			data := strings.ReplaceAll(string(src), examplePlaceholder, exampleTestKey)
			if err := os.WriteFile(file, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}

			conf := loadInChild(t, file)

			if !reflect.DeepEqual(conf.Server.Authentication, e.authentication) {
				t.Errorf("Server.Authentication = %v, want %v", conf.Server.Authentication, e.authentication)
			}
			if conf.Caps.TokenAuth != e.tokenAuth {
				t.Errorf("Caps.TokenAuth = %v, want %v", conf.Caps.TokenAuth, e.tokenAuth)
			}
			if len(conf.Server.Hosts) == 0 {
				t.Error("Server.Hosts is empty")
			}
			if conf.Server.HeaderEnabled() && len(conf.Header.TrustedProxies) == 0 {
				t.Error("header authentication without Header.TrustedProxies: rdpgw does not start")
			}
			if conf.Server.KerberosEnabled() && conf.Kerberos.Keytab == "" {
				t.Error("kerberos authentication without Kerberos.Keytab")
			}

			// Every placeholder must reach its field with the test key.
			// Otherwise the key has a wrong name or is in the wrong section.
			raw := readYAML(t, e.path)
			for section, value := range raw {
				keys, _ := value.(map[string]interface{})
				for key, v := range keys {
					if v != examplePlaceholder {
						continue
					}
					got := fieldValue(conf, section, key)
					if got != exampleTestKey {
						t.Errorf("%s.%s = %q after Load, want the test key", section, key, got)
					}
				}
			}
		})
	}
}

// TestExampleLoadChild is the child process of TestExamplesLoad. It does
// nothing in a normal test run.
func TestExampleLoadChild(t *testing.T) {
	file := os.Getenv(exampleFileEnv)
	if file == "" {
		t.Skip("only runs as the child process of TestExamplesLoad")
	}
	conf := Load(file)
	if err := json.NewEncoder(os.Stdout).Encode(conf); err != nil {
		t.Fatal(err)
	}
	os.Exit(0)
}

func TestAuthExamplesLoad(t *testing.T) {
	for _, path := range rdpgwAuthExamples {
		t.Run(filepath.Base(path), func(t *testing.T) {
			raw := readYAML(t, path)
			for name, value := range raw {
				if name != "Users" {
					t.Errorf("unknown section %q (rdpgw-auth reads only \"Users\")", name)
				}
				users, _ := value.([]interface{})
				for _, u := range users {
					m, _ := u.(map[string]interface{})
					for key := range m {
						if k := strings.ToLower(key); k != "username" && k != "password" {
							t.Errorf("unknown key Users[].%s", key)
						}
					}
				}
			}

			authconfig.Conf = authconfig.Configuration{}
			conf := authconfig.Load(path)
			if len(conf.Users) == 0 {
				t.Fatal("no users loaded")
			}
			for i, u := range conf.Users {
				if u.Username == "" || u.Password == "" {
					t.Errorf("user %d has an empty user name or password", i)
				}
			}
		})
	}
}

func loadInChild(t *testing.T, file string) Configuration {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestExampleLoadChild$")
	// Load also reads RDPGW_* variables. Do not let them change the result.
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "RDPGW_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, exampleFileEnv+"="+file)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("rdpgw does not start with this configuration: %v\n%s", err, stderr.String())
	}
	var conf Configuration
	// The child can print a line before the JSON. The JSON is the first
	// line that starts with "{".
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "{") {
			if err := json.Unmarshal([]byte(line), &conf); err != nil {
				t.Fatal(err)
			}
			return conf
		}
	}
	t.Fatalf("no configuration in child output:\n%s\n%s", out, stderr.String())
	return conf
}

func readYAML(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := yaml.Parser().Unmarshal(b)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

// sectionField returns the name of the Configuration field that Load reads
// for a top-level YAML key. Load reads "Server", "OpenId" and so on, with
// this exact case.
func sectionField(name string) (string, bool) {
	t := reflect.TypeOf(Configuration{})
	for i := 0; i < t.NumField(); i++ {
		if t.Field(i).Name == name {
			return name, true
		}
	}
	return "", false
}

// koanfFields maps the lower-case koanf tag of each field of a struct type
// to the field type.
func koanfFields(t reflect.Type) map[string]reflect.Type {
	fields := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := strings.ToLower(f.Tag.Get("koanf"))
		if tag == "" {
			tag = strings.ToLower(f.Name)
		}
		fields[tag] = f.Type
	}
	return fields
}

// fieldValue returns the string value of section.key in conf, or "" when
// it does not exist or is not a string.
func fieldValue(conf Configuration, section string, key string) string {
	s := reflect.ValueOf(conf).FieldByName(section)
	if !s.IsValid() {
		return ""
	}
	for i := 0; i < s.NumField(); i++ {
		f := s.Type().Field(i)
		if strings.EqualFold(f.Tag.Get("koanf"), key) && s.Field(i).Kind() == reflect.String {
			return s.Field(i).String()
		}
	}
	return ""
}

// TestExamplesHaveNoUsableSecrets fails when an example sets a session or
// token key to anything but the placeholder. A reader who copies an
// example must not get a key that is published in this repository.
func TestExamplesHaveNoUsableSecrets(t *testing.T) {
	secrets := map[string]bool{}
	for _, f := range secretFields() {
		secrets[f] = true
	}
	for _, e := range rdpgwExamples {
		t.Run(filepath.Base(e.path), func(t *testing.T) {
			for section, value := range readYAML(t, e.path) {
				keys, _ := value.(map[string]interface{})
				for key, v := range keys {
					name := strings.ToLower(section + "." + key)
					if secrets[name] && v != examplePlaceholder {
						t.Errorf("%s.%s = %v, want %q", section, key, v, examplePlaceholder)
					}
				}
			}
		})
	}
}

// secretFields returns the lower-case names of the fields that
// checkDefaultSecrets checks, which are all the session and token keys.
func secretFields() []string {
	return []string{
		"server.sessionkey",
		"server.sessionencryptionkey",
		"security.paatokensigningkey",
		"security.paatokenencryptionkey",
		"security.usertokensigningkey",
		"security.usertokenencryptionkey",
		"security.querytokensigningkey",
	}
}
