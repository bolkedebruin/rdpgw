// Command configdoc writes docs/configuration.md from the configuration
// structs, defaults and flags of rdpgw and rdpgw-auth.
//
// Run it with go generate ./... from the repository root. The test in this
// package fails when docs/configuration.md differs from the output.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// checkedMessages are log messages that the hand-written part of the page
// quotes. configdoc fails when a message is no longer in its source file.
var checkedMessages = []struct{ file, text string }{
	{rdpgwConfigFile, "Config file %s not found, using defaults and environment"},
	{rdpgwConfigFile, "No valid `server.sessionkey` specified (empty or not 32 characters). Setting to random"},
	{rdpgwConfigFile, "ntlm and kerberos authentication are not stackable"},
	{rdpgwConfigFile, "openid is configured but tokenauth disabled"},
	{rdpgwConfigFile, "openid and header authentication cannot be enabled together"},
	{rdpgwConfigFile, "basicauth=local and tls=disable are mutually exclusive"},
	{rdpgwConfigFile, `"server.authentication"`},
	{authConfigFile, "Config file %s not found, skipping config file"},
	{rdpgwMainFile, `default:"rdpgw.yaml"`},
	{authMainFile, `default:"rdpgw-auth.yaml"`},
	{authMainFile, "syscall.Umask(0117)"},
	{authMainFile, "os.RemoveAll(opts.SocketAddr)"},
	{"cmd/auth/peercred_linux.go", "l.allowedGIDs[c.Gid]"},
}

// generate returns the content of docs/configuration.md for the
// repository at root.
func generate(root string) ([]byte, error) {
	for _, m := range checkedMessages {
		src, err := os.ReadFile(filepath.Join(root, m.file))
		if err != nil {
			return nil, err
		}
		if !bytes.Contains(src, []byte(m.text)) {
			return nil, fmt.Errorf("%s no longer contains %q: update tools/configdoc", m.file, m.text)
		}
	}
	gw, err := readConfig(root, rdpgwConfigFile, "rdpgw")
	if err != nil {
		return nil, err
	}
	auth, err := readConfig(root, authConfigFile, "rdpgw-auth")
	if err != nil {
		return nil, err
	}
	gwFlags, err := readFlags(root, rdpgwMainFile)
	if err != nil {
		return nil, err
	}
	authFlags, err := readFlags(root, authMainFile)
	if err != nil {
		return nil, err
	}
	envs, err := readEnvReads(root, sourceRoot)
	if err != nil {
		return nil, err
	}
	return render(gw, auth, gwFlags, authFlags, envs)
}

// findRoot returns the nearest directory at or above dir with a go.mod file.
func findRoot(dir string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("no go.mod found")
		}
		dir = parent
	}
}

func main() {
	out := flag.String("out", "", "output file (default: standard output)")
	flag.Parse()

	root, err := findRoot(".")
	if err != nil {
		log.Fatal(err)
	}
	content, err := generate(root)
	if err != nil {
		log.Fatal(err)
	}
	gw, _ := readConfig(root, rdpgwConfigFile, "rdpgw")
	if len(gw.UnusedDefaults) > 0 {
		fmt.Fprintf(os.Stderr, "configdoc: warning: defaults without a configuration key: %s\n", strings.Join(gw.UnusedDefaults, ", "))
	}
	if *out == "" {
		os.Stdout.Write(content)
		return
	}
	if err := os.WriteFile(*out, content, 0o644); err != nil {
		log.Fatal(err)
	}
}
