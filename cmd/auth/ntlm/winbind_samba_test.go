//go:build integration || e2e

package ntlm

import (
	"os"
	"testing"
)

// Helpers of the tests that run Samba's real ntlm_auth: the integration
// tests (make test-integration) and the end-to-end tests (make test-e2e).

// ntlmAuthPath returns the ntlm_auth binary to test against.
func ntlmAuthPath() string {
	if p := os.Getenv("RDPGW_TEST_NTLM_AUTH"); p != "" {
		return p
	}
	return "/usr/bin/ntlm_auth"
}

// requireNonEmptyEnv returns the value of an environment variable that
// must be set to something.
func requireNonEmptyEnv(t *testing.T, name string) string {
	t.Helper()
	v := requireEnv(t, name)
	if v == "" {
		t.Fatalf("%s must not be empty", name)
	}
	return v
}

// requireEnv returns the value of an environment variable that must be
// set, possibly to the empty string.
func requireEnv(t *testing.T, name string) string {
	t.Helper()
	v, ok := os.LookupEnv(name)
	if !ok {
		t.Fatalf("%s is not set; run the test with \"make test-integration\" or \"make test-e2e\"", name)
	}
	return v
}
