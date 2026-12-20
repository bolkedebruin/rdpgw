//go:build e2e

package ntlm

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bolkedebruin/rdpgw/shared/auth"
	"github.com/m7913d/go-ntlm/ntlm"
)

// The end-to-end tests run the winbind backend on a member of a Samba
// Active Directory domain: ntlm_auth asks winbindd, and winbindd asks the
// domain controller. Run them with "make test-e2e", which starts the
// domain controller and the member from testdata/e2e and runs the tests
// two times, with "winbind use default domain" set to yes and to no.
//
// They test what needs a domain: the names that winbind reports for the
// users, AllowedDomains, the group of RequireMembershipOf, and the
// answers of the domain controller for accounts that cannot sign in. The
// CHALLENGE and NTLMv1 are tested without a domain, in
// winbind_integration_test.go.
//
// The accounts are made in testdata/e2e/dc/entrypoint.sh.
//
// Environment:
//
//	RDPGW_TEST_NTLM_AUTH           ntlm_auth binary (default /usr/bin/ntlm_auth)
//	RDPGW_TEST_REALM               DNS name of the domain
//	RDPGW_TEST_DOMAIN              NetBIOS name of the domain
//	RDPGW_TEST_GROUP               the group of the users who can sign in
//	RDPGW_TEST_PASSWORD            the password of all test accounts
//	RDPGW_TEST_USE_DEFAULT_DOMAIN  "winbind use default domain" of the
//	                               member: yes or no

// e2eDomain is the test domain as the environment describes it.
type e2eDomain struct {
	realm    string
	name     string
	group    string // DOMAIN\group
	password string
	// defaultDomain says that winbind reports the users of the domain
	// without the domain name.
	defaultDomain bool
}

func e2eEnvironment(t *testing.T) e2eDomain {
	t.Helper()
	d := e2eDomain{
		realm:    requireNonEmptyEnv(t, "RDPGW_TEST_REALM"),
		name:     requireNonEmptyEnv(t, "RDPGW_TEST_DOMAIN"),
		password: requireNonEmptyEnv(t, "RDPGW_TEST_PASSWORD"),
	}
	d.group = d.name + `\` + requireNonEmptyEnv(t, "RDPGW_TEST_GROUP")
	switch v := requireNonEmptyEnv(t, "RDPGW_TEST_USE_DEFAULT_DOMAIN"); v {
	case "yes":
		d.defaultDomain = true
	case "no":
	default:
		t.Fatalf("RDPGW_TEST_USE_DEFAULT_DOMAIN is %q, want yes or no", v)
	}
	return d
}

// signIn runs one NTLMv2 handshake through b and returns the answer and
// the log of the backend.
func (d e2eDomain) signIn(t *testing.T, b *WinbindBackend, user, password, domain string) (*auth.NtlmResponse, string) {
	t.Helper()
	client, err := ntlm.CreateClientSession(ntlm.Version2, ntlm.ConnectionOrientedMode)
	if err != nil {
		t.Fatal(err)
	}
	client.SetUserInfo(user, password, domain)
	h := &handshake{server: NewNTLMAuthWithBackend(b), session: t.Name(), client: client}
	var res *auth.NtlmResponse
	logged := strings.Join(captureLog(t, func() { res, _ = h.run(t) }), "\n")
	t.Logf("log:\n%s", logged)
	waitFor(t, "ntlm_auth to exit", func() bool { return b.activeHelpers() == 0 })
	return res, logged
}

func (d e2eDomain) backend(requireMembershipOf string, allowedDomains ...string) *WinbindBackend {
	return &WinbindBackend{
		NtlmAuthPath:        ntlmAuthPath(),
		RequireMembershipOf: requireMembershipOf,
		Timeout:             10 * time.Second,
		MaxHelpers:          1,
		AllowedDomains:      allowedDomains,
	}
}

// wbinfo runs wbinfo and returns the first word of its output.
func wbinfo(t *testing.T, arg string) string {
	t.Helper()
	out, err := exec.Command(filepath.Join(filepath.Dir(ntlmAuthPath()), "wbinfo"), arg).CombinedOutput()
	if err != nil {
		t.Fatalf("wbinfo %s: %v: %s", arg, err, out)
	}
	return strings.Fields(string(out))[0]
}

// TestE2EWinbindSignIn signs in with the accounts of the domain. The
// domain controller checks the password, and winbind checks the group.
func TestE2EWinbindSignIn(t *testing.T) {
	d := e2eEnvironment(t)
	allowed := []string{d.name}
	// The domain controller gives one status for a wrong password, an
	// unknown user and a user outside the group.
	const logonFailure = "rejected by winbind: NT_STATUS_LOGON_FAILURE"

	cases := []struct {
		name     string
		user     string
		password string
		domain   string // the domain that the client sends
		wantUser string // "" means that the sign-in must be refused
		wantLog  string
	}{
		{"member of the group", "alice", d.password, d.name, "alice", ""},
		// winbind reports the name of the account in lower case,
		// whatever the client sent and whatever the directory has.
		{"capital letter in the account name", "Carol", d.password, d.name, "carol", ""},
		{"user name in upper case", "ALICE", d.password, d.name, "alice", ""},
		{"user principal name", "alice@" + strings.ToLower(d.realm), d.password, "", "alice", ""},
		{"wrong password", "alice", d.password + "x", d.name, "", logonFailure},
		{"unknown user", "nobody", d.password, d.name, "", logonFailure},
		{"not in the group", "bob", d.password, d.name, "", logonFailure},
		{"disabled account", "dave", d.password, d.name, "", "rejected by winbind: NT_STATUS_ACCOUNT_DISABLED"},
		// The account is a member of the group and its password is
		// correct, so only the backend refuses it.
		{"machine account", "WS1$", d.password, d.name, "", "rejected: machine account"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, logged := d.signIn(t, d.backend(d.group, allowed...), tc.user, tc.password, tc.domain)
			checkSignIn(t, res, tc.wantUser)
			if !strings.Contains(logged, tc.wantLog) {
				t.Errorf("log does not contain %q", tc.wantLog)
			}
		})
	}
}

// checkSignIn checks the answer to a sign-in. wantUser "" means that the
// sign-in must be refused.
func checkSignIn(t *testing.T, res *auth.NtlmResponse, wantUser string) {
	t.Helper()
	if wantUser == "" {
		if res.Authenticated || res.Username != "" {
			t.Errorf("got authenticated=%v user=%q, want a refusal", res.Authenticated, res.Username)
		}
		return
	}
	if !res.Authenticated || res.Username != wantUser {
		t.Errorf("got authenticated=%v user=%q, want user %q", res.Authenticated, res.Username, wantUser)
	}
}

// TestE2EWinbindAllowedDomains checks AllowedDomains against the names
// that winbind reports. With "winbind use default domain = yes", winbind
// reports a user of the domain without the domain name, and the backend
// accepts the user with each list. With "no", winbind reports
// DOMAIN\user, and the domain must be in the list.
func TestE2EWinbindAllowedDomains(t *testing.T) {
	d := e2eEnvironment(t)

	cases := []struct {
		name    string
		allowed []string
		listed  bool // the domain is in the list
	}{
		{"domain in the list", []string{d.name}, true},
		{"domain in lower case", []string{strings.ToLower(d.name)}, true},
		{"second in the list", []string{"OTHER", d.name}, true},
		{"empty list", nil, false},
		{"other domain", []string{"OTHER"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, logged := d.signIn(t, d.backend(d.group, tc.allowed...), "alice", d.password, d.name)
			const refused = "which is not in AllowedDomains"
			if tc.listed || d.defaultDomain {
				checkSignIn(t, res, "alice")
				if strings.Contains(logged, refused) {
					t.Errorf("log contains %q", refused)
				}
				return
			}
			checkSignIn(t, res, "")
			if want := `user "` + d.name + `\\alice" belongs to domain "` + d.name + `", ` + refused; !strings.Contains(logged, want) {
				t.Errorf("log does not contain %q", want)
			}
		})
	}
}

// TestE2EWinbindGroupSID gives the group of RequireMembershipOf as a SID.
func TestE2EWinbindGroupSID(t *testing.T) {
	d := e2eEnvironment(t)
	sid := wbinfo(t, "--name-to-sid="+d.group)
	if !strings.HasPrefix(sid, "S-1-5-21-") {
		t.Fatalf("wbinfo gave %q for the group, want a SID of the domain", sid)
	}

	res, _ := d.signIn(t, d.backend(sid, d.name), "alice", d.password, d.name)
	checkSignIn(t, res, "alice")
	res, _ = d.signIn(t, d.backend(sid, d.name), "bob", d.password, d.name)
	checkSignIn(t, res, "")
}

// TestE2ECheckRequiredGroup runs the check of RequireMembershipOf at
// startup. Here a domain controller answers, so the check also knows
// that a SID does not exist.
func TestE2ECheckRequiredGroup(t *testing.T) {
	d := e2eEnvironment(t)
	groupSID := wbinfo(t, "--name-to-sid="+d.group)
	domainSID := groupSID[:strings.LastIndex(groupSID, "-")]

	cases := []struct {
		name    string
		group   string
		wantErr bool
		wantLog string
	}{
		{"group name", d.group, false, `resolves to "` + groupSID + ` SID_DOM_GROUP (2)"`},
		{"group SID", groupSID, false, "resolves to"},
		{"user name", d.name + `\alice`, false, "is a user, not a group"},
		{"no such group", d.name + `\no-such-group`, true, ""},
		{"no such domain", `NOSUCHDOMAIN\group`, true, ""},
		{"no such SID", domainSID + "-999999", true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := d.backend(tc.group)
			var err error
			logged := strings.Join(captureLog(t, func() { err = b.CheckRequiredGroup() }), "\n")
			t.Logf("error: %v, log:\n%s", err, logged)
			if (err != nil) != tc.wantErr {
				t.Errorf("error = %v, wantErr = %v", err, tc.wantErr)
			}
			if !strings.Contains(logged, tc.wantLog) {
				t.Errorf("log does not contain %q", tc.wantLog)
			}
		})
	}
}
