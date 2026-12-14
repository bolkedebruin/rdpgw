//go:build integration

package ntlm

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bolkedebruin/rdpgw/shared/auth"
	"github.com/m7913d/go-ntlm/ntlm"
)

// The integration tests run the winbind backend against Samba's real
// ntlm_auth, without a domain controller. Run them with
// "make test-integration", which builds an image with ntlm_auth, a
// standalone winbindd and two local test users, and runs the tests once
// with a fully qualified and once with a short host name.
//
// ntlm_auth produces the CHALLENGE on its own; one test checks that it is
// one a Windows client accepts. For the AUTHENTICATE message, ntlm_auth
// asks winbindd, which checks it against Samba's local password database.
// What can only be tested against a real domain (the names winbind
// reports for domain users, group membership through a domain controller)
// is not covered here.
//
// Environment:
//
//	RDPGW_TEST_NTLM_AUTH       ntlm_auth binary (default /usr/bin/ntlm_auth)
//	RDPGW_TEST_NETBIOS_NAME    "netbios name" of smb.conf (required)
//	RDPGW_TEST_DNS_DOMAIN      the domain part of the host name, expected
//	                           as MsvAvDnsDomainName. Empty for a short
//	                           host name: the test then expects the
//	                           warning of the backend about the missing
//	                           name (required, may be empty)
//	RDPGW_TEST_USER            a user in Samba's local password database
//	RDPGW_TEST_PASSWORD        and the password
//	RDPGW_TEST_OTHER_USER      a second user
//	RDPGW_TEST_OTHER_PASSWORD  and the password

// testSID is passed as --require-membership-of. A SID needs no name
// lookup, so ntlm_auth accepts it without winbindd.
const testSID = "S-1-5-21-1004336348-1177238915-682003330-513"

// Flags that Samba sets in the CHALLENGE even when the client did not
// ask for them. They describe the server rather than enable anything.
var challengeExtraFlags = flags(
	ntlm.NTLMSSP_NEGOTIATE_VERSION,
	ntlm.NTLMSSP_NEGOTIATE_TARGET_INFO,
	ntlm.NTLMSSP_TARGET_TYPE_SERVER,
)

func TestIntegrationWinbindChallenge(t *testing.T) {
	ntlmAuth := ntlmAuthPath()
	netbiosName := requireNonEmptyEnv(t, "RDPGW_TEST_NETBIOS_NAME")
	dnsDomain := requireEnv(t, "RDPGW_TEST_DNS_DOMAIN")
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		flags ntlm.NegotiateFlags
	}{
		// NEGOTIATE flags as sent by current Windows clients.
		{"windows", ntlm.NegotiateFlags(0xe2898235)},
		// Only what NTLMv2 needs: the CHALLENGE must not add session
		// security the client did not ask for.
		{"minimal", flags(
			ntlm.NTLMSSP_NEGOTIATE_UNICODE,
			ntlm.NTLMSSP_REQUEST_TARGET,
			ntlm.NTLMSSP_NEGOTIATE_NTLM,
			ntlm.NTLMSSP_NEGOTIATE_ALWAYS_SIGN,
			ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
		)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &WinbindBackend{
				NtlmAuthPath:        ntlmAuth,
				RequireMembershipOf: testSID,
				Timeout:             10 * time.Second,
			}
			var logged bytes.Buffer
			log.SetOutput(&logged)
			c := b.NewContext()
			raw, err := c.Negotiate(negotiateMessage(tc.flags))
			c.Close()
			log.SetOutput(os.Stderr)
			if err != nil {
				t.Fatalf("negotiate failed: %s", err)
			}
			if n := b.activeHelpers(); n != 0 {
				t.Errorf("%d helper slots still in use after Close", n)
			}

			cm, err := ntlm.ParseChallengeMessage(raw)
			if err != nil {
				t.Fatalf("ntlm_auth returned an invalid CHALLENGE: %s", err)
			}
			t.Logf("challenge flags 0x%08x, target info:\n%s", cm.NegotiateFlags.Uint32(), cm.TargetInfo)

			checkChallengeFlags(t, tc.flags, cm.NegotiateFlags)

			if got := cm.TargetName.String(); got != netbiosName {
				t.Errorf("TargetName %q, want %q", got, netbiosName)
			}
			if cm.TargetInfo == nil {
				t.Fatal("CHALLENGE has no TargetInfo")
			}
			for _, av := range []struct {
				id   ntlm.AvPairType
				name string
				want string
			}{
				{ntlm.MsvAvNbDomainName, "MsvAvNbDomainName", netbiosName},
				{ntlm.MsvAvNbComputerName, "MsvAvNbComputerName", netbiosName},
				{ntlm.MsvAvDnsComputerName, "MsvAvDnsComputerName", hostname},
			} {
				if got := cm.TargetInfo.StringValue(av.id); got != av.want {
					t.Errorf("%s %q, want %q", av.name, got, av.want)
				}
			}

			// Windows clients need the DNS domain name; ntlm_auth takes
			// it from the host name, which must therefore be fully
			// qualified. With a short host name the backend has to warn.
			const warning = "has no MsvAvDnsDomainName"
			warned := strings.Contains(logged.String(), warning)
			if dnsDomain == "" {
				if !warned {
					t.Errorf("no warning about the missing MsvAvDnsDomainName; log:\n%s", logged.String())
				}
				return
			}
			if got := cm.TargetInfo.StringValue(ntlm.MsvAvDnsDomainName); got != dnsDomain {
				t.Errorf("MsvAvDnsDomainName %q, want %q", got, dnsDomain)
			}
			if warned {
				t.Errorf("unexpected warning: %s", logged.String())
			}
		})
	}
}

// checkChallengeFlags checks the properties of the CHALLENGE flags that
// clients rely on, rather than an exact value that may differ between
// Samba versions.
func checkChallengeFlags(t *testing.T, requested, got ntlm.NegotiateFlags) {
	t.Helper()
	for _, f := range []ntlm.NegotiateFlag{
		ntlm.NTLMSSP_NEGOTIATE_UNICODE,
		ntlm.NTLMSSP_NEGOTIATE_NTLM,
		ntlm.NTLMSSP_NEGOTIATE_TARGET_INFO,
	} {
		if !f.IsSet(got) {
			t.Errorf("CHALLENGE lacks %s", f)
		}
	}
	// Connectionless NTLM breaks the connection-oriented handshake of
	// RDP clients.
	if ntlm.NTLMSSP_NEGOTIATE_DATAGRAM.IsSet(got) {
		t.Errorf("CHALLENGE sets %s", ntlm.NTLMSSP_NEGOTIATE_DATAGRAM)
	}
	if extra := got &^ requested &^ challengeExtraFlags; extra != 0 {
		t.Errorf("CHALLENGE sets flags the client did not ask for:\n%s", extra)
	}
}

// negotiateMessage builds a NEGOTIATE message with the given flags, no
// domain and workstation name, and a Windows version structure.
func negotiateMessage(flags ntlm.NegotiateFlags) []byte {
	var m bytes.Buffer
	m.WriteString("NTLMSSP\x00")
	_ = binary.Write(&m, binary.LittleEndian, uint32(1))
	_ = binary.Write(&m, binary.LittleEndian, flags.Uint32())
	// Empty DomainName and Workstation security buffers.
	for i := 0; i < 2; i++ {
		_ = binary.Write(&m, binary.LittleEndian, struct {
			Len, MaxLen uint16
			Offset      uint32
		}{0, 0, 40})
	}
	// Windows 10.0 build 19041, NTLM revision 15.
	m.Write([]byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15})
	return m.Bytes()
}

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
		t.Fatalf("%s is not set; run the test with \"make test-integration\"", name)
	}
	return v
}

// integrationHandshake runs a whole NTLM handshake of the given protocol
// version against server.
func integrationHandshake(t *testing.T, server *NTLMAuth, version ntlm.Version, user, password, domain string) *auth.NtlmResponse {
	t.Helper()
	client, err := ntlm.CreateClientSession(version, ntlm.ConnectionOrientedMode)
	if err != nil {
		t.Fatal(err)
	}
	client.SetUserInfo(user, password, domain)

	negotiate, err := client.GenerateNegotiateMessage()
	if err != nil {
		t.Fatal(err)
	}
	res, err := server.Authenticate(&auth.NtlmRequest{Session: t.Name(), NtlmMessage: base64.StdEncoding.EncodeToString(negotiate.Bytes())})
	if err != nil {
		t.Fatalf("negotiate failed: %s", err)
	}
	raw, err := base64.StdEncoding.DecodeString(res.NtlmMessage)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := ntlm.ParseChallengeMessage(raw)
	if err != nil {
		t.Fatalf("ntlm_auth returned an invalid CHALLENGE: %s", err)
	}
	if err := client.ProcessChallengeMessage(challenge); err != nil {
		t.Fatal(err)
	}
	am, err := client.GenerateAuthenticateMessage()
	if err != nil {
		t.Fatal(err)
	}
	res, err = server.Authenticate(&auth.NtlmRequest{Session: t.Name(), NtlmMessage: base64.StdEncoding.EncodeToString(am.Bytes())})
	if err != nil {
		t.Fatalf("authenticate failed: %s", err)
	}
	return res
}

// TestIntegrationWinbindAuthenticate takes the AUTHENTICATE message
// through the real ntlm_auth and winbindd.
func TestIntegrationWinbindAuthenticate(t *testing.T) {
	netbiosName := requireNonEmptyEnv(t, "RDPGW_TEST_NETBIOS_NAME")
	user := requireNonEmptyEnv(t, "RDPGW_TEST_USER")
	password := requireNonEmptyEnv(t, "RDPGW_TEST_PASSWORD")
	otherUser := requireNonEmptyEnv(t, "RDPGW_TEST_OTHER_USER")
	otherPassword := requireNonEmptyEnv(t, "RDPGW_TEST_OTHER_PASSWORD")

	cases := []struct {
		name     string
		version  ntlm.Version
		required string // the user that RequireMembershipOf names
		user     string
		password string
		wantUser string // "" means that the logon must be refused
		wantLog  string
	}{
		{"valid", ntlm.Version2, user, user, password, user, ""},
		{"wrong password", ntlm.Version2, user, user, password + "x", "", "rejected by winbind: NT_STATUS_"},
		{"unknown user", ntlm.Version2, user, "nobody-" + user, password, "", "rejected by winbind: NT_STATUS_"},
		// --require-membership-of also takes the SID of a user. A
		// standalone Samba has no group to name, so the test requires
		// the first user and logs on as the second. The case after it
		// shows that the second user can log on when nothing but the
		// required user differs.
		{"not in the required group", ntlm.Version2, user, otherUser, otherPassword, "", "rejected by winbind: NT_STATUS_"},
		{"same user, in the required group", ntlm.Version2, otherUser, otherUser, otherPassword, otherUser, ""},
		// Samba accepts NTLMv1 here ("ntlm auth = ntlmv1-permitted" in
		// smb.conf), so it is the backend that refuses it.
		{"NTLMv1", ntlm.Version1, user, user, password, "", "rejected: NTLMv1 response"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logged bytes.Buffer
			log.SetOutput(&logged)
			defer log.SetOutput(os.Stderr)

			b := &WinbindBackend{
				NtlmAuthPath:        ntlmAuthPath(),
				RequireMembershipOf: netbiosName + `\` + tc.required,
				Timeout:             10 * time.Second,
				AllowedDomains:      []string{netbiosName},
			}
			res := integrationHandshake(t, NewNTLMAuthWithBackend(b), tc.version, tc.user, tc.password, netbiosName)
			t.Logf("log:\n%s", logged.String())

			if tc.wantUser == "" {
				if res.Authenticated || res.Username != "" {
					t.Errorf("got authenticated=%v user=%q, want a refusal", res.Authenticated, res.Username)
				}
			} else if !res.Authenticated || res.Username != tc.wantUser {
				t.Errorf("got authenticated=%v user=%q, want user %q", res.Authenticated, res.Username, tc.wantUser)
			}
			if !strings.Contains(logged.String(), tc.wantLog) {
				t.Errorf("log does not contain %q", tc.wantLog)
			}
			waitFor(t, "ntlm_auth to exit", func() bool { return b.activeHelpers() == 0 })
		})
	}
}

// TestIntegrationCheckRequiredGroup runs the check of RequireMembershipOf
// against the real wbinfo and winbindd.
func TestIntegrationCheckRequiredGroup(t *testing.T) {
	netbiosName := requireNonEmptyEnv(t, "RDPGW_TEST_NETBIOS_NAME")
	user := requireNonEmptyEnv(t, "RDPGW_TEST_USER")

	cases := []struct {
		name    string
		group   string
		wantErr bool
		wantLog string
	}{
		{"existing name", netbiosName + `\` + user, false, "is a user, not a group"},
		{"well-known group SID", "S-1-5-32-545", false, "resolves to"},
		{"no such name", netbiosName + `\no-such-group`, true, ""},
		{"no such domain", `NOSUCHDOMAIN\group`, true, ""},
		// For a SID, winbind answers the same whether the SID does not
		// exist or no domain controller can be reached. A standalone
		// server has no domain controller to settle it, so this is
		// only a warning here.
		{"no such SID", "S-1-5-21-1-2-3-9", false, "warning: cannot check RequireMembershipOf"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logged bytes.Buffer
			log.SetOutput(&logged)
			defer log.SetOutput(os.Stderr)

			b := &WinbindBackend{NtlmAuthPath: ntlmAuthPath(), RequireMembershipOf: tc.group, Timeout: 10 * time.Second}
			err := b.CheckRequiredGroup()
			t.Logf("error: %v, log:\n%s", err, logged.String())
			if (err != nil) != tc.wantErr {
				t.Errorf("error = %v, wantErr = %v", err, tc.wantErr)
			}
			if !strings.Contains(logged.String(), tc.wantLog) {
				t.Errorf("log does not contain %q", tc.wantLog)
			}
		})
	}
}
