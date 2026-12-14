//go:build integration

package ntlm

import (
	"bytes"
	"encoding/binary"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/m7913d/go-ntlm/ntlm"
)

// The integration test runs the winbind backend against Samba's real
// ntlm_auth, without a domain controller and without winbindd: ntlm_auth
// produces the CHALLENGE on its own, and the test checks that it is one a
// Windows client accepts. Run it with "make test-integration", which
// builds an image with ntlm_auth and a minimal smb.conf and runs the test
// once with a fully qualified and once with a short host name.
//
// Environment:
//
//	RDPGW_TEST_NTLM_AUTH     ntlm_auth binary (default /usr/bin/ntlm_auth)
//	RDPGW_TEST_NETBIOS_NAME  "netbios name" of smb.conf (required)
//	RDPGW_TEST_DNS_DOMAIN    the domain part of the host name, expected
//	                         as MsvAvDnsDomainName. Empty for a short
//	                         host name: the test then expects the
//	                         warning of the backend about the missing
//	                         name (required, may be empty)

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
	ntlmAuth := os.Getenv("RDPGW_TEST_NTLM_AUTH")
	if ntlmAuth == "" {
		ntlmAuth = "/usr/bin/ntlm_auth"
	}
	netbiosName := requireEnv(t, "RDPGW_TEST_NETBIOS_NAME")
	if netbiosName == "" {
		t.Fatal("RDPGW_TEST_NETBIOS_NAME must not be empty")
	}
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
