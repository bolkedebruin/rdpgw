package ntlm

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"github.com/bolkedebruin/rdpgw/cmd/auth/config"
	"github.com/bolkedebruin/rdpgw/cmd/auth/database"
	"github.com/bolkedebruin/rdpgw/shared/auth"
	"github.com/m7913d/go-ntlm/ntlm"
	"log"
	"testing"
	"unicode/utf16"
)

func createTestDatabase() database.Database {
	user := config.UserConfig{}
	user.Username = "my_username"
	user.Password = "my_password"

	var users = []config.UserConfig{}
	users = append(users, user)

	config := database.NewConfig(users)

	return config
}

// newServer returns an NTLMAuth with the test database and default names.
func newServer() *NTLMAuth {
	return NewNTLMAuth(createTestDatabase())
}

// newClient returns a go-ntlm client session for the given credentials.
func newClient(user, password, domain string) *ntlm.V2ClientSession {
	client := &ntlm.V2ClientSession{}
	client.SetUserInfo(user, password, domain)
	return client
}

func TestNtlmValidCredentials(t *testing.T) {
	client := newClient("my_username", "my_password", "")

	authenticateResponse := authenticate(t, client)
	if !authenticateResponse.Authenticated {
		t.Errorf("Failed to authenticate")
		return
	}
	if authenticateResponse.Username != "my_username" {
		t.Errorf("Wrong username returned")
		return
	}
}

func TestNtlmInvalidPassword(t *testing.T) {
	client := newClient("my_username", "my_invalid_password", "")

	authenticateResponse := authenticate(t, client)
	if authenticateResponse.Authenticated {
		t.Errorf("Authenticated with wrong password")
		return
	}
	if authenticateResponse.Username != "" {
		t.Errorf("If authentication failed, no username should be returned")
		return
	}
}

func TestNtlmInvalidUsername(t *testing.T) {
	client := newClient("my_invalid_username", "my_password", "")

	authenticateResponse := authenticate(t, client)
	if authenticateResponse.Authenticated {
		t.Errorf("Authenticated with wrong password")
		return
	}
	if authenticateResponse.Username != "" {
		t.Errorf("If authentication failed, no username should be returned")
		return
	}
}

func authenticate(t *testing.T, client *ntlm.V2ClientSession) *auth.NtlmResponse {
	server := newServer()
	r, _ := runHandshake(t, server, client, nil, nil)
	return r
}

// runHandshake drives a full NEGOTIATE/CHALLENGE/AUTHENTICATE exchange against
// server. negotiateFlags, if non-nil, overrides the client's NEGOTIATE flags.
// mutate, if non-nil, may modify the AUTHENTICATE message before it is sent.
// It returns the final response and the parsed CHALLENGE message.
func runHandshake(t *testing.T, server *NTLMAuth, client *ntlm.V2ClientSession,
	negotiateFlags *ntlm.NegotiateFlags, mutate func(*ntlm.AuthenticateMessage)) (*auth.NtlmResponse, *ntlm.ChallengeMessage) {
	t.Helper()
	session := "X"
	rawChallenge, challenge := runChallenge(t, server, session, client, negotiateFlags)

	// The client mutates TargetInfo while computing its response; hand it a
	// separately parsed copy so the returned challenge stays pristine.
	clientChallenge, _ := ntlm.ParseChallengeMessage(rawChallenge)
	if err := client.ProcessChallengeMessage(clientChallenge); err != nil {
		t.Fatalf("Client could not process challenge: %s", err)
	}
	authenticate, err := client.GenerateAuthenticateMessage()
	if err != nil {
		t.Fatalf("Could not generate authenticate message: %s", err)
	}
	if mutate != nil {
		mutate(authenticate)
	}

	authenticateRequest := &auth.NtlmRequest{}
	authenticateRequest.Session = session
	authenticateRequest.NtlmMessage = base64.StdEncoding.EncodeToString(authenticate.Bytes())
	authenticateResponse, err := server.Authenticate(authenticateRequest)
	if err != nil {
		t.Fatalf("Could not parse authenticate message: %s", err)
	}
	if authenticateResponse.NtlmMessage != "" {
		t.Fatalf("Authenticate request should not generate a new NTLM message")
	}
	return authenticateResponse, challenge
}

// runChallenge sends the client's NEGOTIATE message to server and returns
// the raw and the parsed CHALLENGE. negotiateFlags, if non-nil, overrides
// the client's NEGOTIATE flags.
func runChallenge(t *testing.T, server *NTLMAuth, session string, client *ntlm.V2ClientSession,
	negotiateFlags *ntlm.NegotiateFlags) ([]byte, *ntlm.ChallengeMessage) {
	t.Helper()
	negotiate, err := client.GenerateNegotiateMessage()
	if err != nil {
		t.Fatalf("Could not generate negotiate message: %s", err)
	}
	if negotiateFlags != nil {
		negotiate.NegotiateFlags = *negotiateFlags
	}

	negotiateRequest := &auth.NtlmRequest{Session: session, NtlmMessage: base64.StdEncoding.EncodeToString(negotiate.Bytes())}
	negotiateResponse, err := server.Authenticate(negotiateRequest)
	if err != nil {
		t.Fatalf("Could not generate challenge message: %s", err)
	}
	if negotiateResponse.Authenticated {
		t.Fatalf("User should not be authenticated by after negotiate message")
	}
	if negotiateResponse.NtlmMessage == "" {
		t.Fatalf("Could not generate challenge message")
	}

	raw, err := base64.StdEncoding.DecodeString(negotiateResponse.NtlmMessage)
	if err != nil {
		t.Fatalf("Challenge should be base64 encoded: %s", err)
	}
	challenge, err := ntlm.ParseChallengeMessage(raw)
	if err != nil {
		t.Fatalf("Invalid challenge message generated: %s", err)
	}
	return raw, challenge
}

func TestInvalidBase64(t *testing.T) {
	testInvalidDataBase(t, "X", "X") // not valid base64
}

func TestInvalidData(t *testing.T) {
	testInvalidDataBase(t, "X", "XXXX") // valid base64
}

func TestInvalidDataEmptyMessage(t *testing.T) {
	testInvalidDataBase(t, "X", "")
}

func TestEmptySession(t *testing.T) {
	testInvalidDataBase(t, "", "XXXX")
}

func testInvalidDataBase(t *testing.T, session string, data string) {
	server := newServer()

	request := &auth.NtlmRequest{}
	request.Session = session
	request.NtlmMessage = data
	response, err := server.Authenticate(request)
	log.Printf("%s", err)
	if err == nil {
		t.Errorf("Invalid request should return an error")
	}
	if response.Authenticated {
		t.Errorf("User should not be authenticated using invalid data")
	}
	if response.NtlmMessage != "" {
		t.Errorf("No NTLM message should be generated for invalid data")
	}
}

// flags combines NTLM negotiate flags.
func flags(fs ...ntlm.NegotiateFlag) ntlm.NegotiateFlags {
	var result ntlm.NegotiateFlags
	for _, f := range fs {
		result = f.Set(result)
	}
	return result
}

// NEGOTIATE flags of test clients.
var (
	// go-ntlm's own client.
	flagsGoNtlmClient = flags(
		ntlm.NTLMSSP_NEGOTIATE_UNICODE,
		ntlm.NTLM_NEGOTIATE_OEM,
		ntlm.NTLMSSP_REQUEST_TARGET,
		ntlm.NTLMSSP_NEGOTIATE_SIGN,
		ntlm.NTLMSSP_NEGOTIATE_SEAL,
		ntlm.NTLMSSP_NEGOTIATE_LM_KEY,
		ntlm.NTLMSSP_NEGOTIATE_NTLM,
		ntlm.NTLMSSP_NEGOTIATE_ALWAYS_SIGN,
		ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
		ntlm.NTLMSSP_NEGOTIATE_VERSION,
		ntlm.NTLMSSP_NEGOTIATE_128,
		ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH,
		ntlm.NTLMSSP_NEGOTIATE_56,
	)
	// The same client without SEAL.
	flagsNoSeal = ntlm.NTLMSSP_NEGOTIATE_SEAL.Unset(flagsGoNtlmClient)
	// A minimal OEM-only client. VERSION is included because go-ntlm's
	// client reads the CHALLENGE version unconditionally.
	flagsOemOnly = flags(
		ntlm.NTLM_NEGOTIATE_OEM,
		ntlm.NTLMSSP_NEGOTIATE_NTLM,
		ntlm.NTLMSSP_NEGOTIATE_VERSION,
	)
)

// windowsServerFlags are the CHALLENGE flags a Windows server returns to a
// client that asks for signing and sealing.
var windowsServerFlags = flags(
	ntlm.NTLMSSP_NEGOTIATE_UNICODE,
	ntlm.NTLMSSP_REQUEST_TARGET,
	ntlm.NTLMSSP_NEGOTIATE_SIGN,
	ntlm.NTLMSSP_NEGOTIATE_SEAL,
	ntlm.NTLMSSP_NEGOTIATE_NTLM,
	ntlm.NTLMSSP_NEGOTIATE_ALWAYS_SIGN,
	ntlm.NTLMSSP_TARGET_TYPE_SERVER,
	ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
	ntlm.NTLMSSP_NEGOTIATE_TARGET_INFO,
	ntlm.NTLMSSP_NEGOTIATE_VERSION,
	ntlm.NTLMSSP_NEGOTIATE_128,
	ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH,
	ntlm.NTLMSSP_NEGOTIATE_56,
)

func utf16leDecode(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}

func avString(pairs *ntlm.AvPairs, id ntlm.AvPairType) (string, bool) {
	p := pairs.Find(id)
	if p == nil {
		return "", false
	}
	return p.UnicodeStringValue(), true
}

func TestChallengeFlags(t *testing.T) {
	cases := []struct {
		name   string
		client ntlm.NegotiateFlags
	}{
		{"go-ntlm client", flagsGoNtlmClient},
		{"no seal", flagsNoSeal},
		{"oem only", flagsOemOnly},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newServer()
			client := newClient("my_username", "my_password", "")
			flags := tc.client
			r, cm := runHandshake(t, server, client, &flags, nil)
			if !r.Authenticated {
				t.Errorf("Failed to authenticate with client flags:\n%s", tc.client)
			}

			got := cm.NegotiateFlags
			if got != challengeFlags(tc.client) {
				t.Errorf("challenge flags:\n%s\nwant:\n%s", got, challengeFlags(tc.client))
			}
			for _, f := range []ntlm.NegotiateFlag{ntlm.NTLMSSP_NEGOTIATE_DATAGRAM, ntlm.NTLMSSP_NEGOTIATE_IDENTIFY, ntlm.NTLMSSP_NEGOTIATE_LM_KEY, ntlm.NTLMSSP_TARGET_TYPE_DOMAIN} {
				if f.IsSet(got) {
					t.Errorf("challenge must not set %s (flags:\n%s)", f, got)
				}
			}
			for _, f := range []ntlm.NegotiateFlag{ntlm.NTLMSSP_NEGOTIATE_NTLM, ntlm.NTLMSSP_NEGOTIATE_TARGET_INFO, ntlm.NTLMSSP_TARGET_TYPE_SERVER} {
				if !f.IsSet(got) {
					t.Errorf("challenge must set %s (flags:\n%s)", f, got)
				}
			}
			if ntlm.NTLMSSP_NEGOTIATE_SEAL.IsSet(got) != ntlm.NTLMSSP_NEGOTIATE_SEAL.IsSet(tc.client) {
				t.Errorf("SEAL must be set only if the client requested it (flags:\n%s)", got)
			}
			unicode := ntlm.NTLMSSP_NEGOTIATE_UNICODE.IsSet(got)
			oem := ntlm.NTLM_NEGOTIATE_OEM.IsSet(got)
			if unicode == oem {
				t.Errorf("exactly one of UNICODE/OEM must be set (flags:\n%s)", got)
			}
			if unicode != ntlm.NTLMSSP_NEGOTIATE_UNICODE.IsSet(tc.client) {
				t.Errorf("UNICODE must follow the client (flags:\n%s)", got)
			}
		})
	}

	// A typical client gets the same flags a Windows server returns, and
	// SEAL only when it asks for it.
	if got := challengeFlags(flagsGoNtlmClient); got != windowsServerFlags {
		t.Errorf("challenge flags for typical client:\n%s\nwant:\n%s", got, windowsServerFlags)
	}
	want := ntlm.NTLMSSP_NEGOTIATE_SEAL.Unset(windowsServerFlags)
	if got := challengeFlags(flagsNoSeal); got != want {
		t.Errorf("challenge flags without SEAL:\n%s\nwant:\n%s", got, want)
	}
}

func TestChallengeTargetInfoDefaults(t *testing.T) {
	server := newServer()
	client := newClient("my_username", "my_password", "")
	_, cm := runHandshake(t, server, client, nil, nil)

	for _, id := range []ntlm.AvPairType{ntlm.MsvAvNbComputerName, ntlm.MsvAvNbDomainName, ntlm.MsvAvDnsComputerName, ntlm.MsvAvDnsDomainName} {
		v, ok := avString(cm.TargetInfo, id)
		if !ok || v == "" {
			t.Errorf("TargetInfo AV pair %d must be present and non-empty, got %q", id, v)
		}
	}
	if v, _ := avString(cm.TargetInfo, ntlm.MsvAvNbComputerName); len(v) > netbiosNameMaxLen {
		t.Errorf("NetBIOS computer name %q longer than 15 characters", v)
	}
	if cm.TargetInfo.Find(ntlm.MsvAvTimestamp) != nil {
		t.Errorf("TargetInfo must not contain MsvAvTimestamp")
	}
	for _, p := range cm.TargetInfo.List {
		if p.AvId != ntlm.MsvAvEOL && p.AvLen == 0 {
			t.Errorf("TargetInfo contains empty AV pair %d", p.AvId)
		}
	}
	last := cm.TargetInfo.List[len(cm.TargetInfo.List)-1]
	if last.AvId != ntlm.MsvAvEOL {
		t.Errorf("TargetInfo must end with MsvAvEOL")
	}
	if got := utf16leDecode(cm.TargetName.Payload); got != server.ServerName {
		t.Errorf("TargetName %q, want server name %q", got, server.ServerName)
	}
}

func TestSetIdentity(t *testing.T) {
	cases := []struct {
		hostname                             string
		server, domain, dnsServer, dnsDomain string
	}{
		{"gw01.example.com", "GW01", "WORKGROUP", "gw01.example.com", "example.com"},
		{"gw01.example.com.", "GW01", "WORKGROUP", "gw01.example.com", "example.com"},
		{"gateway", "GATEWAY", "WORKGROUP", "gateway", "WORKGROUP"},
		{"a-very-long-hostname-indeed.example.org", "A-VERY-LONG-HOS", "WORKGROUP", "a-very-long-hostname-indeed.example.org", "example.org"},
		{"", "RDPGW", "WORKGROUP", "rdpgw", "WORKGROUP"},
	}
	for _, tc := range cases {
		h := &NTLMAuth{}
		h.setIdentity(tc.hostname)
		if h.ServerName != tc.server || h.DomainName != tc.domain || h.DnsServerName != tc.dnsServer || h.DnsDomainName != tc.dnsDomain {
			t.Errorf("hostname %q: got %q/%q/%q/%q, want %q/%q/%q/%q", tc.hostname,
				h.ServerName, h.DomainName, h.DnsServerName, h.DnsDomainName,
				tc.server, tc.domain, tc.dnsServer, tc.dnsDomain)
		}
	}
}

// emptyLmResponse mimics Windows App on Android/iOS/macOS, which sends an
// AUTHENTICATE message with LmChallengeResponseLen == 0.
func emptyLmResponse(am *ntlm.AuthenticateMessage) {
	am.LmChallengeResponse, _ = ntlm.CreateBytePayload([]byte{})
}

func TestNtlmZeroLengthLmResponse(t *testing.T) {
	client := newClient("my_username", "my_password", "")
	r, _ := runHandshake(t, newServer(), client, nil, emptyLmResponse)
	if !r.Authenticated || r.Username != "my_username" {
		t.Errorf("Failed to authenticate with zero-length LM response")
	}

	client = newClient("my_username", "my_invalid_password", "")
	r, _ = runHandshake(t, newServer(), client, nil, emptyLmResponse)
	if r.Authenticated || r.Username != "" {
		t.Errorf("Authenticated with wrong password and zero-length LM response")
	}
}

func TestNormalizeAuthenticateMessage(t *testing.T) {
	client := newClient("my_username", "my_password", "")
	_, cm := runChallenge(t, newServer(), "N", client, nil)
	client.ProcessChallengeMessage(cm)
	nm, _ := client.GenerateNegotiateMessage()

	build := func(lmLen int) []byte {
		am, _ := client.GenerateAuthenticateMessage()
		am.LmChallengeResponse, _ = ntlm.CreateBytePayload(make([]byte, lmLen))
		return am.Bytes()
	}

	// Exactly zero: rewritten to a 24-byte zero LM response at the end.
	in := build(0)
	out := normalizeAuthenticateMessage(in)
	if len(out) != len(in)+lmV2Len {
		t.Fatalf("normalized length %d, want %d", len(out), len(in)+lmV2Len)
	}
	if binary.LittleEndian.Uint16(out[lmLenOff:]) != lmV2Len || binary.LittleEndian.Uint16(out[lmLenOff+2:]) != lmV2Len || binary.LittleEndian.Uint32(out[lmOffOff:]) != uint32(len(in)) {
		t.Errorf("LM payload header not rewritten correctly")
	}
	if !bytes.Equal(out[len(in):], make([]byte, lmV2Len)) {
		t.Errorf("appended LM response must be zero")
	}
	if binary.LittleEndian.Uint16(in[lmLenOff:]) != 0 {
		t.Errorf("input must not be modified")
	}
	am, err := ntlm.ParseAuthenticateMessage(out, 2)
	if err != nil {
		t.Fatalf("normalized message does not parse: %s", err)
	}
	if am.UserName.String() != "my_username" {
		t.Errorf("normalized message lost the user name: %q", am.UserName.String())
	}
	if _, err := ntlm.ParseAuthenticateMessage(in, 2); err == nil {
		t.Errorf("expected go-ntlm to reject the zero-length LM response; workaround may be obsolete")
	}

	// Truncated LM responses (1..23 bytes) are left alone.
	for _, n := range []int{1, lmV2Len - 1} {
		in := build(n)
		if out := normalizeAuthenticateMessage(in); !bytes.Equal(out, in) {
			t.Errorf("LM length %d must not be rewritten", n)
		}
	}
	// A normal 24-byte LM response is left alone.
	if in := build(lmV2Len); !bytes.Equal(normalizeAuthenticateMessage(in), in) {
		t.Errorf("LM length 24 must not be rewritten")
	}
	// Other message types, short messages and empty NT responses are left alone.
	if in := nm.Bytes(); !bytes.Equal(normalizeAuthenticateMessage(in), in) {
		t.Errorf("NEGOTIATE message must not be rewritten")
	}
	if in := build(0)[:authenticateMinLen-1]; !bytes.Equal(normalizeAuthenticateMessage(in), in) {
		t.Errorf("short message must not be rewritten")
	}
	noNt := build(0)
	binary.LittleEndian.PutUint16(noNt[ntLenOff:], 0)
	if !bytes.Equal(normalizeAuthenticateMessage(noNt), noNt) {
		t.Errorf("message without NT response must not be rewritten")
	}
}

// The NTLMv2 hash is computed with the domain from the client's AUTHENTICATE
// message, so a client domain that differs from the advertised WORKGROUP
// does not affect password verification.
func TestNtlmAdvertisedDomainDoesNotAffectVerification(t *testing.T) {
	for _, clientDomain := range []string{"", "CORP", "SOMETHINGELSE"} {
		client := newClient("my_username", "my_password", clientDomain)
		r, _ := runHandshake(t, newServer(), client, nil, nil)
		if !r.Authenticated {
			t.Errorf("client domain %q: failed to authenticate", clientDomain)
		}

		client = newClient("my_username", "my_invalid_password", clientDomain)
		r, _ = runHandshake(t, newServer(), client, nil, nil)
		if r.Authenticated {
			t.Errorf("client domain %q: authenticated with wrong password", clientDomain)
		}
	}
}

// A password with characters above U+00FF is verified against the NTLMv2
// key that Windows computes. go-ntlm's own client cannot prove this, since it
// shares the server's encoder, so the client's NTProofStr is replaced by one
// computed from a fixed ResponseKeyNT: NTOWFv2("User", "Pa€€word", "Domain"),
// calculated independently with golang.org/x/crypto/md4 (MS-NLMP 3.3.2).
func TestNtlmNonLatin1Password(t *testing.T) {
	const responseKeyNT = "140fc47cefd35b2de07b5efdb9cef3e6"
	db := database.NewConfig([]config.UserConfig{{Username: "User", Password: "Pa€€word"}})

	for _, tc := range []struct {
		name string
		key  string
		want bool
	}{
		{"correct key", responseKeyNT, true},
		{"wrong key", "00000000000000000000000000000000", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := NewNTLMAuth(db)
			client := newClient("User", "Pa€€word", "Domain")
			raw, cm := runChallenge(t, server, "U", client, nil)
			clientChallenge, _ := ntlm.ParseChallengeMessage(raw)
			if err := client.ProcessChallengeMessage(clientChallenge); err != nil {
				t.Fatal(err)
			}
			am, err := client.GenerateAuthenticateMessage()
			if err != nil {
				t.Fatal(err)
			}

			// NtChallengeResponse = NTProofStr (16 bytes) || blob, with
			// NTProofStr = HMAC_MD5(ResponseKeyNT, ServerChallenge || blob).
			nt := am.NtChallengeResponseFields.Payload
			key, _ := hex.DecodeString(tc.key)
			mac := hmac.New(md5.New, key)
			mac.Write(cm.ServerChallenge)
			mac.Write(nt[16:])
			copy(nt[:16], mac.Sum(nil))

			r, err := server.Authenticate(&auth.NtlmRequest{Session: "U", NtlmMessage: base64.StdEncoding.EncodeToString(am.Bytes())})
			if err != nil {
				t.Fatal(err)
			}
			if r.Authenticated != tc.want {
				t.Errorf("authenticated = %v, want %v", r.Authenticated, tc.want)
			}
		})
	}
}
