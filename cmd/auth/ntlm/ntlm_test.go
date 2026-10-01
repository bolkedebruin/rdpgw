package ntlm

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"github.com/bolkedebruin/rdpgw/cmd/auth/config"
	"github.com/bolkedebruin/rdpgw/cmd/auth/database"
	"github.com/bolkedebruin/rdpgw/shared/auth"
	"github.com/m7913d/go-ntlm/ntlm"
	"log"
	"testing"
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

// TestChallengeFlags checks the CHALLENGE rdpgw-auth sends. go-ntlm computes
// the flags from the client's NEGOTIATE flags; this guards that rdpgw-auth
// uses a go-ntlm that does.
func TestChallengeFlags(t *testing.T) {
	cases := []struct {
		name   string
		client ntlm.NegotiateFlags
		want   ntlm.NegotiateFlags
	}{
		{"go-ntlm client", flagsGoNtlmClient, windowsServerFlags},
		{"no seal", flagsNoSeal, ntlm.NTLMSSP_NEGOTIATE_SEAL.Unset(windowsServerFlags)},
		// This only checks the flags. go-ntlm's client always sends Unicode
		// names, and go-ntlm's server always reads them as Unicode, so a
		// real OEM-only client cannot log in.
		{"oem only", flagsOemOnly, flags(
			ntlm.NTLM_NEGOTIATE_OEM,
			ntlm.NTLMSSP_NEGOTIATE_NTLM,
			ntlm.NTLMSSP_NEGOTIATE_VERSION,
			ntlm.NTLMSSP_NEGOTIATE_TARGET_INFO,
			ntlm.NTLMSSP_TARGET_TYPE_SERVER,
		)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := newClient("my_username", "my_password", "")
			clientFlags := tc.client
			r, cm := runHandshake(t, newServer(), client, &clientFlags, nil)
			if !r.Authenticated {
				t.Errorf("Failed to authenticate with client flags:\n%s", tc.client)
			}
			if cm.NegotiateFlags != tc.want {
				t.Errorf("challenge flags:\n%s\nwant:\n%s", cm.NegotiateFlags, tc.want)
			}
		})
	}
}

func TestChallengeTargetInfoDefaults(t *testing.T) {
	backend := NewLocalBackend(createTestDatabase())
	server := NewNTLMAuthWithBackend(backend)
	client := newClient("my_username", "my_password", "")
	_, cm := runHandshake(t, server, client, nil, nil)

	for _, id := range []ntlm.AvPairType{ntlm.MsvAvNbComputerName, ntlm.MsvAvNbDomainName, ntlm.MsvAvDnsComputerName, ntlm.MsvAvDnsDomainName} {
		if v := cm.TargetInfo.StringValue(id); v == "" {
			t.Errorf("TargetInfo AV pair %d must be present and non-empty", id)
		}
	}
	if v := cm.TargetInfo.StringValue(ntlm.MsvAvNbComputerName); len(v) > netbiosNameMaxLen {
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
	if got := cm.TargetName.String(); got != backend.ServerName {
		t.Errorf("TargetName %q, want server name %q", got, backend.ServerName)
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
		h := &LocalBackend{}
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

// rdpgw-auth requires the NT response to match. A valid LMv2 response alone,
// which go-ntlm accepts by default, must not authenticate.
func TestNtlmRequiresNtResponse(t *testing.T) {
	corruptNtProof := func(am *ntlm.AuthenticateMessage) {
		nt := append([]byte(nil), am.NtChallengeResponseFields.Payload...)
		nt[0] ^= 0xff // first byte of NTProofStr
		am.NtChallengeResponseFields, _ = ntlm.CreateBytePayload(nt)
	}
	client := newClient("my_username", "my_password", "")
	r, _ := runHandshake(t, newServer(), client, nil, corruptNtProof)
	if r.Authenticated || r.Username != "" {
		t.Errorf("Authenticated with a wrong NT response and a valid LM response")
	}
}
