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

// handshake is the NTLM handshake of one go-ntlm client with server.
type handshake struct {
	server  *NTLMAuth
	session string
	client  ntlm.ClientSession
	// negotiateFlags, if not nil, replaces the flags of the NEGOTIATE.
	negotiateFlags *ntlm.NegotiateFlags
	// mutate, if not nil, changes the AUTHENTICATE before it is sent.
	mutate func(*ntlm.AuthenticateMessage)
	// serverChallenge is the challenge of the server. run sets it before
	// it calls mutate.
	serverChallenge []byte
}

// newHandshake returns the handshake of a new NTLMv2 client with server,
// for the session "S".
func newHandshake(server *NTLMAuth, user, password, domain string) *handshake {
	client := &ntlm.V2ClientSession{}
	client.SetUserInfo(user, password, domain)
	return &handshake{server: server, session: "S", client: client}
}

// send gives one raw NTLM message of session to server.
func send(server *NTLMAuth, session string, msg []byte) (*auth.NtlmResponse, error) {
	return server.Authenticate(&auth.NtlmRequest{Session: session, NtlmMessage: base64.StdEncoding.EncodeToString(msg)})
}

// negotiate sends the NEGOTIATE of the client and returns the answer of
// server as it is.
func (h *handshake) negotiate(t *testing.T) (*auth.NtlmResponse, error) {
	t.Helper()
	negotiate, err := h.client.GenerateNegotiateMessage()
	if err != nil {
		t.Fatalf("Could not generate negotiate message: %s", err)
	}
	if h.negotiateFlags != nil {
		negotiate.NegotiateFlags = *h.negotiateFlags
	}
	return send(h.server, h.session, negotiate.Bytes())
}

// challenge sends the NEGOTIATE of the client and returns the raw and the
// parsed CHALLENGE. The handshake then waits for its AUTHENTICATE.
func (h *handshake) challenge(t *testing.T) ([]byte, *ntlm.ChallengeMessage) {
	t.Helper()
	res, err := h.negotiate(t)
	if err != nil {
		t.Fatalf("Could not generate challenge message: %s", err)
	}
	if res.Authenticated {
		t.Fatalf("User should not be authenticated by after negotiate message")
	}
	if res.NtlmMessage == "" {
		t.Fatalf("Could not generate challenge message")
	}
	raw, err := base64.StdEncoding.DecodeString(res.NtlmMessage)
	if err != nil {
		t.Fatalf("Challenge should be base64 encoded: %s", err)
	}
	challenge, err := ntlm.ParseChallengeMessage(raw)
	if err != nil {
		t.Fatalf("Invalid challenge message generated: %s", err)
	}
	return raw, challenge
}

// run drives a full NEGOTIATE/CHALLENGE/AUTHENTICATE exchange. It returns
// the final response and the parsed CHALLENGE message.
func (h *handshake) run(t *testing.T) (*auth.NtlmResponse, *ntlm.ChallengeMessage) {
	t.Helper()
	raw, challenge := h.challenge(t)

	// The client mutates TargetInfo while computing its response; hand it a
	// separately parsed copy so the returned challenge stays pristine.
	clientChallenge, _ := ntlm.ParseChallengeMessage(raw)
	if err := h.client.ProcessChallengeMessage(clientChallenge); err != nil {
		t.Fatalf("Client could not process challenge: %s", err)
	}
	authenticate, err := h.client.GenerateAuthenticateMessage()
	if err != nil {
		t.Fatalf("Could not generate authenticate message: %s", err)
	}
	h.serverChallenge = challenge.ServerChallenge
	if h.mutate != nil {
		h.mutate(authenticate)
	}

	res, err := send(h.server, h.session, authenticate.Bytes())
	if err != nil {
		t.Fatalf("Could not parse authenticate message: %s", err)
	}
	if res.NtlmMessage != "" {
		t.Fatalf("Authenticate request should not generate a new NTLM message")
	}
	return res, challenge
}

// authenticate runs the handshake of a client with the given credentials
// against a new server with the test database.
func authenticate(t *testing.T, user, password, domain string) *auth.NtlmResponse {
	t.Helper()
	res, _ := newHandshake(newServer(), user, password, domain).run(t)
	return res
}

func TestNtlmValidCredentials(t *testing.T) {
	authenticateResponse := authenticate(t, "my_username", "my_password", "")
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
	authenticateResponse := authenticate(t, "my_username", "my_invalid_password", "")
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
	authenticateResponse := authenticate(t, "my_invalid_username", "my_password", "")
	if authenticateResponse.Authenticated {
		t.Errorf("Authenticated with wrong password")
		return
	}
	if authenticateResponse.Username != "" {
		t.Errorf("If authentication failed, no username should be returned")
		return
	}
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

	response, err := server.Authenticate(&auth.NtlmRequest{Session: session, NtlmMessage: data})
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
			h := newHandshake(newServer(), "my_username", "my_password", "")
			h.negotiateFlags = &tc.client
			r, cm := h.run(t)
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
	_, cm := newHandshake(server, "my_username", "my_password", "").run(t)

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
	h := newHandshake(newServer(), "my_username", "my_password", "")
	h.mutate = emptyLmResponse
	r, _ := h.run(t)
	if !r.Authenticated || r.Username != "my_username" {
		t.Errorf("Failed to authenticate with zero-length LM response")
	}

	h = newHandshake(newServer(), "my_username", "my_invalid_password", "")
	h.mutate = emptyLmResponse
	r, _ = h.run(t)
	if r.Authenticated || r.Username != "" {
		t.Errorf("Authenticated with wrong password and zero-length LM response")
	}
}

// The NTLMv2 hash is computed with the domain from the client's AUTHENTICATE
// message, so a client domain that differs from the advertised WORKGROUP
// does not affect password verification.
func TestNtlmAdvertisedDomainDoesNotAffectVerification(t *testing.T) {
	for _, clientDomain := range []string{"", "CORP", "SOMETHINGELSE"} {
		r := authenticate(t, "my_username", "my_password", clientDomain)
		if !r.Authenticated {
			t.Errorf("client domain %q: failed to authenticate", clientDomain)
		}

		r = authenticate(t, "my_username", "my_invalid_password", clientDomain)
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
			h := newHandshake(NewNTLMAuth(db), "User", "Pa€€word", "Domain")
			// NtChallengeResponse = NTProofStr (16 bytes) || blob, with
			// NTProofStr = HMAC_MD5(ResponseKeyNT, ServerChallenge || blob).
			h.mutate = func(am *ntlm.AuthenticateMessage) {
				nt := am.NtChallengeResponseFields.Payload
				key, _ := hex.DecodeString(tc.key)
				mac := hmac.New(md5.New, key)
				mac.Write(h.serverChallenge)
				mac.Write(nt[16:])
				copy(nt[:16], mac.Sum(nil))
			}
			r, _ := h.run(t)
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
	h := newHandshake(newServer(), "my_username", "my_password", "")
	h.mutate = corruptNtProof
	r, _ := h.run(t)
	if r.Authenticated || r.Username != "" {
		t.Errorf("Authenticated with a wrong NT response and a valid LM response")
	}
}
