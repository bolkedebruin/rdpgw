package ntlm

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bolkedebruin/rdpgw/cmd/auth/config"
	"github.com/bolkedebruin/rdpgw/cmd/auth/database"
	"github.com/bolkedebruin/rdpgw/shared/auth"
	"github.com/m7913d/go-ntlm/ntlm"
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
	return NewNTLMAuthWithBackend(NewLocalBackend(createTestDatabase()))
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
	return server.Authenticate(context.Background(), &auth.NtlmRequest{Session: session, NtlmMessage: base64.StdEncoding.EncodeToString(msg)})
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

	response, err := server.Authenticate(context.Background(), &auth.NtlmRequest{Session: session, NtlmMessage: data})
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
			h := newHandshake(NewNTLMAuthWithBackend(NewLocalBackend(db)), "User", "Pa€€word", "Domain")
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

// memoryBackend is a Backend whose handshakes need no client and no
// helper. The tests use it to see what NTLMAuth does with its pending
// handshakes.
type memoryBackend struct {
	// negotiateErr, if not nil, is the answer to each NEGOTIATE.
	negotiateErr error
	// authenticateDelay is the time that Authenticate takes.
	authenticateDelay time.Duration

	mu       sync.Mutex
	contexts []*memoryContext
}

type memoryContext struct {
	b      *memoryBackend
	closed atomic.Bool
}

// The shortest messages that NTLMAuth takes for a NEGOTIATE and an
// AUTHENTICATE.
var (
	minimalNegotiate    = []byte("NTLMSSP\x00\x01\x00\x00\x00")
	minimalAuthenticate = []byte("NTLMSSP\x00\x03\x00\x00\x00")
)

func (b *memoryBackend) NewContext() Context {
	c := &memoryContext{b: b}
	b.mu.Lock()
	b.contexts = append(b.contexts, c)
	b.mu.Unlock()
	return c
}

// open returns the number of contexts that are not closed.
func (b *memoryBackend) open() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, c := range b.contexts {
		if !c.closed.Load() {
			n++
		}
	}
	return n
}

func (c *memoryContext) Negotiate([]byte) ([]byte, error) {
	if c.b.negotiateErr != nil {
		return nil, c.b.negotiateErr
	}
	return []byte("challenge"), nil
}

// Authenticate accepts the user "memory", unless the context was closed
// while it worked.
func (c *memoryContext) Authenticate([]byte) (string, bool, error) {
	time.Sleep(c.b.authenticateDelay)
	if c.closed.Load() {
		return "", false, errors.New("the context was closed during Authenticate")
	}
	return "memory", true, nil
}

func (c *memoryContext) Close() {
	c.closed.Store(true)
}

// pendingContext returns the Context of the handshake of session that
// waits for its AUTHENTICATE, without removing it.
func (h *NTLMAuth) pendingContext(session string) (*memoryContext, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p := h.pending[session]; p != nil {
		return p.ctx.(*memoryContext), true
	}
	return nil, false
}

// waitFor polls cond, because the Context of a handshake that ended is
// closed in the background.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// mustNegotiate starts the handshake of session and returns its Context.
func mustNegotiate(t *testing.T, server *NTLMAuth, session string) *memoryContext {
	t.Helper()
	res, err := send(server, session, minimalNegotiate)
	if err != nil {
		t.Fatalf("negotiate %s: %v", session, err)
	}
	if res.Authenticated || res.NtlmMessage == "" {
		t.Fatalf("negotiate %s: got %+v, want only a challenge", session, res)
	}
	c, found := server.pendingContext(session)
	if !found {
		t.Fatalf("no pending handshake for %s right after the NEGOTIATE", session)
	}
	return c
}

func TestAuthenticateWithoutNegotiate(t *testing.T) {
	server := NewNTLMAuthWithBackend(&memoryBackend{})
	if _, err := send(server, "S", minimalAuthenticate); err == nil {
		t.Errorf("expected an error when authenticate precedes negotiate")
	}
}

// The handshake is over after the AUTHENTICATE message: its Context is
// closed, and a second AUTHENTICATE finds nothing.
func TestAuthenticateEndsHandshake(t *testing.T) {
	b := &memoryBackend{}
	server := NewNTLMAuthWithBackend(b)
	c := mustNegotiate(t, server, "S")

	res, err := send(server, "S", minimalAuthenticate)
	if err != nil || !res.Authenticated || res.Username != "memory" {
		t.Fatalf("got %+v, %v; want the user memory", res, err)
	}
	if _, found := server.pendingContext("S"); found {
		t.Errorf("the handshake is still pending after AUTHENTICATE")
	}
	waitFor(t, "the context to be closed", c.closed.Load)
	if _, err := send(server, "S", minimalAuthenticate); err == nil {
		t.Errorf("a second AUTHENTICATE was accepted")
	}
}

func TestFailedNegotiateIsNotPending(t *testing.T) {
	b := &memoryBackend{negotiateErr: errors.New("no helper")}
	server := NewNTLMAuthWithBackend(b)

	if _, err := send(server, "S", minimalNegotiate); err == nil {
		t.Fatal("expected the error of the backend")
	}
	if _, found := server.pendingContext("S"); found {
		t.Errorf("a failed negotiate must not register a context")
	}
	waitFor(t, "the context to be closed", func() bool { return b.open() == 0 })
}

// Two negotiates in a row for the same session must close the first
// context and still allow a full handshake afterwards.
func TestNegotiateRestartsHandshake(t *testing.T) {
	b := &memoryBackend{}
	server := NewNTLMAuthWithBackend(b)

	first := mustNegotiate(t, server, "S")
	second := mustNegotiate(t, server, "S")
	if first == second {
		t.Fatal("the second NEGOTIATE did not start a new handshake")
	}
	waitFor(t, "first context to be closed when the handshake restarted", first.closed.Load)
	if second.closed.Load() {
		t.Errorf("the new handshake was closed")
	}
	if res, err := send(server, "S", minimalAuthenticate); err != nil || !res.Authenticated {
		t.Errorf("handshake after restart: got %+v, %v", res, err)
	}
}

// The client never sends AUTHENTICATE: the handshake is dropped when its
// time is up, and its context is closed.
func TestExpiredHandshakeIsClosed(t *testing.T) {
	b := &memoryBackend{}
	server := newNTLMAuth(b, 50*time.Millisecond)
	c := mustNegotiate(t, server, "S")

	waitFor(t, "the abandoned handshake to be closed", func() bool {
		_, pending := server.pendingContext("S")
		return !pending && c.closed.Load()
	})
	if _, err := send(server, "S", minimalAuthenticate); err == nil {
		t.Errorf("an AUTHENTICATE after the expiry was accepted")
	}
}

// The timer of a handshake that was replaced may still fire. It must not
// drop the handshake that replaced it.
func TestExpiryKeepsNewerHandshake(t *testing.T) {
	b := &memoryBackend{}
	server := newNTLMAuth(b, time.Hour)

	mustNegotiate(t, server, "S")
	server.mu.Lock()
	first := server.pending["S"]
	server.mu.Unlock()
	second := mustNegotiate(t, server, "S")

	server.expire("S", first)

	if c, found := server.pendingContext("S"); !found || c != second {
		t.Fatalf("the timer of the replaced handshake dropped the new one")
	}
	if second.closed.Load() {
		t.Errorf("the new handshake was closed")
	}
	waitFor(t, "the replaced handshake to be closed", func() bool { return b.open() == 1 })
}

// The handshake timeout covers the wait for the AUTHENTICATE message, not
// the time the backend needs to check it.
func TestSlowAuthenticateIsNotExpired(t *testing.T) {
	b := &memoryBackend{authenticateDelay: 300 * time.Millisecond}
	server := newNTLMAuth(b, 50*time.Millisecond)
	mustNegotiate(t, server, "S")

	res, err := send(server, "S", minimalAuthenticate)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if !res.Authenticated {
		t.Errorf("a slow AUTHENTICATE was cut off by the handshake timeout")
	}
	waitFor(t, "the context to be closed", func() bool { return b.open() == 0 })
}

func TestCloseSession(t *testing.T) {
	b := &memoryBackend{}
	server := NewNTLMAuthWithBackend(b)
	c := mustNegotiate(t, server, "S")

	server.Close("unknown")
	if _, found := server.pendingContext("S"); !found {
		t.Fatalf("closing another session dropped the handshake")
	}

	server.Close("S")
	server.Close("S")
	if _, found := server.pendingContext("S"); found {
		t.Errorf("the handshake is still pending after Close")
	}
	waitFor(t, "the context to be closed", c.closed.Load)
}

// A caller that gave up while the NEGOTIATE was answered will not pass the
// CHALLENGE on, and may already have reported the connection as closed.
func TestNegotiateAbandonedByCaller(t *testing.T) {
	b := &memoryBackend{}
	server := NewNTLMAuthWithBackend(b)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := &auth.NtlmRequest{Session: "S", NtlmMessage: base64.StdEncoding.EncodeToString(minimalNegotiate)}
	if _, err := server.Authenticate(ctx, req); err == nil {
		t.Fatal("expected an error for an abandoned NEGOTIATE")
	}
	if _, found := server.pendingContext("S"); found {
		t.Errorf("an abandoned NEGOTIATE left a pending handshake")
	}
	waitFor(t, "the context to be closed", func() bool { return b.open() == 0 })
}

func TestConcurrentNegotiateSameSession(t *testing.T) {
	b := &memoryBackend{}
	server := NewNTLMAuthWithBackend(b)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := send(server, "S", minimalNegotiate); err != nil {
				t.Errorf("negotiate: %v", err)
			}
		}()
	}
	wg.Wait()

	// Only the handshake that is still pending may be open.
	waitFor(t, "replaced handshakes to be closed", func() bool { return b.open() == 1 })
	if c, found := server.pendingContext("S"); !found || c.closed.Load() {
		t.Fatalf("the pending handshake is not the open one")
	}

	if res, err := send(server, "S", minimalAuthenticate); err != nil || !res.Authenticated {
		t.Errorf("handshake after concurrent negotiates: got %+v, %v", res, err)
	}
	waitFor(t, "all contexts to be closed", func() bool { return b.open() == 0 })
}
