package ntlm

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/bolkedebruin/rdpgw/shared/auth"
	"github.com/m7913d/go-ntlm/ntlm"
)

// fakeNtlmAuth mimics the squid-2.5-ntlmssp helper protocol of Samba's
// ntlm_auth closely enough to exercise the winbind backend without a
// domain. It answers YR with a fixed challenge, and KK with AF when the
// (UTF-16LE) user name "my_username" appears in the AUTHENTICATE message,
// NA otherwise. The name reported with AF is taken from $FAKE_AF_NAME. A
// KK payload that contains "hang" makes it stall so timeouts can be
// tested, and one that contains "slow" is answered with AF after a second.
// The code of every request is appended to $FAKE_REQUESTS_FILE.
const fakeNtlmAuth = `#!/bin/sh
echo "$@" > "$FAKE_ARGS_FILE"
if [ -n "$FAKE_STDERR" ]; then printf '%s' "$FAKE_STDERR" >&2; fi
while read -r code payload; do
  echo "$code" >> "$FAKE_REQUESTS_FILE"
  decoded=$(printf '%s' "$payload" | base64 -d 2>/dev/null | tr -d '\000')
  case "$code" in
    YR) echo "TT $FAKE_CHALLENGE" ;;
    KK)
      case "$decoded" in
        *hang*) sleep 30 ;;
        *slow*) sleep 1; printf 'AF %s\n' "$FAKE_AF_NAME" ;;
        *my_username*) printf 'AF %s\n' "$FAKE_AF_NAME" ;;
        *) echo "NA NT_STATUS_WRONG_PASSWORD" ;;
      esac ;;
    *) echo "BH unknown command" ;;
  esac
done
`

func newFakeWinbind(t *testing.T) (*WinbindBackend, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake ntlm_auth is a shell script")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "ntlm_auth")
	if err := os.WriteFile(path, []byte(fakeNtlmAuth), 0o755); err != nil {
		t.Fatal(err)
	}
	argsFile := filepath.Join(dir, "args")
	t.Setenv("FAKE_ARGS_FILE", argsFile)
	t.Setenv("FAKE_REQUESTS_FILE", filepath.Join(dir, "requests"))
	t.Setenv("FAKE_AF_NAME", `EXAMPLE\my_username`)

	// Produce a genuine CHALLENGE message so the go-ntlm client can
	// complete the handshake against the fake helper.
	server, err := ntlm.CreateServerSession(ntlm.Version2, ntlm.ConnectionOrientedMode)
	if err != nil {
		t.Fatal(err)
	}
	cm, err := server.GenerateChallengeMessage()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_CHALLENGE", base64.StdEncoding.EncodeToString(cm.Bytes()))

	b := &WinbindBackend{
		NtlmAuthPath:        path,
		RequireMembershipOf: `EXAMPLE\RDP Users`,
		Timeout:             2 * time.Second,
		AllowedDomains:      []string{"EXAMPLE"},
	}
	// The CHALLENGE of go-ntlm carries no DNS names. Keep the warning
	// about that out of the logs of the tests.
	b.challengeChecked.Store(true)
	return b, argsFile
}

func runWinbindHandshake(t *testing.T, server *NTLMAuth, username, password string) *auth.NtlmResponse {
	t.Helper()
	client := ntlm.V2ClientSession{}
	client.SetUserInfo(username, password, "EXAMPLE")

	negotiate, err := client.GenerateNegotiateMessage()
	if err != nil {
		t.Fatal(err)
	}
	res, err := server.Authenticate(&auth.NtlmRequest{Session: "S", NtlmMessage: base64.StdEncoding.EncodeToString(negotiate.Bytes())})
	if err != nil {
		t.Fatalf("negotiate failed: %s", err)
	}
	if res.Authenticated || res.NtlmMessage == "" {
		t.Fatalf("negotiate should yield a challenge only")
	}
	raw, err := base64.StdEncoding.DecodeString(res.NtlmMessage)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := ntlm.ParseChallengeMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	client.ProcessChallengeMessage(challenge)
	am, err := client.GenerateAuthenticateMessage()
	if err != nil {
		t.Fatal(err)
	}
	res, err = server.Authenticate(&auth.NtlmRequest{Session: "S", NtlmMessage: base64.StdEncoding.EncodeToString(am.Bytes())})
	if err != nil {
		t.Fatalf("authenticate failed: %s", err)
	}
	return res
}

func TestWinbindValidCredentials(t *testing.T) {
	b, argsFile := newFakeWinbind(t)
	server := NewNTLMAuthWithBackend(b)

	res := runWinbindHandshake(t, server, "my_username", "irrelevant")
	if !res.Authenticated {
		t.Fatalf("expected authentication to succeed")
	}
	if res.Username != "my_username" {
		t.Errorf("unexpected username %q", res.Username)
	}

	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	want := "--helper-protocol=squid-2.5-ntlmssp --require-membership-of=EXAMPLE\\RDP Users\n"
	if string(args) != want {
		t.Errorf("ntlm_auth invoked with %q, want %q", args, want)
	}
}

// TestWinbindAllowedDomains runs full handshakes in which winbind reports
// the authenticated user under various names.
func TestWinbindAllowedDomains(t *testing.T) {
	cases := []struct {
		name     string
		allowed  []string
		reported string
		want     string // empty: the user must be rejected
	}{
		{"listed domain", []string{"EXAMPLE"}, `EXAMPLE\my_username`, "my_username"},
		{"listed domain, other case", []string{"example"}, `EXAMPLE\my_username`, "my_username"},
		{"second listed domain", []string{"EXAMPLE", "OTHER"}, `OTHER\my_username`, "my_username"},
		// A user of a trusted domain must not pass as the user of the same
		// name in the allowed domain.
		{"trusted domain not listed", []string{"EXAMPLE"}, `OTHER\my_username`, ""},
		{"bare name", []string{"EXAMPLE"}, "my_username", "my_username"},
		{"empty list, bare name", nil, "my_username", "my_username"},
		{"empty list, prefixed name", nil, `EXAMPLE\my_username`, ""},
		// "winbind separator = +" turns OTHER\alice into OTHER+alice.
		{"changed separator", []string{"EXAMPLE"}, "OTHER+my_username", ""},
		{"nested prefix", []string{"EXAMPLE"}, `EXAMPLE\OTHER\my_username`, ""},
		{"empty domain", []string{"EXAMPLE"}, `\my_username`, ""},
		{"user principal name", []string{"EXAMPLE"}, "my_username@other.test", ""},
		// winbind has the final word on who logged on: a machine account
		// is rejected even if the AUTHENTICATE message named a user.
		{"machine account", []string{"EXAMPLE"}, `EXAMPLE\ws1$`, ""},
		{"bare machine account", []string{"EXAMPLE"}, "ws1$", ""},
		{"empty user", []string{"EXAMPLE"}, `EXAMPLE\`, ""},
		{"empty name", []string{"EXAMPLE"}, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := newFakeWinbind(t)
			b.AllowedDomains = tc.allowed
			t.Setenv("FAKE_AF_NAME", tc.reported)
			server := NewNTLMAuthWithBackend(b)

			res := runWinbindHandshake(t, server, "my_username", "irrelevant")
			if res.Authenticated != (tc.want != "") || res.Username != tc.want {
				t.Errorf("winbind reported %q with AllowedDomains %q: got authenticated=%v username=%q, want username %q",
					tc.reported, tc.allowed, res.Authenticated, res.Username, tc.want)
			}
			if _, found := server.getContext("S"); found {
				t.Errorf("the handshake must be removed after AUTHENTICATE")
			}
		})
	}
}

func TestMapUsernameInvalidCharacters(t *testing.T) {
	b := &WinbindBackend{AllowedDomains: []string{"EXAMPLE"}}
	for _, c := range invalidAccountChars {
		for _, name := range []string{"al" + string(c) + "ice", `EXAMPLE\al` + string(c) + "ice"} {
			if user, err := b.mapUsername(name); err == nil {
				t.Errorf("mapUsername(%q) = %q, want an error", name, user)
			}
		}
	}
	if user, err := b.mapUsername(`EXAMPLE\alice.smith-2`); err != nil || user != "alice.smith-2" {
		t.Errorf("mapUsername() = %q, %v; want alice.smith-2", user, err)
	}
}

func TestWinbindRejected(t *testing.T) {
	b, _ := newFakeWinbind(t)
	server := NewNTLMAuthWithBackend(b)

	res := runWinbindHandshake(t, server, "someone_else", "irrelevant")
	if res.Authenticated || res.Username != "" {
		t.Errorf("expected rejection, got authenticated=%v username=%q", res.Authenticated, res.Username)
	}
}

func TestWinbindAuthenticateWithoutNegotiate(t *testing.T) {
	b, _ := newFakeWinbind(t)
	server := NewNTLMAuthWithBackend(b)

	// A syntactically valid AUTHENTICATE header (type 3) without a prior negotiate.
	msg := append([]byte("NTLMSSP\x00"), 3, 0, 0, 0)
	_, err := server.Authenticate(&auth.NtlmRequest{Session: "S", NtlmMessage: base64.StdEncoding.EncodeToString(msg)})
	if err == nil {
		t.Errorf("expected an error when authenticate precedes negotiate")
	}
}

func TestWinbindTimeout(t *testing.T) {
	b, _ := newFakeWinbind(t)
	b.Timeout = 300 * time.Millisecond
	c := b.NewContext().(*winbindContext)
	defer c.Close()

	if _, err := c.Negotiate([]byte("NTLMSSP\x00\x01\x00\x00\x00")); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	_, ok, err := c.Authenticate(authenticateMessage(negotiateUnicode, "hang", "EXAMPLE", ntlmV2Len))
	if err == nil || ok {
		t.Fatalf("expected a timeout error, got ok=%v err=%v", ok, err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("Authenticate() took %s; timeout was not applied", elapsed)
	}

	start = time.Now()
	c.Close()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("Close() took %s; hung helper was not killed", elapsed)
	}
}

func TestWinbindBrokenHelper(t *testing.T) {
	b, _ := newFakeWinbind(t)
	c := b.NewContext().(*winbindContext)
	defer c.Close()

	if _, err := c.Negotiate([]byte("NTLMSSP\x00\x01\x00\x00\x00")); err != nil {
		t.Fatal(err)
	}
	// An unknown request code makes the fake helper reply "BH".
	resp, _, err := c.exchange("XX", nil)
	if err != nil || resp != "BH" {
		t.Fatalf("expected BH from helper, got %q err=%v", resp, err)
	}
}

func TestWinbindMissingBinary(t *testing.T) {
	b := &WinbindBackend{NtlmAuthPath: "/nonexistent/ntlm_auth", Timeout: time.Second}
	c := b.NewContext()
	defer c.Close()
	if _, err := c.Negotiate([]byte("NTLMSSP\x00\x01\x00\x00\x00")); err == nil {
		t.Errorf("expected an error when ntlm_auth cannot be started")
	}
}

func TestWinbindCloseIdempotent(t *testing.T) {
	b, _ := newFakeWinbind(t)
	c := b.NewContext()
	if _, err := c.Negotiate([]byte("NTLMSSP\x00\x01\x00\x00\x00")); err != nil {
		t.Fatal(err)
	}
	c.Close()
	c.Close()
	if _, _, err := c.Authenticate([]byte("x")); err == nil {
		t.Errorf("Authenticate after Close should fail")
	}
}

func TestWinbindNegotiateRestartsHandshake(t *testing.T) {
	b, _ := newFakeWinbind(t)
	server := NewNTLMAuthWithBackend(b)

	// Two negotiates in a row for the same session must not leak the first
	// helper and must still allow a full handshake afterwards.
	client := ntlm.V2ClientSession{}
	client.SetUserInfo("my_username", "x", "EXAMPLE")
	nm, _ := client.GenerateNegotiateMessage()
	req := &auth.NtlmRequest{Session: "S", NtlmMessage: base64.StdEncoding.EncodeToString(nm.Bytes())}
	if _, err := server.Authenticate(req); err != nil {
		t.Fatal(err)
	}
	first, _ := server.getContext("S")
	if _, err := server.Authenticate(req); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first context to be closed when the handshake restarted", func() bool {
		return first.(*winbindContext).isClosed()
	})
	res := runWinbindHandshake(t, server, "my_username", "x")
	if !res.Authenticated {
		t.Errorf("handshake after restart should succeed")
	}
}

// getContext returns the pending Context of session without removing it.
func (h *NTLMAuth) getContext(session string) (Context, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p := h.pending[session]; p != nil {
		return p.ctx, true
	}
	return nil, false
}

func (c *winbindContext) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// waitFor polls cond, because contexts evicted from the session cache are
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

func negotiateRequest(t *testing.T, session string) *auth.NtlmRequest {
	t.Helper()
	client := ntlm.V2ClientSession{}
	client.SetUserInfo("my_username", "x", "EXAMPLE")
	nm, err := client.GenerateNegotiateMessage()
	if err != nil {
		t.Fatal(err)
	}
	return &auth.NtlmRequest{Session: session, NtlmMessage: base64.StdEncoding.EncodeToString(nm.Bytes())}
}

func TestWinbindHelperLimit(t *testing.T) {
	b, _ := newFakeWinbind(t)
	b.MaxHelpers = 2
	server := NewNTLMAuthWithBackend(b)

	for _, s := range []string{"A", "B"} {
		if _, err := server.Authenticate(negotiateRequest(t, s)); err != nil {
			t.Fatalf("negotiate %s: %v", s, err)
		}
	}
	if n := b.activeHelpers(); n != 2 {
		t.Fatalf("activeHelpers() = %d, want 2", n)
	}

	// The cap is reached: the next handshake fails at once and is not
	// registered for its session.
	if _, err := server.Authenticate(negotiateRequest(t, "C")); err == nil {
		t.Fatalf("expected negotiate to fail when the helper limit is reached")
	}
	if _, found := server.getContext("C"); found {
		t.Errorf("a failed negotiate must not register a context")
	}
	if n := b.activeHelpers(); n != 2 {
		t.Errorf("activeHelpers() = %d after a rejected negotiate, want 2", n)
	}

	// Finishing a handshake gives its slot back.
	server.Close("A")
	waitFor(t, "the slot of session A to be released", func() bool { return b.activeHelpers() == 1 })
	if _, err := server.Authenticate(negotiateRequest(t, "C")); err != nil {
		t.Errorf("negotiate should succeed once a slot is free: %v", err)
	}
}

func TestWinbindCloseReleasesSlot(t *testing.T) {
	b, _ := newFakeWinbind(t)
	b.MaxHelpers = 1

	c := b.NewContext()
	if _, err := c.Negotiate([]byte("NTLMSSP\x00\x01\x00\x00\x00")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.NewContext().Negotiate([]byte("NTLMSSP\x00\x01\x00\x00\x00")); err == nil {
		t.Fatalf("expected the second helper to be refused")
	}
	c.Close()
	c.Close()
	if n := b.activeHelpers(); n != 0 {
		t.Errorf("activeHelpers() = %d after Close, want 0", n)
	}
}

func TestWinbindFailedStartReleasesSlot(t *testing.T) {
	b := &WinbindBackend{NtlmAuthPath: "/nonexistent/ntlm_auth", Timeout: time.Second, MaxHelpers: 1}
	server := NewNTLMAuthWithBackend(b)

	for i := 0; i < 3; i++ {
		if _, err := server.Authenticate(negotiateRequest(t, "S")); err == nil {
			t.Fatalf("expected an error when ntlm_auth cannot be started")
		}
		waitFor(t, "the slot of the failed start to be released", func() bool { return b.activeHelpers() == 0 })
	}
}

func TestWinbindDefaultMaxHelpers(t *testing.T) {
	b := &WinbindBackend{}
	if n := cap(b.helperSlots()); n != DefaultMaxHelpers {
		t.Errorf("limit = %d, want %d", n, DefaultMaxHelpers)
	}
}

func TestWinbindExpiredHandshakeIsClosed(t *testing.T) {
	b, _ := newFakeWinbind(t)
	server := newNTLMAuth(b, 500*time.Millisecond)

	if _, err := server.Authenticate(negotiateRequest(t, "S")); err != nil {
		t.Fatal(err)
	}
	c, found := server.getContext("S")
	if !found {
		t.Fatal("no pending handshake right after the NEGOTIATE")
	}
	// The client never sends AUTHENTICATE: the handshake is dropped when
	// its time is up, the helper is closed and the slot is given back.
	waitFor(t, "the abandoned handshake to be closed", func() bool {
		_, pending := server.getContext("S")
		return !pending && c.(*winbindContext).isClosed() && b.activeHelpers() == 0
	})
}

// The timer of a handshake that was replaced may still fire. It must not
// drop the handshake that replaced it.
func TestWinbindExpiryKeepsNewerHandshake(t *testing.T) {
	b, _ := newFakeWinbind(t)
	server := newNTLMAuth(b, time.Hour)

	if _, err := server.Authenticate(negotiateRequest(t, "S")); err != nil {
		t.Fatal(err)
	}
	server.mu.Lock()
	first := server.pending["S"]
	server.mu.Unlock()
	if _, err := server.Authenticate(negotiateRequest(t, "S")); err != nil {
		t.Fatal(err)
	}
	second, _ := server.getContext("S")

	server.expire("S", first)

	if c, found := server.getContext("S"); !found || c != second {
		t.Fatalf("the timer of the replaced handshake dropped the new one")
	}
	if second.(*winbindContext).isClosed() {
		t.Errorf("the new handshake was closed")
	}
	waitFor(t, "the replaced handshake to be closed", func() bool {
		return first.ctx.(*winbindContext).isClosed() && b.activeHelpers() == 1
	})
}

// The handshake timeout covers the wait for the AUTHENTICATE message, not
// the time the backend needs to check it.
func TestWinbindSlowAuthenticateIsNotExpired(t *testing.T) {
	b, _ := newFakeWinbind(t)
	t.Setenv("FAKE_AF_NAME", "my_username")
	server := newNTLMAuth(b, 300*time.Millisecond)

	res, err := server.Authenticate(negotiateRequest(t, "S"))
	if err != nil {
		t.Fatal(err)
	}
	if res.NtlmMessage == "" {
		t.Fatal("no challenge")
	}
	// The fake helper answers this AUTHENTICATE after one second.
	msg := authenticateMessage(negotiateUnicode, "my_username", "slow", ntlmV2Len)
	res, err = server.Authenticate(&auth.NtlmRequest{Session: "S", NtlmMessage: base64.StdEncoding.EncodeToString(msg)})
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if !res.Authenticated {
		t.Errorf("a slow AUTHENTICATE was cut off by the handshake timeout")
	}
	waitFor(t, "the helper to exit", func() bool { return b.activeHelpers() == 0 })
}

// Closing a hung helper takes a moment. The answer must not wait for it.
func TestWinbindHungHelperDoesNotDelayAnswer(t *testing.T) {
	b, _ := newFakeWinbind(t)
	b.Timeout = 300 * time.Millisecond
	server := NewNTLMAuthWithBackend(b)

	if _, err := server.Authenticate(negotiateRequest(t, "S")); err != nil {
		t.Fatal(err)
	}
	msg := authenticateMessage(negotiateUnicode, "hang", "EXAMPLE", ntlmV2Len)
	_, err := server.Authenticate(&auth.NtlmRequest{Session: "S", NtlmMessage: base64.StdEncoding.EncodeToString(msg)})
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	// Close gives the helper a second to exit before it kills it, so the
	// helper is still there when the answer did not wait for Close.
	if n := b.activeHelpers(); n != 1 {
		t.Errorf("%d helpers right after the answer, want 1: the answer waited for the helper to be closed", n)
	}
	waitFor(t, "the hung helper to be killed", func() bool { return b.activeHelpers() == 0 })
}

func TestCloseSession(t *testing.T) {
	b, _ := newFakeWinbind(t)
	server := NewNTLMAuthWithBackend(b)

	if _, err := server.Authenticate(negotiateRequest(t, "S")); err != nil {
		t.Fatal(err)
	}
	c, _ := server.getContext("S")

	server.Close("unknown")
	if _, found := server.getContext("S"); !found {
		t.Fatalf("closing another session dropped the handshake")
	}

	server.Close("S")
	server.Close("S")
	if _, found := server.getContext("S"); found {
		t.Errorf("the handshake is still pending after Close")
	}
	waitFor(t, "the helper to be closed", func() bool {
		return c.(*winbindContext).isClosed() && b.activeHelpers() == 0
	})
}

// A caller that gave up while the NEGOTIATE was answered will not pass the
// CHALLENGE on, and may already have reported the connection as closed.
func TestNegotiateAbandonedByCaller(t *testing.T) {
	b, _ := newFakeWinbind(t)
	server := NewNTLMAuthWithBackend(b)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := server.AuthenticateContext(ctx, negotiateRequest(t, "S")); err == nil {
		t.Fatal("expected an error for an abandoned NEGOTIATE")
	}
	if _, found := server.getContext("S"); found {
		t.Errorf("an abandoned NEGOTIATE left a pending handshake")
	}
	waitFor(t, "the helper to be closed", func() bool { return b.activeHelpers() == 0 })
}

func TestWinbindConcurrentNegotiateSameSession(t *testing.T) {
	b, _ := newFakeWinbind(t)
	b.MaxHelpers = 100
	server := NewNTLMAuthWithBackend(b)

	const n = 20
	reqs := make([]*auth.NtlmRequest, n)
	for i := range reqs {
		reqs[i] = negotiateRequest(t, "S")
	}
	var wg sync.WaitGroup
	for _, req := range reqs {
		wg.Add(1)
		go func(req *auth.NtlmRequest) {
			defer wg.Done()
			if _, err := server.Authenticate(req); err != nil {
				t.Errorf("negotiate: %v", err)
			}
		}(req)
	}
	wg.Wait()

	// Only the handshake left in the cache may still hold a helper.
	waitFor(t, "replaced handshakes to be closed", func() bool { return b.activeHelpers() == 1 })

	res := runWinbindHandshake(t, server, "my_username", "x")
	if !res.Authenticated {
		t.Errorf("handshake after concurrent negotiates should succeed")
	}
	waitFor(t, "all helpers to exit", func() bool { return b.activeHelpers() == 0 })
}
