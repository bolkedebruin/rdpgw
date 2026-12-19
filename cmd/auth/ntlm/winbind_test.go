package ntlm

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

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

// activeHelpers returns the number of reserved helper slots.
func (b *WinbindBackend) activeHelpers() int {
	return len(b.helperSlots())
}

// winbindHandshake returns the handshake of an NTLMv2 client with server.
// The fake ntlm_auth accepts the user "my_username" with any password.
func winbindHandshake(server *NTLMAuth, user string) *handshake {
	return newHandshake(server, user, "irrelevant", "EXAMPLE")
}

// negotiated returns a Context of b that has answered a NEGOTIATE. It is
// closed when the test ends.
func negotiated(t *testing.T, b *WinbindBackend) *winbindContext {
	t.Helper()
	c := b.NewContext().(*winbindContext)
	t.Cleanup(c.Close)
	if _, err := c.Negotiate(minimalNegotiate); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWinbindValidCredentials(t *testing.T) {
	b, argsFile := newFakeWinbind(t)
	server := NewNTLMAuthWithBackend(b)

	res, _ := winbindHandshake(server, "my_username").run(t)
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

			res, _ := winbindHandshake(server, "my_username").run(t)
			if res.Authenticated != (tc.want != "") || res.Username != tc.want {
				t.Errorf("winbind reported %q with AllowedDomains %q: got authenticated=%v username=%q, want username %q",
					tc.reported, tc.allowed, res.Authenticated, res.Username, tc.want)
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

	res, _ := winbindHandshake(server, "someone_else").run(t)
	if res.Authenticated || res.Username != "" {
		t.Errorf("expected rejection, got authenticated=%v username=%q", res.Authenticated, res.Username)
	}
}

func TestWinbindTimeout(t *testing.T) {
	b, _ := newFakeWinbind(t)
	b.Timeout = 300 * time.Millisecond
	c := negotiated(t, b)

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
	c := negotiated(t, b)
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
	if _, err := c.Negotiate(minimalNegotiate); err == nil {
		t.Errorf("expected an error when ntlm_auth cannot be started")
	}
}

func TestWinbindCloseIdempotent(t *testing.T) {
	b, _ := newFakeWinbind(t)
	c := negotiated(t, b)
	c.Close()
	c.Close()
	if _, _, err := c.Authenticate([]byte("x")); err == nil {
		t.Errorf("Authenticate after Close should fail")
	}
}

func TestWinbindHelperLimit(t *testing.T) {
	b, _ := newFakeWinbind(t)
	b.MaxHelpers = 2

	first := negotiated(t, b)
	negotiated(t, b)
	if n := b.activeHelpers(); n != 2 {
		t.Fatalf("activeHelpers() = %d, want 2", n)
	}

	// The cap is reached: the next handshake fails at once.
	c := b.NewContext()
	defer c.Close()
	if _, err := c.Negotiate(minimalNegotiate); err == nil {
		t.Fatalf("expected negotiate to fail when the helper limit is reached")
	}
	if n := b.activeHelpers(); n != 2 {
		t.Errorf("activeHelpers() = %d after a rejected negotiate, want 2", n)
	}

	// Closing a handshake gives its slot back.
	first.Close()
	if n := b.activeHelpers(); n != 1 {
		t.Fatalf("activeHelpers() = %d after Close, want 1", n)
	}
	negotiated(t, b)
}

func TestWinbindCloseReleasesSlot(t *testing.T) {
	b, _ := newFakeWinbind(t)
	b.MaxHelpers = 1

	c := negotiated(t, b)
	if _, err := b.NewContext().Negotiate(minimalNegotiate); err == nil {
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
		if _, err := send(server, "S", minimalNegotiate); err == nil {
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

// Closing a hung helper takes a moment. The answer must not wait for it.
func TestWinbindHungHelperDoesNotDelayAnswer(t *testing.T) {
	b, _ := newFakeWinbind(t)
	b.Timeout = 300 * time.Millisecond
	server := NewNTLMAuthWithBackend(b)

	if _, err := send(server, "S", minimalNegotiate); err != nil {
		t.Fatal(err)
	}
	msg := authenticateMessage(negotiateUnicode, "hang", "EXAMPLE", ntlmV2Len)
	_, err := send(server, "S", msg)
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

// A handshake that the client does not finish is dropped when its time is
// up. ntlm_auth must then exit and give its slot back.
func TestWinbindExpiredHandshakeStopsHelper(t *testing.T) {
	b, _ := newFakeWinbind(t)
	server := newNTLMAuth(b, 500*time.Millisecond)

	if _, err := send(server, "S", minimalNegotiate); err != nil {
		t.Fatal(err)
	}
	if n := b.activeHelpers(); n != 1 {
		t.Fatalf("activeHelpers() = %d after the NEGOTIATE, want 1", n)
	}
	waitFor(t, "the helper of the abandoned handshake to exit", func() bool { return b.activeHelpers() == 0 })
}
