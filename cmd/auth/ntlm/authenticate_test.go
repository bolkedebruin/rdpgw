package ntlm

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/m7913d/go-ntlm/ntlm"
)

// NEGOTIATE flags for the encoding of the names.
const (
	negotiateUnicode = uint32(ntlm.NTLMSSP_NEGOTIATE_UNICODE)
	negotiateOEM     = uint32(ntlm.NTLM_NEGOTIATE_OEM)
)

// ntlmV2Len is the size of an NT response that passes for NTLMv2 in the
// tests: anything longer than the 24 bytes of NTLMv1.
const ntlmV2Len = 64

// authenticateMessage builds an AUTHENTICATE message with the given user
// and domain names, encoded as flags says, and an NT response of ntLength
// bytes. The other fields are empty.
func authenticateMessage(flags uint32, user, domain string, ntLength int) []byte {
	encode := func(s string) []byte {
		if flags&negotiateUnicode == 0 {
			return []byte(s)
		}
		var b []byte
		for _, u := range utf16.Encode([]rune(s)) {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
		return b
	}
	msg := make([]byte, authenticateHeaderLen)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], messageTypeAuthenticate)
	binary.LittleEndian.PutUint32(msg[authFlagsField:], flags)
	put := func(field int, payload []byte) {
		binary.LittleEndian.PutUint16(msg[field:], uint16(len(payload)))
		binary.LittleEndian.PutUint16(msg[field+2:], uint16(len(payload)))
		binary.LittleEndian.PutUint32(msg[field+4:], uint32(len(msg)))
		msg = append(msg, payload...)
	}
	put(authDomainField, encode(domain))
	put(authUserField, encode(user))
	put(authNtResponseField, bytes.Repeat([]byte{0xab}, ntLength))
	return msg
}

func TestParseAuthenticateFields(t *testing.T) {
	cases := []struct {
		name  string
		flags uint32
		user  string
	}{
		{"unicode", negotiateUnicode, "my_username"},
		{"unicode, non-ASCII", negotiateUnicode, "jürgen"},
		{"OEM", negotiateOEM, "my_username"},
		{"OEM, machine account", negotiateOEM, "ws1$"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := parseAuthenticateFields(authenticateMessage(tc.flags, tc.user, "EXAMPLE", ntlmV2Len))
			if err != nil {
				t.Fatal(err)
			}
			want := authenticateFields{user: tc.user, domain: "EXAMPLE", ntLength: ntlmV2Len}
			if f != want {
				t.Errorf("got %+v, want %+v", f, want)
			}
		})
	}
}

func TestParseAuthenticateFieldsMalformed(t *testing.T) {
	valid := func() []byte { return authenticateMessage(negotiateUnicode, "my_username", "EXAMPLE", ntlmV2Len) }
	setField := func(field int, length uint16, offset uint32) []byte {
		msg := valid()
		binary.LittleEndian.PutUint16(msg[field:], length)
		binary.LittleEndian.PutUint32(msg[field+4:], offset)
		return msg
	}
	cases := []struct {
		name string
		msg  []byte
	}{
		{"empty", nil},
		{"header only up to the message type", valid()[:12]},
		{"truncated header", valid()[:authenticateHeaderLen-1]},
		{"truncated payload", valid()[:len(valid())-1]},
		{"wrong signature", append([]byte("NTLMSSQ\x00"), valid()[8:]...)},
		{"negotiate message type", func() []byte {
			msg := valid()
			binary.LittleEndian.PutUint32(msg[8:], messageTypeNegotiate)
			return msg
		}()},
		{"user name beyond the end", setField(authUserField, 2, uint32(len(valid())))},
		{"domain name beyond the end", setField(authDomainField, 0xffff, authenticateHeaderLen)},
		{"NT response beyond the end", setField(authNtResponseField, 24, 0x7fffffff)},
		// The end of the field is 1 when computed in 32 bits.
		{"offset wrapping around", setField(authUserField, 2, 0xffffffff)},
		{"odd UTF-16 length", setField(authUserField, 3, authenticateHeaderLen)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if f, err := parseAuthenticateFields(tc.msg); err == nil {
				t.Errorf("expected an error, got %+v", f)
			}
		})
	}
}

// go-ntlm does not check the offset of an empty field. Such a message is
// read, and then refused for what it lacks.
func TestParseAuthenticateFieldsEmptyFieldOffset(t *testing.T) {
	msg := authenticateMessage(negotiateUnicode, "my_username", "EXAMPLE", ntlmV2Len)
	binary.LittleEndian.PutUint16(msg[authUserField:], 0)
	binary.LittleEndian.PutUint32(msg[authUserField+4:], 0xffffffff)
	f, err := parseAuthenticateFields(msg)
	if err != nil {
		t.Fatal(err)
	}
	if f.user != "" || f.rejectReason() != "anonymous logon" {
		t.Errorf("got user %q and reason %q, want an anonymous logon", f.user, f.rejectReason())
	}
}

// helperRequests returns the codes of the requests the fake ntlm_auth has
// received so far.
func helperRequests(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(os.Getenv("FAKE_REQUESTS_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(b))
}

func TestWinbindRejectsBeforeRelay(t *testing.T) {
	cases := []struct {
		name     string
		flags    uint32
		user     string
		ntLength int
	}{
		{"anonymous", negotiateUnicode, "", 0},
		{"empty user name", negotiateUnicode, "", ntlmV2Len},
		{"empty NT response", negotiateUnicode, "my_username", 0},
		{"NTLMv1", negotiateUnicode, "my_username", 24},
		{"NTLMv1, OEM", negotiateOEM, "my_username", 24},
		{"NT response shorter than NTLMv1", negotiateUnicode, "my_username", 23},
		{"machine account", negotiateUnicode, "my_username$", ntlmV2Len},
		{"machine account, OEM", negotiateOEM, "my_username$", ntlmV2Len},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := newFakeWinbind(t)
			c := negotiated(t, b)
			user, ok, err := c.Authenticate(authenticateMessage(tc.flags, tc.user, "EXAMPLE", tc.ntLength))
			if err != nil || ok || user != "" {
				t.Errorf("got user=%q ok=%v err=%v, want a rejection without error", user, ok, err)
			}
			if got := helperRequests(t); len(got) != 1 || got[0] != "YR" {
				t.Errorf("ntlm_auth received %q, want only the NEGOTIATE", got)
			}
		})
	}
}

func TestWinbindRelaysOEMUser(t *testing.T) {
	b, _ := newFakeWinbind(t)
	c := negotiated(t, b)
	user, ok, err := c.Authenticate(authenticateMessage(negotiateOEM, "my_username", "EXAMPLE", ntlmV2Len))
	if err != nil || !ok || user != "my_username" {
		t.Errorf("got user=%q ok=%v err=%v, want my_username", user, ok, err)
	}
}

// TestWinbindRelaysShortestNTLMv2 checks the other side of the NTLMv1
// boundary: one byte more than an NTLMv1 response is passed on.
func TestWinbindRelaysShortestNTLMv2(t *testing.T) {
	b, _ := newFakeWinbind(t)
	c := negotiated(t, b)
	user, ok, err := c.Authenticate(authenticateMessage(negotiateUnicode, "my_username", "EXAMPLE", 25))
	if err != nil || !ok || user != "my_username" {
		t.Errorf("got user=%q ok=%v err=%v, want my_username", user, ok, err)
	}
	if got := helperRequests(t); len(got) != 2 || got[1] != "KK" {
		t.Errorf("ntlm_auth received %q, want the NEGOTIATE and the AUTHENTICATE", got)
	}
}

// TestWinbindNTLMv1RejectionLog checks that the log says why an NTLMv1
// response was refused.
func TestWinbindNTLMv1RejectionLog(t *testing.T) {
	b, _ := newFakeWinbind(t)
	c := negotiated(t, b)
	got := captureLog(t, func() {
		if _, ok, err := c.Authenticate(authenticateMessage(negotiateUnicode, "my_username", "EXAMPLE", 24)); err != nil || ok {
			t.Fatalf("got ok=%v err=%v, want a rejection without error", ok, err)
		}
	})
	want := `winbind: authentication of user "my_username" in domain "EXAMPLE" rejected: NTLMv1 response`
	if len(got) != 1 || got[0] != want {
		t.Errorf("log = %q, want the line %q", got, want)
	}
}

func TestWinbindMalformedAuthenticateNotRelayed(t *testing.T) {
	b, _ := newFakeWinbind(t)
	c := negotiated(t, b)
	msg := authenticateMessage(negotiateUnicode, "my_username", "EXAMPLE", ntlmV2Len)
	binary.LittleEndian.PutUint32(msg[authUserField+4:], 0xffffffff)
	if _, ok, err := c.Authenticate(msg); err == nil || ok {
		t.Errorf("got ok=%v err=%v, want an error", ok, err)
	}
	if got := helperRequests(t); len(got) != 1 {
		t.Errorf("ntlm_auth received %q, want only the NEGOTIATE", got)
	}
}

// TestWinbindRejectionLog checks that a rejection is logged with the user
// and domain the client sent and the reason, but not the message itself.
func TestWinbindRejectionLog(t *testing.T) {
	b, _ := newFakeWinbind(t)
	server := NewNTLMAuthWithBackend(b)
	got := captureLog(t, func() {
		if res, _ := winbindHandshake(server, "someone_else").run(t); res.Authenticated {
			t.Fatal("expected rejection")
		}
	})
	want := `winbind: authentication of user "someone_else" in domain "EXAMPLE" rejected by winbind: NT_STATUS_WRONG_PASSWORD`
	if len(got) != 1 || got[0] != want {
		t.Errorf("log = %q, want the line %q", got, want)
	}
}
