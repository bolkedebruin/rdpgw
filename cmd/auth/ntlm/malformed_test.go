package ntlm

import (
	"encoding/base64"
	"encoding/binary"
	"testing"

	"github.com/bolkedebruin/rdpgw/shared/auth"
)

// The client sends AUTHENTICATE before it has logged in, so a malformed
// message must be refused with an error, not crash rdpgw-auth.

// sendAfterNegotiate starts a handshake for session and sends msg as the
// AUTHENTICATE message.
func sendAfterNegotiate(t *testing.T, msg []byte) (*auth.NtlmResponse, error) {
	t.Helper()
	server := newServer()
	runChallenge(t, server, "X", newClient("my_username", "my_password", ""), nil)
	return server.Authenticate(&auth.NtlmRequest{Session: "X", NtlmMessage: base64.StdEncoding.EncodeToString(msg)})
}

// authenticateHeader returns an AUTHENTICATE message of size bytes with
// only its signature and type set.
func authenticateHeader(size int) []byte {
	b := make([]byte, size)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:], 3)
	return b
}

// setBuffer sets the security buffer header at field.
func setBuffer(b []byte, field, length int, offset uint32) {
	binary.LittleEndian.PutUint16(b[field:], uint16(length))
	binary.LittleEndian.PutUint16(b[field+2:], uint16(length))
	binary.LittleEndian.PutUint32(b[field+4:], offset)
}

func TestNtlmAuthenticateBufferOutOfBounds(t *testing.T) {
	fields := map[string]int{"LmChallengeResponse": 12, "NtChallengeResponse": 20,
		"DomainName": 28, "UserName": 36, "Workstation": 44, "EncryptedRandomSessionKey": 52}
	for name, field := range fields {
		for _, offset := range []uint32{0xFFFFFFFF, 0xFFFFFFFE, 1000} {
			b := authenticateHeader(96)
			setBuffer(b, field, 2, offset)
			r, err := sendAfterNegotiate(t, b)
			if err == nil {
				t.Errorf("%s at offset %#x: got no error", name, offset)
			}
			if r.Authenticated {
				t.Errorf("%s at offset %#x: authenticated", name, offset)
			}
		}
	}
}

// An AUTHENTICATE message whose payload starts at offset 52 has no session
// key field. It names a known user, so it reaches go-ntlm's
// ProcessAuthenticateMessage.
func TestNtlmAuthenticateWithoutSessionKeyField(t *testing.T) {
	nt := make([]byte, 64)
	nt[16], nt[17] = 1, 1 // NTLMv2 client challenge RespType, HiRespType
	user := []byte("m\x00y\x00_\x00u\x00s\x00e\x00r\x00n\x00a\x00m\x00e\x00")

	b := authenticateHeader(52)
	setBuffer(b, 20, len(nt), 52)
	setBuffer(b, 36, len(user), uint32(52+len(nt)))
	b = append(append(b, nt...), user...)

	r, _ := sendAfterNegotiate(t, b)
	if r.Authenticated {
		t.Error("authenticated with a forged NT response")
	}
}
