package ntlm

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"

	"github.com/m7913d/go-ntlm/ntlm"
)

// authenticateHeaderLen is the length of the fixed part of an AUTHENTICATE
// message up to and including NegotiateFlags (MS-NLMP 2.2.1.3).
const authenticateHeaderLen = 64

// Offsets of the security buffers (Len uint16, MaxLen uint16, Offset
// uint32) and of NegotiateFlags in an AUTHENTICATE message.
const (
	authNtResponseField = 20
	authDomainField     = 28
	authUserField       = 36
	authFlagsField      = 60
)

// authenticateFields holds the parts of an AUTHENTICATE message that are
// checked before the message is passed on to the domain controller.
type authenticateFields struct {
	user     string
	domain   string
	ntLength int
}

// parseAuthenticateFields reads the user name, the domain name and the
// length of the NT response from a raw AUTHENTICATE message. It
// only checks what it reads: the signature, the message type and that
// every field it uses lies within the message.
//
// Strings are UTF-16LE when the client negotiated Unicode, and in the
// client's OEM code page otherwise. The OEM code page is not known here,
// so OEM bytes are taken as Latin-1. That is exact for ASCII characters
// such as '$', which is all the checks rely on, and good enough for logs.
func parseAuthenticateFields(msg []byte) (authenticateFields, error) {
	var f authenticateFields
	messageType, err := parseMessageType(msg)
	if err != nil {
		return f, err
	}
	if messageType != messageTypeAuthenticate {
		return f, fmt.Errorf("unexpected NTLM message type %d", messageType)
	}
	if len(msg) < authenticateHeaderLen {
		return f, fmt.Errorf("AUTHENTICATE message too short (%d bytes)", len(msg))
	}
	unicode := ntlm.NTLMSSP_NEGOTIATE_UNICODE.IsSet(ntlm.ReadNegotiateFlags(msg[authFlagsField:]))

	// ReadBytePayload checks that the field lies within the message.
	nt, err := ntlm.ReadBytePayload(authNtResponseField, msg)
	if err != nil {
		return f, fmt.Errorf("NT response: %w", err)
	}
	domain, err := ntlm.ReadBytePayload(authDomainField, msg)
	if err != nil {
		return f, fmt.Errorf("domain name: %w", err)
	}
	user, err := ntlm.ReadBytePayload(authUserField, msg)
	if err != nil {
		return f, fmt.Errorf("user name: %w", err)
	}

	if f.domain, err = decodeNtlmString(domain.Payload, unicode); err != nil {
		return f, fmt.Errorf("domain name: %w", err)
	}
	if f.user, err = decodeNtlmString(user.Payload, unicode); err != nil {
		return f, fmt.Errorf("user name: %w", err)
	}
	f.ntLength = len(nt.Payload)
	return f, nil
}

func decodeNtlmString(b []byte, unicode bool) (string, error) {
	if !unicode {
		runes := make([]rune, len(b))
		for i, c := range b {
			runes[i] = rune(c)
		}
		return string(runes), nil
	}
	if len(b)%2 != 0 {
		return "", fmt.Errorf("odd length %d for a UTF-16 string", len(b))
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(units)), nil
}

// ntlmV1ResponseLen is the size of the NT response of NTLMv1, with or
// without extended session security. An NTLMv2 response is always longer:
// a 16 byte proof followed by the client's blob.
const ntlmV1ResponseLen = 24

// rejectReason says why the handshake must not be passed on to the domain
// controller, or returns "" if it may be.
func (f authenticateFields) rejectReason() string {
	switch {
	case f.user == "" || f.ntLength == 0:
		return "anonymous logon"
	case f.ntLength <= ntlmV1ResponseLen:
		return "NTLMv1 response"
	case strings.HasSuffix(f.user, "$"):
		return "machine account"
	default:
		return ""
	}
}
