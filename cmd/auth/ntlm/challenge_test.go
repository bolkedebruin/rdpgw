package ntlm

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/m7913d/go-ntlm/ntlm"
)

// The layout of a CHALLENGE message: the message type, the offset of the
// flags and of the TargetInfo field (length, maximum length, offset), and
// the size of the message up to the end of that field.
const (
	messageTypeChallenge     = 2
	challengeFlagsField      = 20
	challengeTargetInfoField = 40
	challengeMinLen          = 48
)

// The types of the attributes in a TargetInfo that the tests use.
const (
	avEOL             = uint16(ntlm.MsvAvEOL)
	avDNSComputerName = uint16(ntlm.MsvAvDnsComputerName)
	avDNSDomainName   = uint16(ntlm.MsvAvDnsDomainName)
)

type avPair struct {
	id    uint16
	value string
}

// challengeMessage builds a CHALLENGE message whose TargetInfo holds the
// given attributes, followed by the end marker.
func challengeMessage(pairs ...avPair) []byte {
	var info []byte
	for _, p := range pairs {
		units := utf16.Encode([]rune(p.value))
		info = binary.LittleEndian.AppendUint16(info, p.id)
		info = binary.LittleEndian.AppendUint16(info, uint16(2*len(units)))
		for _, u := range units {
			info = binary.LittleEndian.AppendUint16(info, u)
		}
	}
	info = append(info, 0, 0, 0, 0)

	msg := make([]byte, challengeMinLen)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], messageTypeChallenge)
	binary.LittleEndian.PutUint32(msg[challengeFlagsField:], negotiateUnicode)
	binary.LittleEndian.PutUint16(msg[challengeTargetInfoField:], uint16(len(info)))
	binary.LittleEndian.PutUint16(msg[challengeTargetInfoField+2:], uint16(len(info)))
	binary.LittleEndian.PutUint32(msg[challengeTargetInfoField+4:], uint32(len(msg)))
	return append(msg, info...)
}

func TestMissingDNSNames(t *testing.T) {
	const nbDomain, nbComputer = 2, 1
	full := challengeMessage(
		avPair{nbDomain, "GW"}, avPair{nbComputer, "GW"},
		avPair{avDNSDomainName, "example.test"}, avPair{avDNSComputerName, "gw.example.test"},
	)
	both := []string{"MsvAvDnsComputerName", "MsvAvDnsDomainName"}

	beyondEnd := bytes.Clone(full)
	binary.LittleEndian.PutUint32(beyondEnd[challengeTargetInfoField+4:], uint32(len(full)))
	hugeOffset := bytes.Clone(full)
	binary.LittleEndian.PutUint32(hugeOffset[challengeTargetInfoField+4:], 0xffffffff)
	noInfo := bytes.Clone(full[:challengeMinLen])
	binary.LittleEndian.PutUint16(noInfo[challengeTargetInfoField:], 0)
	// The length of the last attribute points past the end of the list.
	overlong := challengeMessage(avPair{avDNSComputerName, "gw"}, avPair{avDNSDomainName, "example.test"})
	binary.LittleEndian.PutUint16(overlong[challengeMinLen+4+4+2:], 0xffff)
	notChallenge := bytes.Clone(full)
	binary.LittleEndian.PutUint32(notChallenge[8:], messageTypeAuthenticate)

	cases := []struct {
		name   string
		msg    []byte
		want   []string
		wantOK bool
	}{
		{"both names", full, nil, true},
		{"short host name, as Samba answers", challengeMessage(
			avPair{nbDomain, "GW"}, avPair{nbComputer, "GW"},
			avPair{avDNSDomainName, ""}, avPair{avDNSComputerName, "gw"},
		), []string{"MsvAvDnsDomainName"}, true},
		{"no DNS attributes", challengeMessage(avPair{nbDomain, "GW"}), both, true},
		{"both empty", challengeMessage(avPair{avDNSDomainName, ""}, avPair{avDNSComputerName, ""}), both, true},
		{"after the end marker", challengeMessage(avPair{avEOL, ""}, avPair{avDNSDomainName, "example.test"}, avPair{avDNSComputerName, "gw"}), both, true},
		{"attribute longer than the list", overlong, nil, false},
		// What Samba answers to a NEGOTIATE without REQUEST_TARGET.
		{"no TargetInfo", noInfo, nil, false},
		{"TargetInfo beyond the end", beyondEnd, nil, false},
		{"TargetInfo offset out of range", hugeOffset, nil, false},
		{"truncated", full[:challengeMinLen-1], nil, false},
		{"empty", nil, nil, false},
		{"not a CHALLENGE", notChallenge, nil, false},
		{"wrong signature", append([]byte("NTLMSSQ\x00"), full[8:]...), nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := missingDNSNames(tc.msg)
			if !reflect.DeepEqual(got, tc.want) || ok != tc.wantOK {
				t.Errorf("got %q, %v; want %q, %v", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// TestWinbindWarnsOnceAboutMissingDNSNames checks that the first
// CHALLENGE without DNS names is reported, once, and that one with them
// is not.
func TestWinbindWarnsOnceAboutMissingDNSNames(t *testing.T) {
	const warning = "has no MsvAvDnsDomainName"
	missing := challengeMessage(avPair{avDNSDomainName, ""}, avPair{avDNSComputerName, "gw"})
	present := challengeMessage(avPair{avDNSDomainName, "example.test"}, avPair{avDNSComputerName, "gw.example.test"})
	noInfo := bytes.Clone(present[:challengeMinLen])
	binary.LittleEndian.PutUint16(noInfo[challengeTargetInfoField:], 0)
	cases := []struct {
		name       string
		challenges [][]byte
		want       int
	}{
		{"missing", [][]byte{missing, missing}, 1},
		{"present", [][]byte{present, present}, 0},
		// A CHALLENGE without TargetInfo, which a client can ask for,
		// neither warns nor keeps a later one from being checked.
		{"no TargetInfo first", [][]byte{noInfo, missing, missing}, 1},
		{"no TargetInfo only", [][]byte{noInfo, noInfo}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := newFakeWinbind(t)
			b.challengeChecked.Store(false)
			logged := strings.Join(captureLog(t, func() {
				for _, challenge := range tc.challenges {
					t.Setenv("FAKE_CHALLENGE", base64.StdEncoding.EncodeToString(challenge))
					negotiated(t, b).Close()
				}
			}), "\n")
			if got := strings.Count(logged, warning); got != tc.want {
				t.Errorf("%d warnings, want %d; log:\n%s", got, tc.want, logged)
			}
		})
	}
}
