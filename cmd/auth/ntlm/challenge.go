package ntlm

import (
	"encoding/binary"
	"log"
	"strings"
)

const (
	// Offset of the TargetInfo field (length, maximum length, offset) in
	// a CHALLENGE message, and the size of the message up to its end.
	challengeTargetInfoField = 40
	challengeMinLen          = 48

	avEOL             = 0
	avDNSComputerName = 3
	avDNSDomainName   = 4
)

// missingDNSNames returns the names of the DNS attributes that the
// TargetInfo of a CHALLENGE message lacks or leaves empty. ok is false if
// the message says nothing about them: it cannot be read, or it has no
// TargetInfo, which Samba leaves out when the client's NEGOTIATE did not
// ask for the target.
func missingDNSNames(challenge []byte) (missing []string, ok bool) {
	if len(challenge) < challengeMinLen ||
		string(challenge[:len(ntlmSignature)]) != ntlmSignature ||
		binary.LittleEndian.Uint32(challenge[8:]) != messageTypeChallenge {
		return nil, false
	}
	length := uint64(binary.LittleEndian.Uint16(challenge[challengeTargetInfoField:]))
	offset := uint64(binary.LittleEndian.Uint32(challenge[challengeTargetInfoField+4:]))
	if length == 0 || offset+length > uint64(len(challenge)) {
		return nil, false
	}
	// A list of attributes: type, length, value, ended by type 0.
	found := map[uint16]bool{}
	info := challenge[offset : offset+length]
	for len(info) >= 4 {
		id := binary.LittleEndian.Uint16(info)
		n := int(binary.LittleEndian.Uint16(info[2:]))
		if id == avEOL || n > len(info)-4 {
			break
		}
		if n > 0 {
			found[id] = true
		}
		info = info[4+n:]
	}
	if !found[avDNSComputerName] {
		missing = append(missing, "MsvAvDnsComputerName")
	}
	if !found[avDNSDomainName] {
		missing = append(missing, "MsvAvDnsDomainName")
	}
	return missing, true
}

// checkFirstChallenge looks at the first CHALLENGE of ntlm_auth that
// carries a TargetInfo and logs a warning if the DNS names in it are
// missing. Samba takes them from the fully qualified name of the host,
// and current Windows clients reject a challenge with empty server names.
func (b *WinbindBackend) checkFirstChallenge(challenge []byte) {
	if b.challengeChecked.Load() {
		return
	}
	missing, ok := missingDNSNames(challenge)
	if !ok || !b.challengeChecked.CompareAndSwap(false, true) {
		return
	}
	if len(missing) > 0 {
		log.Printf("winbind: warning: the CHALLENGE of ntlm_auth has no %s; Windows clients may refuse it. Check that \"hostname -f\" prints the fully qualified name of this host", strings.Join(missing, " and "))
	}
}
