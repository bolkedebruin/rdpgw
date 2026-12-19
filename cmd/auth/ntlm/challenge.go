package ntlm

import (
	"log"
	"strings"

	"github.com/m7913d/go-ntlm/ntlm"
)

// missingDNSNames returns the names of the DNS attributes that the
// TargetInfo of a CHALLENGE message lacks or leaves empty. ok is false if
// the message says nothing about them: it cannot be read, or it has no
// TargetInfo, which Samba leaves out when the client's NEGOTIATE did not
// ask for the target.
func missingDNSNames(challenge []byte) (missing []string, ok bool) {
	cm, err := ntlm.ParseChallengeMessage(challenge)
	if err != nil || len(cm.TargetInfo.List) == 0 {
		return nil, false
	}
	// Only the length counts, so the values are not decoded.
	for _, av := range []struct {
		id   ntlm.AvPairType
		name string
	}{
		{ntlm.MsvAvDnsComputerName, "MsvAvDnsComputerName"},
		{ntlm.MsvAvDnsDomainName, "MsvAvDnsDomainName"},
	} {
		if len(cm.TargetInfo.ByteValue(av.id)) == 0 {
			missing = append(missing, av.name)
		}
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
