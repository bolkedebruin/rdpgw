package ntlm

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The answers of wbinfo to a lookup that winbind could not make.
const (
	// The name is not known, or its domain is not.
	wbinfoNotMapped = "WBC_ERR_NOT_MAPPED"
	// The value is not a SID.
	wbinfoInvalidSID = "WBC_ERR_INVALID_SID"
	// winbindd answered with an error. This is the answer when no such
	// SID exists, and on some domain members also when no such name
	// exists, but also when winbindd cannot reach a domain controller.
	wbinfoDomainNotFound = "WBC_ERR_DOMAIN_NOT_FOUND"
)

// sidTypeUser is the type wbinfo reports for the SID of a user.
const sidTypeUser = "1"

// CheckRequiredGroup asks winbind once, through the wbinfo that is
// installed next to ntlm_auth, whether RequireMembershipOf names
// something it knows. ntlm_auth itself does not report this: with a group
// that does not exist it starts and then refuses every logon.
//
// An error is returned only if winbind answers that there is no such name
// or SID. If winbind cannot be asked, because wbinfo is missing, winbindd
// is not running or no domain controller answers in time, a warning is
// logged and nil is returned: the service must still start when it comes
// up before winbindd or the network does.
func (b *WinbindBackend) CheckRequiredGroup() error {
	group := b.RequireMembershipOf
	if group == "" {
		return nil
	}
	// As ntlm_auth does, take the value for a name if it has a domain.
	lookup := "--sid-to-name="
	if strings.Contains(group, `\`) {
		lookup = "--name-to-sid="
	}
	wbinfo := filepath.Join(filepath.Dir(b.NtlmAuthPath), "wbinfo")

	timeout := b.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	answer, err := runWbinfo(ctx, wbinfo, lookup+group)
	if err == nil {
		log.Printf("winbind: RequireMembershipOf %q resolves to %q", group, answer)
		if sidType(answer) == sidTypeUser {
			log.Printf("winbind: warning: RequireMembershipOf %q is a user, not a group: only this user can log on", group)
		}
		return nil
	}
	notFound := strings.Contains(answer, wbinfoNotMapped) || strings.Contains(answer, wbinfoInvalidSID)
	if !notFound && strings.Contains(answer, wbinfoDomainNotFound) {
		// Only an answer from a domain controller says that the name or
		// SID does not exist.
		_, pingErr := runWbinfo(ctx, wbinfo, "--ping-dc")
		notFound = pingErr == nil
	}
	switch {
	case notFound:
		return fmt.Errorf("winbind does not know RequireMembershipOf %q (%s): every logon would be refused", group, answer)
	case ctx.Err() != nil:
		log.Printf("winbind: warning: cannot check RequireMembershipOf %q: %s gave no answer within %s", group, wbinfo, timeout)
	case answer != "":
		log.Printf("winbind: warning: cannot check RequireMembershipOf %q: %s: %q", group, wbinfo, answer)
	default:
		log.Printf("winbind: warning: cannot check RequireMembershipOf %q: %v", group, err)
	}
	return nil
}

// runWbinfo runs wbinfo with one argument. It returns the first line of
// its output: of stdout if it succeeded, of stderr, where wbinfo explains
// a failure, if it did not.
func runWbinfo(ctx context.Context, wbinfo, arg string) (string, error) {
	cmd := exec.CommandContext(ctx, wbinfo, arg)
	// Do not wait for a child of wbinfo that keeps the pipes open.
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return firstLine(stderr.String()), err
	}
	return firstLine(stdout.String()), nil
}

// sidType returns the type number at the end of a successful answer of
// wbinfo: `S-1-5-21-...-1103 SID_DOM_GROUP (2)` for --name-to-sid,
// `EXAMPLE\rdp-users 2` for --sid-to-name.
func sidType(answer string) string {
	i := strings.LastIndexByte(answer, ' ')
	if i < 0 {
		return ""
	}
	return strings.Trim(answer[i+1:], "()")
}

// firstLine returns the first line of s, without surrounding space and
// cut to a length that fits a log line.
func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	line = strings.TrimSpace(line)
	if len(line) > 200 {
		line = line[:200]
	}
	return line
}
