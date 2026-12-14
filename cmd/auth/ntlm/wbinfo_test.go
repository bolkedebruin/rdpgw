package ntlm

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeWbinfo answers like Samba's wbinfo does on a domain member; the
// answers were recorded from Samba 4.22 and, for no-such-name-as-domain,
// from Samba 4.19 with a Windows domain controller. FAKE_WBINFO picks the
// case.
const fakeWbinfo = `#!/bin/sh
printf '%s\n' "$@" >> "$FAKE_WBINFO_ARGS"
if [ "$1" = --ping-dc ]; then
	if [ "$FAKE_WBINFO_DC" = up ]; then
		echo 'checking the NETLOGON for domain[EXAMPLE] dc connection to "dc1.example.test" succeeded'
		exit 0
	fi
	echo 'failed to call wbcPingDc: WBC_ERR_DOMAIN_NOT_FOUND' >&2
	exit 1
fi
case "$FAKE_WBINFO" in
group-by-name) echo 'S-1-5-21-1-2-3-1103 SID_DOM_GROUP (2)' ;;
group-by-sid) echo 'EXAMPLE\RDP Users 2' ;;
user-by-name) echo 'S-1-5-21-1-2-3-1104 SID_USER (1)' ;;
user-by-sid) echo 'EXAMPLE\alice 1' ;;
no-such-name)
	echo 'failed to call wbcLookupName: WBC_ERR_NOT_MAPPED' >&2
	echo 'Could not lookup name EXAMPLE\nope' >&2
	exit 1 ;;
no-such-name-as-domain)
	echo 'failed to call wbcLookupName: WBC_ERR_DOMAIN_NOT_FOUND' >&2
	echo 'Could not lookup name EXAMPLE\nope' >&2
	exit 1 ;;
no-such-sid)
	echo 'failed to call wbcLookupSid: WBC_ERR_DOMAIN_NOT_FOUND' >&2
	echo 'Could not lookup sid S-1-5-21-1-2-3-9' >&2
	exit 1 ;;
invalid-sid)
	echo 'failed to call wbcStringToSid: WBC_ERR_INVALID_SID' >&2
	exit 1 ;;
no-winbind)
	echo 'failed to call wbcLookupName: WBC_ERR_WINBIND_NOT_AVAILABLE' >&2
	exit 1 ;;
hang) exec sleep 30 ;;
esac
`

func TestCheckRequiredGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake wbinfo is a shell script")
	}
	const name, sid = `EXAMPLE\RDP Users`, "S-1-5-21-1-2-3-1103"
	cases := []struct {
		answer  string
		group   string
		wantArg string
		wantErr string
		wantLog string // "" means that nothing but the result is logged
	}{
		{"group-by-name", name, "--name-to-sid=" + name, "", ""},
		{"group-by-sid", sid, "--sid-to-name=" + sid, "", ""},
		{"user-by-name", `EXAMPLE\alice`, `--name-to-sid=EXAMPLE\alice`, "", "is a user, not a group"},
		{"user-by-sid", "S-1-5-21-1-2-3-1104", "--sid-to-name=S-1-5-21-1-2-3-1104", "", "is a user, not a group"},
		{"no-such-name", `EXAMPLE\nope`, `--name-to-sid=EXAMPLE\nope`, "WBC_ERR_NOT_MAPPED", ""},
		// The same answer means "no such name" or "no such SID" only if a
		// domain controller can be reached.
		{"no-such-name-as-domain", `EXAMPLE\nope`, "--name-to-sid=EXAMPLE\\nope\n--ping-dc", "WBC_ERR_DOMAIN_NOT_FOUND", ""},
		{"no-such-name-as-domain/dc-down", `EXAMPLE\nope`, "--name-to-sid=EXAMPLE\\nope\n--ping-dc", "", "warning: cannot check RequireMembershipOf"},
		{"no-such-sid", "S-1-5-21-1-2-3-9", "--sid-to-name=S-1-5-21-1-2-3-9\n--ping-dc", "WBC_ERR_DOMAIN_NOT_FOUND", ""},
		{"no-such-sid/dc-down", "S-1-5-21-1-2-3-9", "--sid-to-name=S-1-5-21-1-2-3-9\n--ping-dc", "", "warning: cannot check RequireMembershipOf"},
		{"invalid-sid", "S-1-5-21-1-2-3-9", "--sid-to-name=S-1-5-21-1-2-3-9", "WBC_ERR_INVALID_SID", ""},
		{"no-winbind", name, "--name-to-sid=" + name, "", "warning: cannot check RequireMembershipOf"},
		{"hang", name, "--name-to-sid=" + name, "", "gave no answer within"},
	}
	for _, tc := range cases {
		t.Run(tc.answer, func(t *testing.T) {
			var buf bytes.Buffer
			log.SetOutput(&buf)
			defer log.SetOutput(os.Stderr)

			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "wbinfo"), []byte(fakeWbinfo), 0o755); err != nil {
				t.Fatal(err)
			}
			argsFile := filepath.Join(dir, "args")
			answer, dcDown := strings.CutSuffix(tc.answer, "/dc-down")
			t.Setenv("FAKE_WBINFO", answer)
			t.Setenv("FAKE_WBINFO_DC", "up")
			if dcDown {
				t.Setenv("FAKE_WBINFO_DC", "down")
			}
			t.Setenv("FAKE_WBINFO_ARGS", argsFile)
			b := &WinbindBackend{
				NtlmAuthPath:        filepath.Join(dir, "ntlm_auth"),
				RequireMembershipOf: tc.group,
				Timeout:             300 * time.Millisecond,
			}

			start := time.Now()
			err := b.CheckRequiredGroup()
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Errorf("took %s, want the timeout to end it", elapsed)
			}
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error = %v, want one containing %q", err, tc.wantErr)
			}
			if args, _ := os.ReadFile(argsFile); strings.TrimSpace(string(args)) != tc.wantArg {
				t.Errorf("wbinfo was called with %q, want %q", args, tc.wantArg)
			}
			logged := buf.String()
			isWarning := strings.Contains(logged, "warning")
			if tc.wantLog == "" && isWarning {
				t.Errorf("unexpected warning: %s", logged)
			}
			if !strings.Contains(logged, tc.wantLog) {
				t.Errorf("log = %q, want it to contain %q", logged, tc.wantLog)
			}
		})
	}
}

// TestCheckRequiredGroupWithoutWbinfo checks that a host without wbinfo
// still starts.
func TestCheckRequiredGroupWithoutWbinfo(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	b := &WinbindBackend{
		NtlmAuthPath:        filepath.Join(t.TempDir(), "ntlm_auth"),
		RequireMembershipOf: `EXAMPLE\RDP Users`,
		Timeout:             time.Second,
	}
	if err := b.CheckRequiredGroup(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if !strings.Contains(buf.String(), "warning: cannot check RequireMembershipOf") {
		t.Errorf("log = %q, want a warning", buf.String())
	}
}
