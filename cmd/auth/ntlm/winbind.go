package ntlm

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WinbindBackend delegates the NTLM handshake to Samba's ntlm_auth helper
// running in --helper-protocol=squid-2.5-ntlmssp mode. ntlm_auth talks to
// winbindd, which performs pass-through authentication against a domain
// controller. The gateway therefore never needs to know any password or
// NT hash; the host only has to be joined to the Active Directory domain.
//
// One ntlm_auth process is spawned per handshake and terminated as soon
// as the handshake finishes, fails, expires or is dropped because the
// client's connection closed. At most MaxHelpers processes run at the
// same time; a NEGOTIATE that arrives while all of them are in use fails
// at once.
//
// Anonymous and NTLMv1 logons are rejected before the AUTHENTICATE
// message is passed on. Machine accounts are rejected on the name winbind
// reports for the authenticated user, which is the check that counts:
// winbind may read the user name in the message differently than this
// backend does. A user name that plainly ends in "$" is rejected before
// the message is passed on, only to save the round trip.
type WinbindBackend struct {
	// NtlmAuthPath is the ntlm_auth binary, e.g. /usr/bin/ntlm_auth.
	NtlmAuthPath string
	// RequireMembershipOf is passed as --require-membership-of when
	// non-empty (SID or DOMAIN\Group). The configuration requires it; the
	// backend itself also runs without it.
	RequireMembershipOf string
	// Timeout bounds every single request/response exchange with ntlm_auth.
	Timeout time.Duration
	// AllowedDomains lists the NetBIOS names of the domains whose users
	// may log on, compared case-insensitively. winbind reports a user as
	// DOMAIN\user, or as a bare user name for its own domain when
	// "winbind use default domain = yes". A user of a listed domain is
	// passed on as the bare user name; a user of any other domain is
	// rejected, so that OTHER\alice can never pass as alice. A bare user
	// name is always accepted. With an empty list only bare user names
	// are accepted.
	AllowedDomains []string
	// MaxHelpers caps the number of ntlm_auth processes running at the
	// same time. Zero means DefaultMaxHelpers.
	MaxHelpers int

	slotsOnce sync.Once
	slots     chan struct{}

	// challengeChecked is set once a CHALLENGE has been looked at for
	// its DNS names.
	challengeChecked atomic.Bool
}

// DefaultMaxHelpers is the limit on concurrent ntlm_auth processes used
// when WinbindBackend.MaxHelpers is zero.
const DefaultMaxHelpers = 64

func (b *WinbindBackend) NewContext() Context {
	return &winbindContext{b: b}
}

func (b *WinbindBackend) helperSlots() chan struct{} {
	b.slotsOnce.Do(func() {
		n := b.MaxHelpers
		if n <= 0 {
			n = DefaultMaxHelpers
		}
		b.slots = make(chan struct{}, n)
	})
	return b.slots
}

// acquireSlot reserves room for one ntlm_auth process without waiting.
func (b *WinbindBackend) acquireSlot() bool {
	select {
	case b.helperSlots() <- struct{}{}:
		return true
	default:
		return false
	}
}

func (b *WinbindBackend) releaseSlot() {
	<-b.helperSlots()
}

// activeHelpers returns the number of reserved helper slots.
func (b *WinbindBackend) activeHelpers() int {
	return len(b.helperSlots())
}

func (b *WinbindBackend) args() []string {
	args := []string{"--helper-protocol=squid-2.5-ntlmssp"}
	if b.RequireMembershipOf != "" {
		args = append(args, "--require-membership-of="+b.RequireMembershipOf)
	}
	return args
}

type winbindContext struct {
	b *WinbindBackend

	mu      sync.Mutex
	started bool
	hasSlot bool
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stderr  *logWriter
	lines   chan helperLine
	done    chan struct{}
	closed  bool
}

type helperLine struct {
	line string
	err  error
}

func (c *winbindContext) start() error {
	cmd := exec.Command(c.b.NtlmAuthPath, c.b.args()...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("winbind: cannot open stdin of ntlm_auth: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("winbind: cannot open stdout of ntlm_auth: %w", err)
	}
	c.stderr = &logWriter{prefix: "ntlm_auth: "}
	cmd.Stderr = c.stderr
	// Bound cmd.Wait() even if a grandchild of ntlm_auth keeps the pipes
	// open after the helper itself was killed.
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("winbind: cannot start %s: %w", c.b.NtlmAuthPath, err)
	}

	c.cmd = cmd
	c.stdin = stdin
	c.lines = make(chan helperLine)
	c.done = make(chan struct{})

	// A dedicated reader goroutine lets exchange() apply a timeout. It
	// exits when the helper's output reaches EOF or when Close() signals
	// done, so it never blocks forever on an unread line.
	go func(r *bufio.Reader, lines chan<- helperLine, done <-chan struct{}) {
		for {
			line, err := r.ReadString('\n')
			l := helperLine{line: strings.TrimRight(line, "\r\n"), err: err}
			select {
			case lines <- l:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}(bufio.NewReader(stdout), c.lines, c.done)
	return nil
}

// exchange writes one helper request ("YR <b64>" / "KK <b64>") and returns
// the response code and payload, e.g. ("TT", "<b64>") or ("AF", "DOMAIN\\user").
func (c *winbindContext) exchange(code string, payload []byte) (string, string, error) {
	req := code + " " + base64.StdEncoding.EncodeToString(payload) + "\n"
	if _, err := io.WriteString(c.stdin, req); err != nil {
		return "", "", fmt.Errorf("winbind: failed to write to ntlm_auth: %w", err)
	}

	timer := time.NewTimer(c.b.Timeout)
	defer timer.Stop()

	select {
	case l := <-c.lines:
		if l.err != nil {
			return "", "", fmt.Errorf("winbind: ntlm_auth closed its output: %w", l.err)
		}
		resp, rest, _ := strings.Cut(l.line, " ")
		return resp, rest, nil
	case <-timer.C:
		return "", "", fmt.Errorf("winbind: ntlm_auth did not answer within %s", c.b.Timeout)
	}
}

func (c *winbindContext) Negotiate(negotiate []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.started || c.closed {
		return nil, errors.New("winbind: handshake already started")
	}
	c.started = true
	// The slot is released by Close, also when start fails below.
	if !c.b.acquireSlot() {
		return nil, fmt.Errorf("winbind: too many concurrent NTLM handshakes (limit %d)", cap(c.b.helperSlots()))
	}
	c.hasSlot = true
	if err := c.start(); err != nil {
		return nil, err
	}

	resp, rest, err := c.exchange("YR", negotiate)
	if err != nil {
		return nil, err
	}
	switch resp {
	case "TT":
		challenge, err := base64.StdEncoding.DecodeString(rest)
		if err != nil {
			return nil, fmt.Errorf("winbind: invalid challenge from ntlm_auth: %w", err)
		}
		c.b.checkFirstChallenge(challenge)
		return challenge, nil
	case "BH":
		return nil, fmt.Errorf("winbind: ntlm_auth reported a broken helper state: %s", rest)
	default:
		return nil, fmt.Errorf("winbind: unexpected reply to negotiate from ntlm_auth: %s %s", resp, rest)
	}
}

func (c *winbindContext) Authenticate(authenticate []byte) (string, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.cmd == nil || c.closed {
		return "", false, errors.New("winbind: NTLM Authenticate requires active session: first call negotiate")
	}

	fields, err := parseAuthenticateFields(authenticate)
	if err != nil {
		return "", false, fmt.Errorf("winbind: invalid AUTHENTICATE message: %w", err)
	}
	if reason := fields.rejectReason(); reason != "" {
		log.Printf("winbind: authentication of user %q in domain %q rejected: %s", fields.user, fields.domain, reason)
		return "", false, nil
	}

	resp, rest, err := c.exchange("KK", authenticate)
	if err != nil {
		return "", false, err
	}
	switch resp {
	case "AF":
		user, err := c.b.mapUsername(rest)
		if err != nil {
			log.Printf("winbind: authentication of user %q in domain %q rejected: %v", fields.user, fields.domain, err)
			return "", false, nil
		}
		return user, true, nil
	case "NA":
		// Wrong password, unknown user, disabled account, not a member of
		// the required group, ... winbind gives the NT_STATUS as reason.
		log.Printf("winbind: authentication of user %q in domain %q rejected by winbind: %s", fields.user, fields.domain, rest)
		return "", false, nil
	case "BH":
		return "", false, fmt.Errorf("winbind: ntlm_auth reported a broken helper state: %s", rest)
	default:
		return "", false, fmt.Errorf("winbind: unexpected reply to authenticate from ntlm_auth: %s %s", resp, rest)
	}
}

// winbindSeparator is the default "winbind separator" of smb.conf. The
// winbind backend requires it to be left unchanged.
const winbindSeparator = `\`

// invalidAccountChars are the characters that cannot appear in a Windows
// account name. A name that still contains one after the domain prefix
// was removed is rejected: it means winbind reported a name in a form
// that is not understood, for instance OTHER+alice because "winbind
// separator" was changed, and accepting it could map a user of another
// domain onto a local name.
const invalidAccountChars = `"/\[]:;|=,+*?<>@`

// mapUsername turns the name winbind reports for an authenticated user
// into the user name passed on to the gateway, or explains why the user
// must be rejected.
func (b *WinbindBackend) mapUsername(name string) (string, error) {
	user := name
	if domain, rest, found := strings.Cut(name, winbindSeparator); found {
		if !b.domainAllowed(domain) {
			return "", fmt.Errorf("user %q belongs to domain %q, which is not in AllowedDomains", name, domain)
		}
		user = rest
	}
	if user == "" {
		return "", fmt.Errorf("winbind reported %q, which has no user name", name)
	}
	if strings.HasSuffix(user, "$") {
		return "", fmt.Errorf("user %q reported by winbind is a machine account", name)
	}
	if strings.ContainsAny(user, invalidAccountChars) {
		return "", fmt.Errorf("user name %q reported by winbind is not a valid account name", name)
	}
	return user, nil
}

func (b *WinbindBackend) domainAllowed(domain string) bool {
	for _, d := range b.AllowedDomains {
		if d != "" && strings.EqualFold(d, domain) {
			return true
		}
	}
	return false
}

func (c *winbindContext) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return
	}
	c.closed = true
	// Release the slot only after the helper has exited, so that the
	// number of slots in use never undercounts the running processes.
	if c.hasSlot {
		defer c.b.releaseSlot()
	}
	if c.cmd == nil {
		return
	}
	close(c.done)
	// Closing stdin makes a healthy ntlm_auth exit on its own; the kill is
	// the safety net for a hung helper.
	_ = c.stdin.Close()
	done := make(chan struct{})
	go func() {
		_ = c.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		_ = c.cmd.Process.Kill()
		<-done
	}
	c.stderr.Flush()
}

const (
	// maxHelperLogLine is the longest line of ntlm_auth's stderr that is
	// logged whole; a longer one is cut.
	maxHelperLogLine = 1024
	// maxHelperLogBytes and maxHelperLogLines are how much of the stderr
	// of one ntlm_auth process is logged. What follows is dropped.
	maxHelperLogBytes = 8192
	maxHelperLogLines = 64
)

// logWriter forwards the stderr of one ntlm_auth process to the standard
// logger, a line at a time. A line may arrive in several writes. It is
// logged quoted, so that what the helper prints cannot forge a log entry
// or send control characters to a terminal, and the amount is bounded:
// part of what ntlm_auth prints may come from the client.
type logWriter struct {
	prefix string

	mu         sync.Mutex
	line       []byte
	cut        bool // the line was longer than maxHelperLogLine
	logged     int  // bytes
	lines      int
	suppressed bool
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, b := range p {
		switch {
		case b == '\n':
			w.logLine()
		case len(w.line) < maxHelperLogLine:
			w.line = append(w.line, b)
		default:
			w.cut = true
		}
	}
	return len(p), nil
}

// Flush logs what the helper wrote after its last newline.
func (w *logWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.logLine()
}

func (w *logWriter) logLine() {
	line, cut := bytes.TrimRight(w.line, "\r"), w.cut
	w.line, w.cut = w.line[:0], false
	if (len(line) == 0 && !cut) || w.suppressed {
		return
	}
	if w.logged+len(line) > maxHelperLogBytes || w.lines == maxHelperLogLines {
		w.suppressed = true
		log.Printf("%sfurther output of this process is not logged", w.prefix)
		return
	}
	w.logged += len(line)
	w.lines++
	if cut {
		log.Printf("%s%q (cut after %d bytes)", w.prefix, line, maxHelperLogLine)
		return
	}
	log.Printf("%s%q", w.prefix, line)
}
