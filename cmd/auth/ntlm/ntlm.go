package ntlm

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/bolkedebruin/rdpgw/shared/auth"
)

const (
	// pendingTimeout is how long a handshake may wait for its AUTHENTICATE
	// message. A legitimate client sends it right after it receives the
	// CHALLENGE, on the same connection, so a few seconds are plenty. The
	// time the backend needs to check the AUTHENTICATE does not count.
	pendingTimeout = 5 * time.Second

	ntlmSignature = "NTLMSSP\x00"

	messageTypeNegotiate    = 1
	messageTypeAuthenticate = 3
)

// NTLMAuth drives NTLM handshakes over the gRPC interface. It keeps one
// Context per session (keyed by the gateway supplied session id) for the
// duration of the handshake and delegates the actual protocol work to a
// Backend.
type NTLMAuth struct {
	backend Backend
	timeout time.Duration

	// mu guards pending, the handshakes that wait for their AUTHENTICATE.
	mu      sync.Mutex
	pending map[string]*pendingHandshake
}

// pendingHandshake is a Context waiting for its AUTHENTICATE message, with
// the timer that drops it when the message does not arrive in time.
type pendingHandshake struct {
	ctx   Context
	timer *time.Timer
}

// NewNTLMAuthWithBackend returns an NTLMAuth that verifies the handshakes
// with backend.
func NewNTLMAuthWithBackend(backend Backend) *NTLMAuth {
	return newNTLMAuth(backend, pendingTimeout)
}

func newNTLMAuth(backend Backend, timeout time.Duration) *NTLMAuth {
	return &NTLMAuth{
		backend: backend,
		timeout: timeout,
		pending: make(map[string]*pendingHandshake),
	}
}

// Authenticate handles one NTLM message of the handshake of
// message.Session. The caller may give up: when ctx is done by the time a
// NEGOTIATE has been answered, nobody is left to receive the CHALLENGE,
// so the handshake is dropped at once.
func (h *NTLMAuth) Authenticate(ctx context.Context, message *auth.NtlmRequest) (*auth.NtlmResponse, error) {
	r := &auth.NtlmResponse{}
	r.Authenticated = false

	if message.Session == "" {
		return r, errors.New("Invalid (empty) session specified")
	}

	if message.NtlmMessage == "" {
		return r, errors.New("Empty NTLM message specified")
	}

	raw, err := base64.StdEncoding.DecodeString(message.NtlmMessage)
	if err != nil {
		return r, fmt.Errorf("Failed to decode NTLM Authorisation header: %w", err)
	}

	messageType, err := parseMessageType(raw)
	if err != nil {
		return r, err
	}

	switch messageType {
	case messageTypeNegotiate:
		// A NEGOTIATE message always starts a new handshake, even if a
		// previous one for this session was left unfinished.
		h.Close(message.Session)
		c := h.backend.NewContext()
		challenge, err := c.Negotiate(raw)
		if err != nil {
			closeContext(c)
			return r, err
		}
		if ctx.Err() != nil {
			closeContext(c)
			return r, fmt.Errorf("NTLM negotiate abandoned by the caller: %w", ctx.Err())
		}
		h.store(message.Session, c)
		r.NtlmMessage = base64.StdEncoding.EncodeToString(challenge)
		return r, nil

	case messageTypeAuthenticate:
		// Taking the Context out first stops its timer, so a slow
		// backend is not cut off by the handshake timeout. The
		// handshake is over after this message, whatever the outcome.
		c, found := h.take(message.Session)
		if !found {
			return r, errors.New("New NTLM auth sequence should start with negotiate request")
		}
		defer closeContext(c)
		username, ok, err := c.Authenticate(raw)
		if err != nil {
			return r, err
		}
		if ok {
			r.Authenticated = true
			r.Username = username
		}
		return r, nil

	default:
		return r, fmt.Errorf("Unexpected NTLM message type %d", messageType)
	}
}

// maxLoggedNameLen is the number of characters of a name from the client
// that go to the log.
const maxLoggedNameLen = 256

// logName returns a user or domain name from the client in the form for
// the log: in quotes, with control characters escaped, and cut after
// maxLoggedNameLen characters. The client chooses these names before it
// has logged on. A name can be 64 KiB long and can contain a newline.
func logName(name string) string {
	n := 0
	for i := range name {
		if n == maxLoggedNameLen {
			return fmt.Sprintf("%q (cut after %d characters)", name[:i], maxLoggedNameLen)
		}
		n++
	}
	return strconv.Quote(name)
}

// parseMessageType validates the NTLMSSP signature and returns the
// MessageType field (see MS-NLMP 2.2.1).
func parseMessageType(raw []byte) (uint32, error) {
	if len(raw) < 12 || string(raw[:8]) != ntlmSignature {
		return 0, errors.New("Failed to parse NTLM Authorisation header: not an NTLMSSP message")
	}
	return binary.LittleEndian.Uint32(raw[8:12]), nil
}

// Close drops the unfinished handshake of session, if there is one. The
// gateway calls it when the client's connection is gone.
func (h *NTLMAuth) Close(session string) {
	if c, found := h.take(session); found {
		closeContext(c)
	}
}

// store registers c as the handshake of session and starts its timer.
func (h *NTLMAuth) store(session string, c Context) {
	p := &pendingHandshake{ctx: c}

	h.mu.Lock()
	old := h.pending[session]
	h.pending[session] = p
	// Started with the lock held, so that expire cannot run before the
	// handshake is registered.
	p.timer = time.AfterFunc(h.timeout, func() { h.expire(session, p) })
	h.mu.Unlock()

	// Two NEGOTIATEs for one session at the same time both find the
	// session free, so the second one to arrive here replaces the first.
	if old != nil {
		old.timer.Stop()
		closeContext(old.ctx)
	}
}

// take removes the handshake of session and returns its Context. The
// caller must close it.
func (h *NTLMAuth) take(session string) (Context, bool) {
	h.mu.Lock()
	p := h.pending[session]
	delete(h.pending, session)
	h.mu.Unlock()

	if p == nil {
		return nil, false
	}
	p.timer.Stop()
	return p.ctx, true
}

// expire drops p when its timer fires. A timer cannot always be stopped
// in time, so p is only removed while it is still the handshake of the
// session: a newer handshake of the same session must stay.
func (h *NTLMAuth) expire(session string, p *pendingHandshake) {
	h.mu.Lock()
	current := h.pending[session] == p
	if current {
		delete(h.pending, session)
	}
	h.mu.Unlock()

	if current {
		closeContext(p.ctx)
	}
}

// closeContext releases c without making the caller wait. Close may wait
// for a child process to exit, and the answer to the gateway must not be
// held up by that.
func closeContext(c Context) {
	go c.Close()
}
