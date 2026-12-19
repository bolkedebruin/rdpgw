package web

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
	"github.com/bolkedebruin/rdpgw/shared/auth"
)

// recordingAuthServer is an rdpgw-auth stand-in that records the sessions
// of the NTLM and NTLMClose calls it gets. It answers the first NTLM call
// of a session with a challenge and the second one with a result, unless
// fail is set.
type recordingAuthServer struct {
	auth.UnimplementedAuthenticateServer
	fail bool
	// hold, if set, keeps each NTLMClose call open until it is closed or
	// the caller gives up.
	hold chan struct{}

	mu     sync.Mutex
	ntlm   []string
	closed []string
	// givenUp counts the NTLMClose calls that the caller gave up on.
	givenUp int
}

func (f *recordingAuthServer) NTLM(_ context.Context, req *auth.NtlmRequest) (*auth.NtlmResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := 0
	for _, s := range f.ntlm {
		if s == req.Session {
			seen++
		}
	}
	f.ntlm = append(f.ntlm, req.Session)
	if f.fail {
		return nil, errors.New("backend failure")
	}
	if seen == 0 {
		return &auth.NtlmResponse{NtlmMessage: "Y2hhbGxlbmdl"}, nil
	}
	return &auth.NtlmResponse{Authenticated: true, Username: "alice"}, nil
}

func (f *recordingAuthServer) NTLMClose(ctx context.Context, req *auth.NtlmCloseRequest) (*auth.NtlmCloseResponse, error) {
	if f.hold != nil {
		select {
		case <-f.hold:
		case <-ctx.Done():
			f.mu.Lock()
			f.givenUp++
			f.mu.Unlock()
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = append(f.closed, req.Session)
	return &auth.NtlmCloseResponse{}, nil
}

func (f *recordingAuthServer) sessions() (ntlm, closed []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ntlm...), append([]string(nil), f.closed...)
}

// ntlmGateway is an HTTP server set up as main does: the NTLM handler in
// front of a handler that answers 200, with the connection hooks.
type ntlmGateway struct {
	addr string
	// gone receives every connection the server has let go of, after
	// the handler's ConnState hook has run for it.
	gone chan struct{}
	// handler is the NTLM handler of the server.
	handler *NTLMAuthHandler
}

func startNTLMGateway(t *testing.T, provider auth.AuthenticateServer, hooks bool) *ntlmGateway {
	t.Helper()
	socket := startAuthServer(t, provider)
	h := &NTLMAuthHandler{SocketAddress: socket, Timeout: 5, Unauthorized: newAuthMux().SetAuthenticate}
	g := &ntlmGateway{gone: make(chan struct{}, 16), handler: h}

	ntlm := h.NTLMAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// main puts an identity into every request before NTLM runs.
		ntlm(w, identity.AddToRequestCtx(identity.NewUser(), r))
	}))
	if hooks {
		srv.Config.ConnContext = h.ConnContext
	}
	srv.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if hooks {
			h.ConnState(c, state)
		}
		if state == http.StateClosed || state == http.StateHijacked {
			g.gone <- struct{}{}
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	g.addr = srv.Listener.Addr().String()
	return g
}

// ntlmClientConn is one client connection to the gateway.
type ntlmClientConn struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func (g *ntlmGateway) connect(t *testing.T) *ntlmClientConn {
	t.Helper()
	c, err := net.Dial("tcp", g.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &ntlmClientConn{t: t, conn: c, r: bufio.NewReader(c)}
}

// request sends one request, with an NTLM Authorization header if ntlm is
// set, and returns the status code of the answer.
func (c *ntlmClientConn) request(ntlm bool) int {
	c.t.Helper()
	req := "GET /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\n"
	if ntlm {
		req += "Authorization: NTLM TlRMTVNTUAAB\r\n"
	}
	if _, err := c.conn.Write([]byte(req + "\r\n")); err != nil {
		c.t.Fatal(err)
	}
	res, err := http.ReadResponse(c.r, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// closeAndWait closes the connection and waits until the server has
// noticed and has finished its call to the provider, if it made one.
func (c *ntlmClientConn) closeAndWait(g *ntlmGateway) {
	c.t.Helper()
	c.close(g)
	g.handler.closing.Wait()
}

// close closes the connection and waits until the server has noticed. The
// call to the provider can still run.
func (c *ntlmClientConn) close(g *ntlmGateway) {
	c.t.Helper()
	c.conn.Close()
	select {
	case <-g.gone:
	case <-time.After(5 * time.Second):
		c.t.Fatal("the server did not notice the closed connection")
	}
}

func TestNTLMCloseOnAbandonedHandshake(t *testing.T) {
	provider := &recordingAuthServer{}
	g := startNTLMGateway(t, provider, true)

	c := g.connect(t)
	if code := c.request(true); code != http.StatusUnauthorized {
		t.Fatalf("NEGOTIATE: status %d, want 401", code)
	}
	if _, closed := provider.sessions(); len(closed) != 0 {
		t.Fatalf("NTLMClose called while the connection is open: %v", closed)
	}
	c.closeAndWait(g)

	ntlm, closed := provider.sessions()
	if len(ntlm) != 1 || len(closed) != 1 || closed[0] != ntlm[0] {
		t.Fatalf("NTLM sessions %v, closed sessions %v: want one close for the session of the handshake", ntlm, closed)
	}
	if !strings.HasPrefix(ntlm[0], c.conn.LocalAddr().String()+"#") {
		t.Errorf("session %q does not start with the client address %s", ntlm[0], c.conn.LocalAddr())
	}
}

func TestNTLMSessionIsPerConnection(t *testing.T) {
	provider := &recordingAuthServer{}
	g := startNTLMGateway(t, provider, true)

	// Both messages of a handshake use the session of their connection.
	a := g.connect(t)
	a.request(true)
	if code := a.request(true); code != http.StatusOK {
		t.Fatalf("AUTHENTICATE: status %d, want 200", code)
	}
	b := g.connect(t)
	b.request(true)

	ntlm, _ := provider.sessions()
	if len(ntlm) != 3 || ntlm[0] != ntlm[1] {
		t.Fatalf("sessions %v: the two messages of one connection must share a session", ntlm)
	}
	if ntlm[2] == ntlm[0] {
		t.Errorf("two connections got the same session %q", ntlm[0])
	}
}

func TestNTLMNoCloseAfterCompletedHandshake(t *testing.T) {
	provider := &recordingAuthServer{}
	g := startNTLMGateway(t, provider, true)

	c := g.connect(t)
	c.request(true)
	if code := c.request(true); code != http.StatusOK {
		t.Fatalf("AUTHENTICATE: status %d, want 200", code)
	}
	c.closeAndWait(g)

	if _, closed := provider.sessions(); len(closed) != 0 {
		t.Errorf("NTLMClose called for a completed handshake: %v", closed)
	}
}

func TestNTLMNoCloseWithoutHandshake(t *testing.T) {
	provider := &recordingAuthServer{}
	g := startNTLMGateway(t, provider, true)

	// A connection that sends a request without NTLM, and one that
	// sends nothing at all.
	c := g.connect(t)
	c.request(false)
	c.closeAndWait(g)
	g.connect(t).closeAndWait(g)

	if ntlm, closed := provider.sessions(); len(ntlm) != 0 || len(closed) != 0 {
		t.Errorf("calls for connections without NTLM: NTLM %v, NTLMClose %v", ntlm, closed)
	}
}

// The provider may have started a handshake even if its answer was an
// error, or never arrived.
func TestNTLMCloseAfterFailedCall(t *testing.T) {
	provider := &recordingAuthServer{fail: true}
	g := startNTLMGateway(t, provider, true)

	c := g.connect(t)
	if code := c.request(true); code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", code)
	}
	c.closeAndWait(g)

	ntlm, closed := provider.sessions()
	if len(closed) != 1 || closed[0] != ntlm[0] {
		t.Errorf("NTLM sessions %v, closed sessions %v: want one close", ntlm, closed)
	}
}

// A provider that is slow to answer NTLMClose must not hold the goroutine
// of the connection.
func TestNTLMCloseDoesNotWaitForProvider(t *testing.T) {
	provider := &recordingAuthServer{hold: make(chan struct{})}
	g := startNTLMGateway(t, provider, true)

	c := g.connect(t)
	if code := c.request(true); code != http.StatusUnauthorized {
		t.Fatalf("NEGOTIATE: status %d, want 401", code)
	}
	// The server lets go of the connection while NTLMClose is still open.
	c.close(g)
	close(provider.hold)
	g.handler.closing.Wait()

	provider.mu.Lock()
	defer provider.mu.Unlock()
	if provider.givenUp != 0 || len(provider.closed) != 1 {
		t.Errorf("NTLMClose: %d answered, %d given up: the connection waited for the provider", len(provider.closed), provider.givenUp)
	}
}

// An rdpgw-auth without NTLMClose must not disturb the gateway.
func TestNTLMCloseUnimplemented(t *testing.T) {
	g := startNTLMGateway(t, &fakeAuthServer{ntlm: &auth.NtlmResponse{NtlmMessage: "Y2hhbGxlbmdl"}}, true)

	c := g.connect(t)
	if code := c.request(true); code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", code)
	}
	c.closeAndWait(g)
}

// Without the connection hooks the remote address is the session, as
// before, and nothing is reported.
func TestNTLMWithoutConnHooks(t *testing.T) {
	provider := &recordingAuthServer{}
	g := startNTLMGateway(t, provider, false)

	c := g.connect(t)
	c.request(true)
	c.closeAndWait(g)

	ntlm, closed := provider.sessions()
	if len(ntlm) != 1 || ntlm[0] != c.conn.LocalAddr().String() {
		t.Errorf("session %v, want the client address %s", ntlm, c.conn.LocalAddr())
	}
	if len(closed) != 0 {
		t.Errorf("NTLMClose called without connection hooks: %v", closed)
	}
}

// A client address can be reused by a later connection. The sessions of
// the two connections must still differ.
func TestNTLMSessionDiffersForSameAddress(t *testing.T) {
	h := &NTLMAuthHandler{}
	session := func() string {
		server, client := net.Pipe()
		defer server.Close()
		defer client.Close()
		ctx := h.ConnContext(context.Background(), server)
		return ctx.Value(ntlmConnKey{}).(*ntlmConn).session
	}
	first, second := session(), session()
	if first == second {
		t.Errorf("two connections from the same address share the session %q", first)
	}
}
