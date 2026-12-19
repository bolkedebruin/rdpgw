package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
	"github.com/bolkedebruin/rdpgw/shared/auth"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type NTLMAuthHandler struct {
	SocketAddress string
	Timeout       int
	// Unauthorized answers a request that needs (new) credentials with a 401
	// listing the enabled authentication methods. Required: set it to
	// AuthMux.SetAuthenticate so the offers match those of the initial 401.
	Unauthorized http.HandlerFunc

	// connections numbers the client connections, see ConnContext.
	connections atomic.Uint64
	// pending holds the connections with an NTLM handshake that the
	// authentication provider may still be waiting on, by net.Conn.
	pending sync.Map
	// closing counts the calls of closeSession that still run.
	closing sync.WaitGroup
}

// ntlmCloseTimeout bounds the call that tells the authentication provider
// that a connection with an unfinished handshake is gone.
const ntlmCloseTimeout = time.Second

type ntlmConnKey struct{}

// ntlmConn is the NTLM state of one client connection.
type ntlmConn struct {
	conn net.Conn
	// session identifies the connection to the authentication provider.
	// It is unique per connection: the remote address alone can be
	// reused by a later connection while the provider still holds the
	// handshake of this one.
	session string
}

// ConnContext is to be used as http.Server.ConnContext. It gives every
// client connection its own NTLM session. NTLM authenticates a
// connection, so the handshake belongs to the connection it started on.
func (h *NTLMAuthHandler) ConnContext(ctx context.Context, c net.Conn) context.Context {
	nc := &ntlmConn{
		conn:    c,
		session: fmt.Sprintf("%s#%d", c.RemoteAddr(), h.connections.Add(1)),
	}
	return context.WithValue(ctx, ntlmConnKey{}, nc)
}

// ConnState is to be used as http.Server.ConnState. When a connection goes
// away in the middle of an NTLM handshake, it tells the authentication
// provider, which can then release what it holds for that handshake
// instead of waiting for it to expire.
//
// The call to the provider runs in its own goroutine. The server calls
// ConnState on the goroutine of the connection, and for a hijacked
// connection in the middle of the request, so a slow provider must not
// hold it. The order of the calls does not matter: a session belongs to
// one connection, and no later connection uses it again.
func (h *NTLMAuthHandler) ConnState(c net.Conn, state http.ConnState) {
	if state != http.StateClosed && state != http.StateHijacked {
		return
	}
	nc, found := h.pending.LoadAndDelete(c)
	if !found {
		return
	}
	session := nc.(*ntlmConn).session
	h.closing.Go(func() { h.closeSession(session) })
}

func (h *NTLMAuthHandler) closeSession(session string) {
	conn, err := dialAuthProvider(h.SocketAddress)
	if err != nil {
		log.Printf("Cannot reach authentication provider: %s", err)
		return
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), ntlmCloseTimeout)
	defer cancel()
	_, err = auth.NewAuthenticateClient(conn).NTLMClose(ctx, &auth.NtlmCloseRequest{Session: session})
	// An authentication provider from before NTLMClose existed lets the
	// handshake expire on its own.
	if err != nil && status.Code(err) != codes.Unimplemented {
		log.Printf("Error closing NTLM session %s: %s", session, err)
	}
}

func (h *NTLMAuthHandler) NTLMAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scheme, token, err := ntlmToken(r)
		if err != nil {
			log.Printf("Failed parsing auth header: %s", err)
			h.Unauthorized(w, r)
			return
		}

		authenticated, username := h.authenticate(w, r, scheme, token)

		if authenticated {
			log.Printf("NTLM: User %s authenticated", username)
			id := identity.FromRequestCtx(r)
			id.SetUserName(username)
			id.SetAuthenticated(true)
			id.SetAuthTime(time.Now())
			next.ServeHTTP(w, identity.AddToRequestCtx(id, r))
		}
	}
}

// ntlmToken returns the scheme (NTLM or Negotiate) and the NTLM message of
// the request's Authorization header.
func ntlmToken(r *http.Request) (scheme string, token string, err error) {
	for _, scheme := range []string{SchemeNTLM, SchemeNegotiate} {
		if token, ok := authToken(r, scheme); ok && token != "" {
			return scheme, token, nil
		}
	}
	return "", "", errors.New("Invalid NTLM Authorisation header")
}

func (h *NTLMAuthHandler) authenticate(w http.ResponseWriter, r *http.Request, scheme string, authorisationEncoded string) (authenticated bool, username string) {
	if h.SocketAddress == "" {
		return false, ""
	}

	conn, err := dialAuthProvider(h.SocketAddress)
	if err != nil {
		log.Printf("Cannot reach authentication provider: %s", err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return false, ""
	}
	defer conn.Close()

	c := auth.NewAuthenticateClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*time.Duration(h.Timeout))
	defer cancel()

	// Without ConnContext the remote address is the session and nothing
	// reports a closed connection: unfinished handshakes then expire.
	session := r.RemoteAddr
	nc, tracked := r.Context().Value(ntlmConnKey{}).(*ntlmConn)
	if tracked {
		session = nc.session
		// Registered before the call: a handshake may have been started
		// even if the call fails or times out here.
		h.pending.Store(nc.conn, nc)
	}

	req := &auth.NtlmRequest{Session: session, NtlmMessage: authorisationEncoded}
	res, err := c.NTLM(ctx, req)
	if tracked && err == nil && res.NtlmMessage == "" {
		// An answer without a challenge ends the handshake.
		h.pending.Delete(nc.conn)
	}
	if err != nil {
		log.Printf("Error talking to authentication provider: %s", err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return false, ""
	}

	if res.NtlmMessage != "" {
		log.Printf("Sending NTLM challenge")
		w.Header().Add("WWW-Authenticate", scheme+" "+res.NtlmMessage)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return false, ""
	}

	if !res.Authenticated {
		h.Unauthorized(w, r)
		return false, ""
	}

	return res.Authenticated, res.Username
}
