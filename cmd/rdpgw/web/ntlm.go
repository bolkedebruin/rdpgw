package web

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
	"github.com/bolkedebruin/rdpgw/shared/auth"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type NTLMAuthHandler struct {
	SocketAddress string
	Timeout       int
	// Unauthorized answers a request that needs (new) credentials with a 401
	// listing the enabled authentication methods. Set it to
	// AuthMux.SetAuthenticate so the offers match those of the initial 401.
	// When nil, only NTLM and Negotiate are offered.
	Unauthorized http.HandlerFunc
}

func (h *NTLMAuthHandler) NTLMAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scheme, token, err := ntlmToken(r)
		if err != nil {
			log.Printf("Failed parsing auth header: %s", err)
			h.unauthorized(w, r)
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

func (h *NTLMAuthHandler) unauthorized(w http.ResponseWriter, r *http.Request) {
	if h.Unauthorized != nil {
		h.Unauthorized(w, r)
		return
	}
	w.Header().Add("WWW-Authenticate", SchemeNTLM)
	w.Header().Add("WWW-Authenticate", SchemeNegotiate)
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}

func (h *NTLMAuthHandler) authenticate(w http.ResponseWriter, r *http.Request, scheme string, authorisationEncoded string) (authenticated bool, username string) {
	if h.SocketAddress == "" {
		return false, ""
	}

	ctx := r.Context()

	conn, err := grpc.Dial(h.SocketAddress, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return net.Dial(protocolGrpc, addr)
		}))
	if err != nil {
		log.Printf("Cannot reach authentication provider: %s", err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return false, ""
	}
	defer conn.Close()

	c := auth.NewAuthenticateClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*time.Duration(h.Timeout))
	defer cancel()

	req := &auth.NtlmRequest{Session: r.RemoteAddr, NtlmMessage: authorisationEncoded}
	res, err := c.NTLM(ctx, req)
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
		h.unauthorized(w, r)
		return false, ""
	}

	return res.Authenticated, res.Username
}
