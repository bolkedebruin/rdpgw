package web

import (
	"net/http"
	"strings"

	"github.com/gorilla/mux"
)

type AuthHeader struct {
	header    string
	condition func(*http.Request) bool
}

type AuthMux struct {
	headers []AuthHeader
}

func NewAuthMux() *AuthMux {
	return &AuthMux{}
}

// Register adds authentication methods with optional condition function
func (a *AuthMux) Register(headers []string, condition func(*http.Request) bool) {
	for _, header := range headers {
		a.headers = append(a.headers, AuthHeader{
			header:    header,
			condition: condition,
		})
	}
}

func (a *AuthMux) SetAuthenticate(w http.ResponseWriter, r *http.Request) {
	for _, authHeader := range a.headers {
		// If condition is nil or condition returns true, add the header
		if authHeader.condition == nil || authHeader.condition(r) {
			w.Header().Add("WWW-Authenticate", authHeader.header)
		}
	}
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}

func NoAuthz(r *http.Request, rm *mux.RouteMatch) bool {
	return r.Header.Get("Authorization") == ""
}

// Authorization schemes, as used in the Authorization and WWW-Authenticate
// headers.
const (
	SchemeNTLM      = "NTLM"
	SchemeNegotiate = "Negotiate"
	SchemeBasic     = "Basic"

	// BasicOffer is the WWW-Authenticate value for Basic authentication.
	BasicOffer = `Basic realm="restricted", charset="UTF-8"`
)

// isWindowsAppClient reports whether the request comes from the Windows App
// (iOS, Android, macOS), which always connects with
// Sec-WebSocket-Protocol: binary.
func isWindowsAppClient(r *http.Request) bool {
	return r.Header.Get("Sec-WebSocket-Protocol") == "binary"
}

// RegisterNTLM registers the NTLM authentication offers. The Windows App is
// offered plain NTLM only; other clients get both NTLM and Negotiate.
func (a *AuthMux) RegisterNTLM() {
	a.Register([]string{SchemeNTLM, SchemeNegotiate}, func(r *http.Request) bool { return !isWindowsAppClient(r) })
	a.Register([]string{SchemeNTLM}, isWindowsAppClient)
}

// RegisterBasic registers the Basic authentication offer.
func (a *AuthMux) RegisterBasic() {
	a.Register([]string{BasicOffer}, nil)
}

// RegisterKerberos registers the Kerberos (SPNEGO) authentication offer.
func (a *AuthMux) RegisterKerberos() {
	a.Register([]string{SchemeNegotiate}, nil)
}

// authToken returns the credentials that follow scheme in the request's
// Authorization header. ok is false when the header uses another scheme.
// Only the scheme name is compared, so a token that happens to contain
// another scheme's name does not match.
func authToken(r *http.Request, scheme string) (token string, ok bool) {
	h := r.Header.Get("Authorization")
	if h == scheme {
		return "", true
	}
	if rest, found := strings.CutPrefix(h, scheme+" "); found {
		return strings.TrimSpace(rest), true
	}
	return "", false
}

// AuthScheme matches requests whose Authorization header uses the given
// scheme, e.g. "NTLM <token>".
func AuthScheme(scheme string) mux.MatcherFunc {
	return func(r *http.Request, _ *mux.RouteMatch) bool {
		_, ok := authToken(r, scheme)
		return ok
	}
}
