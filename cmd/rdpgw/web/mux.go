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

// isWindowsAppClient reports whether the request comes from the Windows App
// (iOS, Android, macOS), which always connects with
// Sec-WebSocket-Protocol: binary.
func isWindowsAppClient(r *http.Request) bool {
	return r.Header.Get("Sec-WebSocket-Protocol") == "binary"
}

// RegisterNTLM registers the NTLM authentication offers. The Windows App is
// offered plain NTLM only; other clients get both NTLM and Negotiate.
func (a *AuthMux) RegisterNTLM() {
	a.Register([]string{`NTLM`, `Negotiate`}, func(r *http.Request) bool { return !isWindowsAppClient(r) })
	a.Register([]string{`NTLM`}, isWindowsAppClient)
}

// AuthScheme matches requests whose Authorization header uses the given
// scheme, e.g. "NTLM <token>". Only the scheme name is compared, so a token
// that happens to contain another scheme's name does not match.
func AuthScheme(scheme string) mux.MatcherFunc {
	return func(r *http.Request, _ *mux.RouteMatch) bool {
		h := r.Header.Get("Authorization")
		return h == scheme || strings.HasPrefix(h, scheme+" ")
	}
}
