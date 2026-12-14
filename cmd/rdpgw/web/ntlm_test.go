package web

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/bolkedebruin/rdpgw/shared/auth"
	"google.golang.org/grpc"
)

// TestNtlmTokenShortHeader asserts that ntlmToken tolerates Authorization
// header values shorter than the schemes it tests for. The header value is
// attacker-controlled, so a short value must surface as an error rather
// than a slice-bounds panic that crashes the worker.
func TestNtlmTokenShortHeader(t *testing.T) {
	cases := []struct {
		name   string
		header string
		set    bool
	}{
		{"missing", "", false},
		{"empty", "", true},
		{"three chars", "abc", true},
		{"four chars", "NTLM", true},
		{"NTLM with only a space", "NTLM ", true},
		{"five chars not NTLM prefix", "abcde", true},
		{"nine chars Negotiate without trailing space", "Negotiate", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			if tc.set {
				req.Header.Set("Authorization", tc.header)
			}

			defer func() {
				if r := recover(); r != nil {
					t.Errorf("ntlmToken panicked on Authorization=%q: %v", tc.header, r)
				}
			}()
			if _, _, err := ntlmToken(req); err == nil {
				t.Errorf("expected error for Authorization=%q, got nil", tc.header)
			}
		})
	}
}

func TestNtlmToken(t *testing.T) {
	for _, scheme := range []string{SchemeNTLM, SchemeNegotiate} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", scheme+" TlRMTVNTUAAB")
		gotScheme, token, err := ntlmToken(req)
		if err != nil || gotScheme != scheme || token != "TlRMTVNTUAAB" {
			t.Errorf("ntlmToken(%s) = %q, %q, %v", scheme, gotScheme, token, err)
		}
	}
}

// fakeAuthServer is an rdpgw-auth stand-in that answers every request with
// the configured responses.
type fakeAuthServer struct {
	auth.UnimplementedAuthenticateServer
	ntlm  *auth.NtlmResponse
	basic *auth.AuthResponse
}

func (f *fakeAuthServer) NTLM(context.Context, *auth.NtlmRequest) (*auth.NtlmResponse, error) {
	return f.ntlm, nil
}

func (f *fakeAuthServer) Authenticate(context.Context, *auth.UserPass) (*auth.AuthResponse, error) {
	return f.basic, nil
}

// startFakeAuthServer serves f on a unix socket and returns its path.
func startFakeAuthServer(t *testing.T, f *fakeAuthServer) string {
	t.Helper()
	return startAuthServer(t, f)
}

// startAuthServer serves f on a unix socket and returns its path.
func startAuthServer(t *testing.T, f auth.AuthenticateServer) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "auth.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := grpc.NewServer()
	auth.RegisterAuthenticateServer(s, f)
	go s.Serve(l)
	t.Cleanup(s.Stop)
	return socket
}

// newAuthMux returns an AuthMux with NTLM and Basic enabled, as main does.
func newAuthMux() *AuthMux {
	a := NewAuthMux()
	a.RegisterNTLM()
	a.RegisterBasic()
	return a
}

func notCalled(t *testing.T) http.HandlerFunc {
	return func(http.ResponseWriter, *http.Request) {
		t.Error("next handler called for an unauthenticated request")
	}
}

// A request that needs new credentials gets the same offers as the initial
// 401: the Windows App is not offered Negotiate, and Basic is offered when
// it is enabled.
func TestNTLMAuthUnauthorizedUsesAuthMux(t *testing.T) {
	socket := startFakeAuthServer(t, &fakeAuthServer{ntlm: &auth.NtlmResponse{Authenticated: false}})
	h := &NTLMAuthHandler{SocketAddress: socket, Timeout: 5, Unauthorized: newAuthMux().SetAuthenticate}

	cases := []struct {
		name   string
		header string
		binary bool
		want   []string
	}{
		{"failed login, Windows App", "NTLM TlRMTVNTUAAD", true, []string{SchemeNTLM, BasicOffer}},
		{"failed login, other client", "NTLM TlRMTVNTUAAD", false, []string{SchemeNTLM, SchemeNegotiate, BasicOffer}},
		{"bad header, Windows App", "NTLM", true, []string{SchemeNTLM, BasicOffer}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/remoteDesktopGateway/", nil)
			req.Header.Set("Authorization", tc.header)
			if tc.binary {
				req.Header.Set("Sec-WebSocket-Protocol", "binary")
			}
			rec := httptest.NewRecorder()
			h.NTLMAuth(notCalled(t))(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if got := rec.Header().Values("WWW-Authenticate"); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tc.want)
			}
		})
	}
}

// The NTLM challenge is sent back under the scheme the client used.
func TestNTLMAuthChallengeEchoesScheme(t *testing.T) {
	socket := startFakeAuthServer(t, &fakeAuthServer{ntlm: &auth.NtlmResponse{NtlmMessage: "TlRMTVNTUAAC"}})
	h := &NTLMAuthHandler{SocketAddress: socket, Timeout: 5, Unauthorized: newAuthMux().SetAuthenticate}

	for _, scheme := range []string{SchemeNTLM, SchemeNegotiate} {
		req := httptest.NewRequest("GET", "/remoteDesktopGateway/", nil)
		req.Header.Set("Authorization", scheme+" TlRMTVNTUAAB")
		rec := httptest.NewRecorder()
		h.NTLMAuth(notCalled(t))(rec, req)

		want := []string{scheme + " TlRMTVNTUAAC"}
		if got := rec.Header().Values("WWW-Authenticate"); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: WWW-Authenticate = %q, want %q", scheme, got, want)
		}
	}
}

// A failed Basic login also gets the offers of the initial 401.
func TestBasicAuthUnauthorizedUsesAuthMux(t *testing.T) {
	socket := startFakeAuthServer(t, &fakeAuthServer{basic: &auth.AuthResponse{Authenticated: false}})
	h := &BasicAuthHandler{SocketAddress: socket, Timeout: 5, Unauthorized: newAuthMux().SetAuthenticate}

	req := httptest.NewRequest("GET", "/remoteDesktopGateway/", nil)
	req.SetBasicAuth("alice", "wrong")
	req.Header.Set("Sec-WebSocket-Protocol", "binary")
	rec := httptest.NewRecorder()
	h.BasicAuth(notCalled(t))(rec, req)

	want := []string{SchemeNTLM, BasicOffer}
	if got := rec.Header().Values("WWW-Authenticate"); !reflect.DeepEqual(got, want) {
		t.Errorf("WWW-Authenticate = %q, want %q", got, want)
	}
}
