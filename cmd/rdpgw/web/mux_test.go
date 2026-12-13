package web

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestAuthMuxSetAuthenticate(t *testing.T) {
	cases := []struct {
		name     string
		ntlm     bool
		basic    bool
		kerberos bool
		binary   bool
		want     []string
	}{
		{"NTLM, regular client", true, false, false, false, []string{"NTLM", "Negotiate"}},
		{"NTLM, binary client", true, false, false, true, []string{"NTLM"}},
		{"NTLM+Basic, regular client", true, true, false, false, []string{"NTLM", "Negotiate", BasicOffer}},
		{"NTLM+Basic, binary client", true, true, false, true, []string{"NTLM", BasicOffer}},
		{"Basic, binary client", false, true, false, true, []string{BasicOffer}},
		{"Kerberos, binary client", false, false, true, true, []string{"Negotiate"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := NewAuthMux()
			if tc.ntlm {
				a.RegisterNTLM()
			}
			if tc.basic {
				a.RegisterBasic()
			}
			if tc.kerberos {
				a.RegisterKerberos()
			}

			req := httptest.NewRequest("GET", "/remoteDesktopGateway/", nil)
			if tc.binary {
				req.Header.Set("Sec-WebSocket-Protocol", "binary")
			}
			rec := httptest.NewRecorder()
			a.SetAuthenticate(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
			if got := rec.Header().Values("WWW-Authenticate"); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAuthScheme(t *testing.T) {
	cases := []struct {
		scheme string
		header string
		want   bool
	}{
		{"NTLM", "NTLM TlRMTVNTUAABAAAA", true},
		{"NTLM", "NTLM", true},
		{"NTLM", "Negotiate TlRMTVNTUAABAAAA", false},
		// base64 of a Basic credential can contain "NTLM"
		{"NTLM", "Basic dXNlcjpOVExNcGFzcw==NTLM", false},
		{"Basic", "Basic dXNlcjpwYXNz", true},
		{"Basic", "NTLM QmFzaWMgdG9rZW4=Basic", false},
		{"Negotiate", "Negotiate YIIGhgYGKwYBBQUCoIIGejCCBnagMDAuBgkqhkiC9xIBAgIG", true},
		{"Negotiate", "NegotiateX abc", false},
		{"Negotiate", "", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest("GET", "/remoteDesktopGateway/", nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		if got := AuthScheme(tc.scheme)(req, nil); got != tc.want {
			t.Errorf("AuthScheme(%q) on %q = %v, want %v", tc.scheme, tc.header, got, tc.want)
		}
	}
}

func TestAuthToken(t *testing.T) {
	cases := []struct {
		header    string
		scheme    string
		wantToken string
		wantOK    bool
	}{
		{"NTLM TlRMTVNTUAAB", SchemeNTLM, "TlRMTVNTUAAB", true},
		{"NTLM  TlRMTVNTUAAB ", SchemeNTLM, "TlRMTVNTUAAB", true},
		{"NTLM", SchemeNTLM, "", true},
		{"Negotiate TlRMTVNTUAAB", SchemeNTLM, "", false},
		{"Negotiate TlRMTVNTUAAB", SchemeNegotiate, "TlRMTVNTUAAB", true},
		{"Basic dXNlcjpwYXNz", SchemeBasic, "dXNlcjpwYXNz", true},
		{"", SchemeNTLM, "", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		token, ok := authToken(req, tc.scheme)
		if token != tc.wantToken || ok != tc.wantOK {
			t.Errorf("authToken(%q, %q) = %q, %v; want %q, %v", tc.header, tc.scheme, token, ok, tc.wantToken, tc.wantOK)
		}
	}
}
