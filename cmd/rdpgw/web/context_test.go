package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
)

// TestEnrichContextXForwardedForRequiresTrustedProxy asserts that the
// X-Forwarded-For header is only honored when the request arrives from a
// configured trusted proxy. A direct caller can otherwise set XFF to any
// value, taking control of the AttrClientIp attribute that downstream
// session-binding logic compares against.
func TestEnrichContextXForwardedForRequiresTrustedProxy(t *testing.T) {
	cases := []struct {
		name           string
		trustedProxies []string
		remoteAddr     string
		xff            string
		wantClientIp   string
	}{
		{
			name:           "untrusted remote with no XFF uses RemoteAddr",
			trustedProxies: nil,
			remoteAddr:     "198.51.100.7:5678",
			xff:            "",
			wantClientIp:   "198.51.100.7",
		},
		{
			name:           "untrusted remote with XFF still uses RemoteAddr",
			trustedProxies: nil,
			remoteAddr:     "198.51.100.7:5678",
			xff:            "10.20.30.40",
			wantClientIp:   "198.51.100.7",
		},
		{
			name:           "untrusted remote outside allow-list with XFF uses RemoteAddr",
			trustedProxies: []string{"10.0.0.0/8"},
			remoteAddr:     "198.51.100.7:5678",
			xff:            "10.20.30.40",
			wantClientIp:   "198.51.100.7",
		},
		{
			name:           "trusted remote with XFF honors first XFF entry",
			trustedProxies: []string{"10.0.0.0/8"},
			remoteAddr:     "10.1.2.3:5678",
			xff:            "203.0.113.42, 10.99.0.1",
			wantClientIp:   "203.0.113.42",
		},
		{
			name:           "trusted remote without XFF uses RemoteAddr",
			trustedProxies: []string{"10.0.0.0/8"},
			remoteAddr:     "10.1.2.3:5678",
			xff:            "",
			wantClientIp:   "10.1.2.3",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			InitTrustedProxies(tc.trustedProxies)
			t.Cleanup(func() { InitTrustedProxies(nil) })

			var captured identity.Identity
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				captured = identity.FromRequestCtx(r)
				w.WriteHeader(http.StatusOK)
			})
			h := EnrichContext(next)

			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}

			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)

			if captured == nil {
				t.Fatal("middleware did not store an identity in the request context")
			}
			got, _ := captured.GetAttribute(identity.AttrClientIp).(string)
			if got != tc.wantClientIp {
				t.Errorf("AttrClientIp = %q, want %q (remoteAddr=%q xff=%q trusted=%v)",
					got, tc.wantClientIp, tc.remoteAddr, tc.xff, tc.trustedProxies)
			}
		})
	}
}

func TestClientAddressFromForwardedFor(t *testing.T) {
	InitTrustedProxies([]string{"10.0.0.0/8", "2001:db8:1::/48"})
	t.Cleanup(func() { InitTrustedProxies(nil) })

	cases := []struct {
		name         string
		remoteAddr   string
		xff          []string
		wantClientIp string
		wantProxies  []string
	}{
		{
			name:         "proxy appends to a value the client sent",
			remoteAddr:   "10.1.2.3:5678",
			xff:          []string{"192.0.2.99, 203.0.113.42"},
			wantClientIp: "203.0.113.42",
		},
		{
			name:         "proxy adds a second header after the client's",
			remoteAddr:   "10.1.2.3:5678",
			xff:          []string{"192.0.2.99", "203.0.113.42"},
			wantClientIp: "203.0.113.42",
		},
		{
			name:         "chain of trusted proxies",
			remoteAddr:   "10.1.2.3:5678",
			xff:          []string{"192.0.2.99, 203.0.113.42, 10.9.9.9, 10.8.8.8"},
			wantClientIp: "203.0.113.42",
			wantProxies:  []string{"10.9.9.9", "10.8.8.8"},
		},
		{
			name:         "ipv6 client behind ipv6 proxy",
			remoteAddr:   "[2001:db8:1::5]:443",
			xff:          []string{"2001:db8:2::7, 2001:db8:1::6"},
			wantClientIp: "2001:db8:2::7",
			wantProxies:  []string{"2001:db8:1::6"},
		},
		{
			name:         "only trusted addresses",
			remoteAddr:   "10.1.2.3:5678",
			xff:          []string{"10.4.4.4, 10.5.5.5"},
			wantClientIp: "10.4.4.4",
			wantProxies:  []string{"10.5.5.5"},
		},
		{
			name:         "empty entries are skipped",
			remoteAddr:   "10.1.2.3:5678",
			xff:          []string{" , 203.0.113.42 ,"},
			wantClientIp: "203.0.113.42",
		},
		{
			name:         "untrusted remote ignores the header",
			remoteAddr:   "198.51.100.7:5678",
			xff:          []string{"203.0.113.42"},
			wantClientIp: "198.51.100.7",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, proxies := clientAddress(tc.remoteAddr, tc.xff)
			if ip != tc.wantClientIp {
				t.Errorf("client ip = %q, want %q", ip, tc.wantClientIp)
			}
			if fmt.Sprint(proxies) != fmt.Sprint(tc.wantProxies) {
				t.Errorf("proxies = %v, want %v", proxies, tc.wantProxies)
			}
		})
	}
}
