package protocol

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/clientip"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
	"github.com/patrickmn/go-cache"
)

func TestHeaderHasToken(t *testing.T) {
	cases := []struct {
		name   string
		values []string
		token  string
		want   bool
	}{
		{"exact match", []string{"upgrade"}, "upgrade", true},
		{"case insensitive value", []string{"Upgrade"}, "upgrade", true},
		{"case insensitive token", []string{"upgrade"}, "UPGRADE", true},
		{"token inside comma list", []string{"keep-alive, Upgrade"}, "upgrade", true},
		{"token with surrounding whitespace", []string{" keep-alive ,\tupgrade\t"}, "upgrade", true},
		{"not present", []string{"keep-alive"}, "upgrade", false},
		{"empty header", nil, "upgrade", false},
		{"substring must not match", []string{"upgrader"}, "upgrade", false},
		{"multiple header values", []string{"keep-alive", "Upgrade"}, "upgrade", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.values {
				h.Add("X-Test", v)
			}
			if got := headerHasToken(h, "X-Test", tc.token); got != tc.want {
				t.Errorf("headerHasToken(%v, %q) = %v, want %v", tc.values, tc.token, got, tc.want)
			}
		})
	}
}

// newGatewayTestServer starts an httptest server that injects a minimal
// identity into the request context so HandleGatewayProtocol's downstream
// code can run without panicking.
func newGatewayTestServer(t *testing.T, gw *Gateway) *httptest.Server {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := identity.NewUser()
		id.SetAttribute(identity.AttrRemoteAddr, "127.0.0.1:0")
		id.SetAttribute(identity.AttrClientIp, "127.0.0.1")
		r = identity.AddToRequestCtx(id, r)
		gw.HandleGatewayProtocol(w, r)
	})
	return httptest.NewServer(handler)
}

// TestHandleGatewayProtocolRouting drives HandleGatewayProtocol over a real
// TCP connection to verify the Connection/Upgrade header detection picks
// the right sub-handler. Using raw TCP is necessary because the legacy
// branch hijacks the connection and the websocket branch speaks 101
// Switching Protocols, neither of which plays nicely with net/http's
// standard client.
func TestHandleGatewayProtocolRouting(t *testing.T) {
	srv := newGatewayTestServer(t, &Gateway{})
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")

	cases := []struct {
		name           string
		connectionID   string
		request        string
		wantStatusLine string
	}{
		{
			name:         "RDG_OUT_DATA without upgrade headers routes to legacy",
			connectionID: "test-legacy",
			request: "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n" +
				"Host: " + addr + "\r\n" +
				"Rdg-Connection-Id: test-legacy\r\n" +
				"\r\n",
			wantStatusLine: "HTTP/1.1 200 OK",
		},
		{
			name:         "RDG_OUT_DATA with upgrade headers routes to websocket",
			connectionID: "test-ws",
			request: "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n" +
				"Host: " + addr + "\r\n" +
				"Rdg-Connection-Id: test-ws\r\n" +
				"Connection: Upgrade\r\n" +
				"Upgrade: websocket\r\n" +
				"Sec-WebSocket-Version: 13\r\n" +
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
				"\r\n",
			wantStatusLine: "HTTP/1.1 101 Switching Protocols",
		},
		{
			name:         "RDG_OUT_DATA with Connection token list still routes to websocket",
			connectionID: "test-ws-list",
			request: "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n" +
				"Host: " + addr + "\r\n" +
				"Rdg-Connection-Id: test-ws-list\r\n" +
				"Connection: keep-alive, Upgrade\r\n" +
				"Upgrade: websocket\r\n" +
				"Sec-WebSocket-Version: 13\r\n" +
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
				"\r\n",
			wantStatusLine: "HTTP/1.1 101 Switching Protocols",
		},
		{
			name:         "RDG_OUT_DATA with partially matching headers routes to legacy",
			connectionID: "test-partial",
			request: "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n" +
				"Host: " + addr + "\r\n" +
				"Rdg-Connection-Id: test-partial\r\n" +
				"Connection: Upgrade\r\n" +
				"\r\n",
			wantStatusLine: "HTTP/1.1 200 OK",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c.Delete(tc.connectionID)
			t.Cleanup(func() { c.Delete(tc.connectionID) })

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()

			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}
			if _, err := conn.Write([]byte(tc.request)); err != nil {
				t.Fatalf("write: %v", err)
			}

			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil {
				t.Fatalf("read status line: %v", err)
			}
			line = strings.TrimRight(line, "\r\n")
			if line != tc.wantStatusLine {
				t.Errorf("status line = %q, want %q", line, tc.wantStatusLine)
			}
		})
	}
}

// TestTunnelOwnershipEnforced asserts that an Rdg-Connection-Id which already
// has a cached tunnel cannot be reused by a different identity. The connection
// id travels in plain HTTP headers, so a client that learns or guesses one
// must not be able to attach to the original tunnel — the cache is for
// matching the two halves of the same client's session, not for authorizing
// access.
func TestTunnelOwnershipEnforced(t *testing.T) {
	connId := "shared-connid-ownership"

	aliceID := identity.NewUser()
	aliceID.SetUserName("alice")
	aliceID.SetAttribute(identity.AttrRemoteAddr, "10.1.1.1:1234")
	aliceID.SetAttribute(identity.AttrClientIp, "10.1.1.1")
	c.Set(connId, &Tunnel{
		RDGId:      connId,
		RemoteAddr: "10.1.1.1:1234",
		User:       aliceID,
	}, cache.DefaultExpiration)
	defer c.Delete(connId)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bob := identity.NewUser()
		bob.SetUserName("bob")
		bob.SetAttribute(identity.AttrRemoteAddr, "10.2.2.2:5678")
		bob.SetAttribute(identity.AttrClientIp, "10.2.2.2")
		r = identity.AddToRequestCtx(bob, r)
		(&Gateway{}).HandleGatewayProtocol(w, r)
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	req := "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Rdg-Connection-Id: " + connId + "\r\n" +
		"\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write: %v", err)
	}

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	line = strings.TrimRight(line, "\r\n")

	if strings.HasPrefix(line, "HTTP/1.1 2") {
		t.Fatalf("a different identity attached to a cached tunnel via Rdg-Connection-Id (status %q); the header was treated as authorization", line)
	}
}

func TestTunnelOwnerMatches(t *testing.T) {
	user := func(name, ip string) identity.Identity {
		u := identity.NewUser()
		u.SetUserName(name)
		if ip != "" {
			u.SetAttribute(identity.AttrClientIp, ip)
		}
		return u
	}
	cases := []struct {
		name      string
		cached    identity.Identity
		req       identity.Identity
		tokenAuth bool
		want      bool
	}{
		{"same user and ip", user("alice", "192.0.2.1"), user("alice", "192.0.2.1"), false, true},
		{"other user", user("alice", "192.0.2.1"), user("bob", "192.0.2.1"), true, false},
		{"other ip", user("alice", "192.0.2.1"), user("alice", "192.0.2.2"), true, false},
		{"no ip", user("alice", ""), user("alice", ""), true, false},
		{"no user names, token auth", user("", "192.0.2.1"), user("", "192.0.2.1"), true, true},
		{"no user names, no token auth", user("", "192.0.2.1"), user("", "192.0.2.1"), false, false},
		{"no user names, other ip", user("", "192.0.2.1"), user("", "192.0.2.2"), true, false},
		{"named tunnel, request without name", user("alice", "192.0.2.1"), user("", "192.0.2.1"), true, false},
		{"tunnel without name, named request", user("", "192.0.2.1"), user("alice", "192.0.2.1"), true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tunnelOwnerMatches(&Tunnel{User: tc.cached}, tc.req, tc.tokenAuth)
			if got != tc.want {
				t.Errorf("tunnelOwnerMatches = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestTunnelOwnerMatchesClientIPPrefix asserts that the two halves of a
// session are paired by exact client ip by default and by network prefix when
// one is configured, since both halves can leave a CGNAT pool from different
// addresses.
func TestTunnelOwnerMatchesClientIPPrefix(t *testing.T) {
	cases := []struct {
		name      string
		v4        int
		cachedIp  string
		reqIp     string
		reqUser   string
		wantMatch bool
	}{
		{"same ip", 0, "203.0.113.10", "203.0.113.10", "alice", true},
		{"same /24 without prefix", 0, "203.0.113.10", "203.0.113.20", "alice", false},
		{"same /24 with prefix", 24, "203.0.113.10", "203.0.113.20", "alice", true},
		{"different /24 with prefix", 24, "203.0.113.10", "198.51.100.10", "alice", false},
		{"other user in same /24", 24, "203.0.113.10", "203.0.113.20", "bob", false},
		{"no cached ip", 24, "", "203.0.113.20", "alice", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old := clientip.PrefixV4
			clientip.PrefixV4 = tc.v4
			defer func() { clientip.PrefixV4 = old }()

			owner := identity.NewUser()
			owner.SetUserName("alice")
			owner.SetAttribute(identity.AttrClientIp, tc.cachedIp)
			req := identity.NewUser()
			req.SetUserName(tc.reqUser)
			req.SetAttribute(identity.AttrClientIp, tc.reqIp)

			if got := tunnelOwnerMatches(&Tunnel{User: owner}, req, false); got != tc.wantMatch {
				t.Errorf("tunnelOwnerMatches = %v, want %v", got, tc.wantMatch)
			}
		})
	}
}
