package security

import (
	"context"
	"net"
	"strconv"
	"testing"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/protocol"
)

func TestDestinationPolicy(t *testing.T) {
	cases := []struct {
		name   string
		policy DestinationPolicy
		host   string
		ok     bool
	}{
		{"zero value, public rdp", DestinationPolicy{}, "203.0.113.10:3389", true},
		{"zero value, bare host means 3389", DestinationPolicy{}, "203.0.113.10", true},
		{"zero value, other port", DestinationPolicy{}, "203.0.113.10:22", false},
		{"loopback", DestinationPolicy{}, "127.0.0.1:3389", false},
		{"ipv6 loopback", DestinationPolicy{}, "[::1]:3389", false},
		{"rfc1918", DestinationPolicy{}, "10.0.0.1:3389", false},
		{"ipv6 unique local", DestinationPolicy{}, "[fd00::1]:3389", false},
		{"link-local metadata", DestinationPolicy{}, "169.254.169.254:3389", false},
		{"unspecified", DestinationPolicy{}, "0.0.0.0:3389", false},
		{"multicast", DestinationPolicy{}, "224.0.0.1:3389", false},
		{"shared address space", DestinationPolicy{}, "100.64.0.1:3389", false},
		{"shared address space end", DestinationPolicy{}, "100.127.255.254:3389", false},
		{"just outside shared address space", DestinationPolicy{}, "100.128.0.1:3389", true},
		{"nat64 of private", DestinationPolicy{}, "[64:ff9b::a00:1]:3389", false},
		{"nat64 of public", DestinationPolicy{}, "[64:ff9b::cb00:710a]:3389", true},
		{"bad port", DestinationPolicy{}, "203.0.113.10:rdp", false},
		{"extra port allowed", NewDestinationPolicy([]int{3389, 5985}, false), "203.0.113.10:5985", true},
		{"default port not implied", NewDestinationPolicy([]int{5985}, false), "203.0.113.10:3389", false},
		{"private opt-in", NewDestinationPolicy(nil, true), "10.0.0.1:3389", true},
		{"private opt-in keeps ports", NewDestinationPolicy(nil, true), "10.0.0.1:22", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Allow(tc.host)
			if (err == nil) != tc.ok {
				t.Errorf("Allow(%q) = %v, want allowed %t", tc.host, err, tc.ok)
			}
		})
	}
}

// The gateway calls CheckHost when the client opens a channel. Without token
// auth that is the only check of the host, so `any` must apply the policy.
func TestCheckHostAnyAppliesDestinationPolicy(t *testing.T) {
	oldSelection, oldDest := HostSelection, Destinations
	defer func() { HostSelection, Destinations = oldSelection, oldDest }()
	HostSelection = "any"

	user := identity.NewUser()
	user.SetUserName("alice")
	ctx := context.WithValue(context.Background(), protocol.CtxTunnel, &protocol.Tunnel{User: user})

	Destinations = NewDestinationPolicy(nil, false)
	for _, host := range []string{"127.0.0.1:3389", "10.0.0.1:3389", "[::1]:3389", "169.254.169.254:3389", "203.0.113.10:22"} {
		if ok, err := CheckHost(ctx, host); ok || err == nil {
			t.Errorf("CheckHost(%q) = %t, %v; want refused", host, ok, err)
		}
	}
	if ok, err := CheckHost(ctx, "203.0.113.10:3389"); !ok {
		t.Errorf("CheckHost(public rdp) refused: %v", err)
	}

	Destinations = NewDestinationPolicy([]int{3389, 5985}, true)
	if ok, err := CheckHost(ctx, "10.0.0.1:5985"); !ok {
		t.Errorf("CheckHost with opt-in refused: %v", err)
	}
}

// With token auth the token names the host. It was checked when the token was
// issued, but is checked again when the channel opens.
func TestCheckSessionAnyAppliesDestinationPolicy(t *testing.T) {
	oldKey, oldSelection, oldDest, oldVerify := SigningKey, HostSelection, Destinations, VerifyClientIP
	defer func() {
		SigningKey, HostSelection, Destinations, VerifyClientIP = oldKey, oldSelection, oldDest, oldVerify
	}()
	SigningKey = []byte("5aa3a1568fe8421cd7e127d5ace28d2d")
	HostSelection = "any"
	Destinations = NewDestinationPolicy(nil, false)
	VerifyClientIP = false

	for _, tc := range []struct {
		host string
		want bool
	}{
		{"203.0.113.10:3389", true},
		{"127.0.0.1:3389", false},
	} {
		user := identity.NewUser()
		user.SetUserName("alice")
		user.SetAttribute(identity.AttrClientIp, "192.0.2.10")
		ctx := context.WithValue(context.Background(), identity.CTXKey, user)
		token, err := GeneratePAAToken(ctx, "alice", tc.host)
		if err != nil {
			t.Fatalf("GeneratePAAToken: %v", err)
		}
		ctx = context.WithValue(ctx, protocol.CtxTunnel, &protocol.Tunnel{User: user})
		if ok, err := CheckPAACookie(ctx, token); !ok {
			t.Fatalf("CheckPAACookie: %v", err)
		}
		if got, _ := CheckSession(CheckHost)(ctx, tc.host); got != tc.want {
			t.Errorf("CheckSession(%q) = %t, want %t", tc.host, got, tc.want)
		}
	}
}

// Dial checks the address it connects to, after name resolution, and not
// the name that Allow saw.
func TestDestinationPolicyDial(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	ctx := context.Background()

	public := NewDestinationPolicy([]int{port}, false)
	for _, addr := range []string{
		net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		net.JoinHostPort("localhost", strconv.Itoa(port)),
	} {
		if c, err := public.Dial(ctx, "tcp", addr); err == nil {
			c.Close()
			t.Errorf("Dial(%q) connected to a loopback address", addr)
		}
	}

	private := NewDestinationPolicy([]int{port}, true)
	c, err := private.Dial(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("Dial with private destinations allowed: %v", err)
	}
	c.Close()

	otherPort := NewDestinationPolicy(nil, true)
	if c, err := otherPort.Dial(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
		c.Close()
		t.Errorf("Dial connected to port %d, which is not allowed", port)
	}
}
