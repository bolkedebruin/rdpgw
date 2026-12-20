package security

import (
	"context"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/protocol"
	"testing"
)

var (
	info = protocol.Tunnel{
		RDGId:        "myid",
		TargetServer: "my.remote.server",
		RemoteAddr:   "10.0.0.1",
	}

	hosts = []string{"localhost:3389", "my-{{ preferred_username }}-host:3389"}
)

func TestCheckHost(t *testing.T) {
	info.User = identity.NewUser()
	info.User.SetUserName("MYNAME")

	ctx := context.WithValue(context.Background(), protocol.CtxTunnel, &info)

	Hosts = hosts

	// check any
	HostSelection = "any"
	host := "203.0.113.10:3389"
	if ok, err := CheckHost(ctx, host); !ok || err != nil {
		t.Fatalf("%s should be allowed with host selection %s (err: %s)", host, HostSelection, err)
	}

	HostSelection = "signed"
	if ok, err := CheckHost(ctx, host); ok || err == nil {
		t.Fatalf("%s should NOT be allowed with host selection %s when it differs from the token host", host, HostSelection)
	}

	HostSelection = "roundrobin"
	if ok, err := CheckHost(ctx, host); ok {
		t.Fatalf("%s should NOT be allowed with host selection %s (err: %s)", host, HostSelection, err)
	}

	host = "my-MYNAME-host:3389"
	if ok, err := CheckHost(ctx, host); !ok {
		t.Fatalf("%s should be allowed with host selection %s (err: %s)", host, HostSelection, err)
	}

}

func TestCheckHostSigned(t *testing.T) {
	prevSel, prevKey, prevVerify := HostSelection, SigningKey, VerifyClientIP
	t.Cleanup(func() { HostSelection, SigningKey, VerifyClientIP = prevSel, prevKey, prevVerify })

	HostSelection = "signed"
	SigningKey = []byte("01234567890123456789012345678901")
	VerifyClientIP = true

	cases := []struct {
		name      string
		tokenHost string
		host      string
		wantOK    bool
	}{
		{"token host", "10.0.0.5:3389", "10.0.0.5:3389", true},
		{"other host", "10.0.0.5:3389", "10.0.0.6:3389", false},
		{"other port", "10.0.0.5:3389", "10.0.0.5:22", false},
		{"token host without port", "10.0.0.5", "10.0.0.5:3389", false},
		// SplitUserDomain shortens the token subject, but not the host
		{"host with the full user name", "my-alice@corp.com-host:3389", "my-alice@corp.com-host:3389", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := identity.NewUser()
			id.SetAttribute(identity.AttrClientIp, "10.0.0.1")
			ctx := context.WithValue(context.Background(), identity.CTXKey, identity.Identity(id))
			token, err := GeneratePAAToken(ctx, "alice", tc.tokenHost)
			if err != nil {
				t.Fatalf("cannot generate token: %s", err)
			}

			ctx = context.WithValue(ctx, protocol.CtxTunnel, &protocol.Tunnel{User: identity.NewUser()})
			if ok, err := CheckPAACookie(ctx, token); !ok {
				t.Fatalf("token refused: %s", err)
			}
			if ok, _ := CheckHost(ctx, tc.host); ok != tc.wantOK {
				t.Errorf("CheckHost(%s) = %v, want %v", tc.host, ok, tc.wantOK)
			}
			if ok, _ := CheckSession(CheckHost)(ctx, tc.host); ok != tc.wantOK {
				t.Errorf("CheckSession(CheckHost)(%s) = %v, want %v", tc.host, ok, tc.wantOK)
			}
		})
	}

	// without a token there is no host to compare with
	noToken := context.WithValue(context.Background(), protocol.CtxTunnel, &protocol.Tunnel{User: identity.NewUser()})
	for name, ctx := range map[string]context.Context{"no tunnel": context.Background(), "no token host": noToken} {
		if ok, err := CheckHost(ctx, "10.0.0.5:3389"); ok || err == nil {
			t.Errorf("%s: CheckHost = %v, %v, want a refusal with an error", name, ok, err)
		}
	}
}
