package main

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/bolkedebruin/rdpgw/cmd/auth/config"
	"github.com/bolkedebruin/rdpgw/cmd/auth/database"
	"github.com/bolkedebruin/rdpgw/cmd/auth/ntlm"
	"github.com/bolkedebruin/rdpgw/shared/auth"
	gontlm "github.com/m7913d/go-ntlm/ntlm"
)

// NTLMClose ends the handshake of its session, and only that one.
func TestNTLMCloseEndsHandshake(t *testing.T) {
	users := []config.UserConfig{{Username: "alice", Password: "secret"}}
	service := NewAuthService("rdpgw", ntlm.NewLocalBackend(database.NewConfig(users)))
	ctx := context.Background()

	client := gontlm.V2ClientSession{}
	client.SetUserInfo("alice", "secret", "")
	nm, err := client.GenerateNegotiateMessage()
	if err != nil {
		t.Fatal(err)
	}
	negotiate := base64.StdEncoding.EncodeToString(nm.Bytes())
	for _, session := range []string{"A", "B"} {
		if _, err := service.NTLM(ctx, &auth.NtlmRequest{Session: session, NtlmMessage: negotiate}); err != nil {
			t.Fatalf("negotiate %s: %v", session, err)
		}
	}

	for _, session := range []string{"A", "unknown"} {
		if _, err := service.NTLMClose(ctx, &auth.NtlmCloseRequest{Session: session}); err != nil {
			t.Fatalf("NTLMClose(%s): %v", session, err)
		}
	}

	// Any type 3 message will do: session A has no handshake left to
	// check it against, session B still has one.
	authenticate := base64.StdEncoding.EncodeToString(append([]byte("NTLMSSP\x00\x03\x00\x00\x00"), make([]byte, 84)...))
	_, err = service.NTLM(ctx, &auth.NtlmRequest{Session: "A", NtlmMessage: authenticate})
	if err == nil || !strings.Contains(err.Error(), "should start with negotiate") {
		t.Errorf("AUTHENTICATE for the closed session: err = %v, want a missing handshake", err)
	}
	_, err = service.NTLM(ctx, &auth.NtlmRequest{Session: "B", NtlmMessage: authenticate})
	if err != nil && strings.Contains(err.Error(), "should start with negotiate") {
		t.Errorf("closing session A also dropped session B")
	}
}
