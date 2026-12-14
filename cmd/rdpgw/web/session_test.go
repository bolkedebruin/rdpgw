package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
)

const (
	testSessionKey    = "0123456789abcdef0123456789abcdef"
	testEncryptionKey = "fedcba9876543210fedcba9876543210"
)

// restamp gives a session cookie value another creation time, signed with
// the session key, as if the server had issued it at that time.
func restamp(t *testing.T, value string, issued time.Time) string {
	t.Helper()
	raw, err := base64.URLEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(string(raw), "|", 3)
	if len(parts) != 3 {
		t.Fatalf("unexpected cookie format")
	}
	b := fmt.Sprintf("%s|%d|%s", rdpGwSession, issued.Unix(), parts[1])
	mac := hmac.New(sha256.New, []byte(testSessionKey))
	mac.Write([]byte(b))
	out := fmt.Sprintf("%d|%s|", issued.Unix(), parts[1])
	return base64.URLEncoding.EncodeToString(append([]byte(out), mac.Sum(nil)...))
}

func TestSessionCookieLifetime(t *testing.T) {
	for _, store := range []string{"cookie", "file"} {
		t.Run(store, func(t *testing.T) {
			InitStore([]byte(testSessionKey), []byte(testEncryptionKey), store, 0)

			id := identity.NewUser()
			id.SetUserName("alice")
			id.SetAuthenticated(true)
			rec := httptest.NewRecorder()
			if err := SaveSessionIdentity(httptest.NewRequest("GET", "/", nil), rec, id); err != nil {
				t.Fatal(err)
			}
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("got %d cookies, want 1", len(cookies))
			}
			c := cookies[0]
			if c.MaxAge != MaxAge || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
				t.Errorf("cookie attributes: MaxAge %d Secure %v HttpOnly %v SameSite %v",
					c.MaxAge, c.Secure, c.HttpOnly, c.SameSite)
			}

			get := func(value string) identity.Identity {
				r := httptest.NewRequest("GET", "/", nil)
				r.AddCookie(&http.Cookie{Name: rdpGwSession, Value: value})
				got, err := GetSessionIdentity(r)
				if err != nil {
					t.Fatalf("GetSessionIdentity: %v", err)
				}
				return got
			}

			if got := get(c.Value); got == nil || got.UserName() != "alice" {
				t.Fatalf("fresh cookie: got identity %v, want alice", got)
			}
			if got := get(restamp(t, c.Value, time.Now().Add(-MaxAge*time.Second/2))); got == nil {
				t.Fatalf("cookie within MaxAge was refused")
			}
			if got := get(restamp(t, c.Value, time.Now().Add(-(MaxAge+60)*time.Second))); got != nil {
				t.Fatalf("cookie older than MaxAge still gives identity %q", got.UserName())
			}
		})
	}
}

func TestAnonymousRequestCreatesNoSession(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	InitStore([]byte(testSessionKey), []byte(testEncryptionKey), "file", 0)
	h := EnrichContext(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		if c := rec.Result().Cookies(); len(c) != 0 {
			t.Fatalf("anonymous request got a session cookie")
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, sessionDir, "session_*"))
	if len(files) != 0 {
		t.Errorf("anonymous requests created %d session files", len(files))
	}
}

func TestRemoveExpiredSessions(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	write := func(name string, age time.Duration) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	expired := write("session_old", 10*time.Minute)
	fresh := write("session_new", 10*time.Second)
	other := write("other_old", 10*time.Minute)

	removeExpiredSessions(dir, now.Add(-MaxAge*time.Second))

	if _, err := os.Stat(expired); !os.IsNotExist(err) {
		t.Errorf("expired session file was not removed")
	}
	for _, p := range []string{fresh, other} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed", filepath.Base(p))
		}
	}
}
