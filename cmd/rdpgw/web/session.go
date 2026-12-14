package web

import (
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
	"github.com/gorilla/sessions"
	"log"
	"net/http"
	"os"
)

const (
	rdpGwSession     = "RDPGWSESSION"
	MaxAge           = 120
	identityKey      = "RDPGWID"
	maxSessionLength = 8192
)

var sessionStore sessions.Store

func InitStore(sessionKey []byte, encryptionKey []byte, storeType string, maxLength int) {
	if len(sessionKey) < 32 {
		log.Fatal("Session key too small")
	}
	if len(encryptionKey) < 32 {
		log.Fatal("Session key too small")
	}

	if storeType == "file" {
		log.Println("Filesystem is used as session storage")
		fs := sessions.NewFilesystemStore(os.TempDir(), sessionKey, encryptionKey)

		// set max length
		if maxLength == 0 {
			maxLength = maxSessionLength
		}
		log.Printf("Setting maximum session storage to %d bytes", maxLength)
		fs.MaxLength(maxLength)
		fs.MaxAge(MaxAge)
		fs.Options = sessionOptions()

		sessionStore = fs
	} else {
		log.Println("Cookies are used as session storage")
		cs := sessions.NewCookieStore(sessionKey, encryptionKey)
		cs.MaxAge(MaxAge)
		cs.Options = sessionOptions()
		sessionStore = cs
	}
}

// sessionOptions are the cookie attributes of the session. MaxAge also
// limits how long the server accepts a session value, so a copied cookie
// stops working when the browser would have dropped it.
func sessionOptions() *sessions.Options {
	return &sessions.Options{
		Path:     "/",
		MaxAge:   MaxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// GetSession returns the session of the request. A session cookie that
// has expired or that the server cannot read gives a new, empty session.
func GetSession(r *http.Request) (*sessions.Session, error) {
	session, err := sessionStore.Get(r, rdpGwSession)
	if err != nil {
		if session == nil {
			return nil, err
		}
		log.Printf("Starting a new session: %s", err)
	}
	return session, nil
}

func GetSessionIdentity(r *http.Request) (identity.Identity, error) {
	s, err := GetSession(r)
	if err != nil {
		return nil, err
	}

	idData := s.Values[identityKey]
	if idData == nil {
		return nil, nil

	}
	id := identity.NewUser()
	id.Unmarshal(idData.([]byte))
	return id, nil
}

func SaveSessionIdentity(r *http.Request, w http.ResponseWriter, id identity.Identity) error {
	session, err := GetSession(r)
	if err != nil {
		return err
	}
	session.Options.MaxAge = MaxAge

	idData, err := id.Marshal()
	if err != nil {
		return err
	}
	session.Values[identityKey] = idData

	return sessionStore.Save(r, w, session)

}
