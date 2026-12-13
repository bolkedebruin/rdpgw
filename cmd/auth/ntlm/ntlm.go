package ntlm

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/bolkedebruin/rdpgw/cmd/auth/database"
	"github.com/bolkedebruin/rdpgw/shared/auth"
	"github.com/m7913d/go-ntlm/ntlm"
	"github.com/patrickmn/go-cache"
)

const (
	cacheExpiration = time.Minute
	cleanupInterval = time.Minute * 5

	// Server names: the domain, and the computer name if the host name is
	// unknown.
	defaultServerName = "RDPGW"
	defaultDomainName = "WORKGROUP"

	// NetBIOS names are limited to 15 characters.
	netbiosNameMaxLen = 15
)

type NTLMAuth struct {
	contextCache *cache.Cache

	// Server identity sent to the client in the CHALLENGE (TargetName and
	// TargetInfo). Clients do not check these names and password
	// verification does not use them, but Windows with the KB5135557
	// hardening rejects a CHALLENGE whose NetBIOS names are empty.
	ServerName    string // NetBIOS computer name, e.g. GATEWAY1
	DomainName    string // NetBIOS domain name, e.g. WORKGROUP
	DnsServerName string // e.g. gateway1.example.com
	DnsDomainName string // e.g. example.com

	Database database.Database
}

// NewNTLMAuth creates an NTLM authenticator that identifies itself with
// names derived from the host name.
func NewNTLMAuth(database database.Database) *NTLMAuth {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = ""
	}
	h := &NTLMAuth{
		contextCache: cache.New(cacheExpiration, cleanupInterval),
		Database:     database,
	}
	h.setIdentity(hostname)
	return h
}

// setIdentity derives the server names from hostname. The NetBIOS names are
// never empty.
func (h *NTLMAuth) setIdentity(hostname string) {
	hostname = strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	short, domain, _ := strings.Cut(hostname, ".")

	h.ServerName = strings.ToUpper(short)
	if len(h.ServerName) > netbiosNameMaxLen {
		h.ServerName = h.ServerName[:netbiosNameMaxLen]
	}
	if h.ServerName == "" {
		h.ServerName = defaultServerName
	}
	h.DomainName = defaultDomainName
	h.DnsServerName = hostname
	if h.DnsServerName == "" {
		h.DnsServerName = strings.ToLower(h.ServerName)
	}
	h.DnsDomainName = domain
	if h.DnsDomainName == "" {
		h.DnsDomainName = h.DomainName
	}
}

func (h *NTLMAuth) Authenticate(message *auth.NtlmRequest) (*auth.NtlmResponse, error) {
	r := &auth.NtlmResponse{}
	r.Authenticated = false

	if message.Session == "" {
		return r, errors.New("Invalid (empty) session specified")
	}

	if message.NtlmMessage == "" {
		return r, errors.New("Empty NTLM message specified")
	}

	c := h.getContext(message.Session)
	err := c.Authenticate(message.NtlmMessage, r)

	if err != nil || r.Authenticated {
		h.removeContext(message.Session)
	}

	return r, err
}

func (h *NTLMAuth) getContext(session string) *ntlmContext {
	if c_, found := h.contextCache.Get(session); found {
		if c, ok := c_.(*ntlmContext); ok {
			return c
		}
	}
	c := new(ntlmContext)
	c.h = h
	h.contextCache.Set(session, c, cache.DefaultExpiration)
	return c
}

func (h *NTLMAuth) removeContext(session string) {
	h.contextCache.Delete(session)
}

type ntlmContext struct {
	session ntlm.ServerSession
	h       *NTLMAuth
}

func (c *ntlmContext) Authenticate(authorisationEncoded string, r *auth.NtlmResponse) error {
	authorisation, err := base64.StdEncoding.DecodeString(authorisationEncoded)
	if err != nil {
		return errors.New(fmt.Sprintf("Failed to decode NTLM Authorisation header: %s", err))
	}

	nm, err := ntlm.ParseNegotiateMessage(authorisation)
	if err == nil {
		return c.negotiate(nm, r)
	}
	if nm != nil && nm.MessageType == 1 {
		return errors.New(fmt.Sprintf("Failed to parse NTLM Authorisation header: %s", err))
	} else if c.session == nil {
		return errors.New(fmt.Sprintf("New NTLM auth sequence should start with negotioate request"))
	}

	am, err := ntlm.ParseAuthenticateMessage(authorisation, 2)
	if err == nil {
		return c.authenticate(am, r)
	}

	return errors.New(fmt.Sprintf("Failed to parse NTLM Authorisation header: %s", err))
}

func (c *ntlmContext) negotiate(nm *ntlm.NegotiateMessage, r *auth.NtlmResponse) error {
	session, err := ntlm.CreateServerSession(ntlm.Version2, ntlm.ConnectionOrientedMode)

	if err != nil {
		c.session = nil
		return errors.New(fmt.Sprintf("Failed to create NTLM server session: %s", err))
	}

	c.session = session
	c.session.SetRequireNtHash(true)
	c.session.SetComputerName(c.h.ServerName)
	c.session.SetDomainName(c.h.DomainName)
	c.session.SetDnsComputerName(c.h.DnsServerName)
	c.session.SetDnsDomainName(c.h.DnsDomainName)

	err = c.session.ProcessNegotiateMessage(nm)
	if err != nil {
		return errors.New(fmt.Sprintf("Failed to process NTLM negotiate message: %s", err))
	}

	// In connection-oriented mode go-ntlm answers the client's NEGOTIATE
	// flags and sends the names set above.
	cm, err := c.session.GenerateChallengeMessage()
	if err != nil {
		return errors.New(fmt.Sprintf("Failed to generate NTLM challenge message: %s", err))
	}

	r.NtlmMessage = base64.StdEncoding.EncodeToString(cm.Bytes())
	return nil
}

func (c *ntlmContext) authenticate(am *ntlm.AuthenticateMessage, r *auth.NtlmResponse) error {
	if c.session == nil {
		return errors.New(fmt.Sprintf("NTLM Authenticate requires active session: first call negotioate"))
	}

	username := am.UserName.String()
	password := c.h.Database.GetPassword(username)
	if password == "" {
		log.Printf("NTLM: unknown username specified: %s", username)
		return nil
	}

	c.session.SetUserInfo(username, password, "")

	err := c.session.ProcessAuthenticateMessage(am)
	if err != nil {
		log.Printf("Failed to process NTLM authenticate message: %s", err)
		return nil
	}

	r.Authenticated = true
	r.Username = username
	return nil
}
