package ntlm

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/bolkedebruin/rdpgw/cmd/auth/database"
	"github.com/m7913d/go-ntlm/ntlm"
)

// LocalBackend verifies NTLMv2 responses in-process against passwords
// retrieved from a Database (typically the users listed in the
// configuration file).
type LocalBackend struct {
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

const (
	// Server names: the domain, and the computer name if the host name is
	// unknown.
	defaultServerName = "RDPGW"
	defaultDomainName = "WORKGROUP"

	// NetBIOS names are limited to 15 characters.
	netbiosNameMaxLen = 15
)

// NewLocalBackend creates a backend that identifies itself with names
// derived from the host name.
func NewLocalBackend(database database.Database) *LocalBackend {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = ""
	}
	b := &LocalBackend{Database: database}
	b.setIdentity(hostname)
	return b
}

// setIdentity derives the server names from hostname. The NetBIOS names are
// never empty.
func (b *LocalBackend) setIdentity(hostname string) {
	hostname = strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	short, domain, _ := strings.Cut(hostname, ".")

	b.ServerName = strings.ToUpper(short)
	if len(b.ServerName) > netbiosNameMaxLen {
		b.ServerName = b.ServerName[:netbiosNameMaxLen]
	}
	if b.ServerName == "" {
		b.ServerName = defaultServerName
	}
	b.DomainName = defaultDomainName
	b.DnsServerName = hostname
	if b.DnsServerName == "" {
		b.DnsServerName = strings.ToLower(b.ServerName)
	}
	b.DnsDomainName = domain
	if b.DnsDomainName == "" {
		b.DnsDomainName = b.DomainName
	}
}

func (b *LocalBackend) NewContext() Context {
	return &localContext{b: b}
}

type localContext struct {
	b       *LocalBackend
	session ntlm.ServerSession
}

func (c *localContext) Negotiate(negotiate []byte) ([]byte, error) {
	nm, err := ntlm.ParseNegotiateMessage(negotiate)
	if err != nil {
		return nil, fmt.Errorf("Failed to parse NTLM negotiate message: %w", err)
	}

	session, err := ntlm.CreateServerSession(ntlm.Version2, ntlm.ConnectionOrientedMode)
	if err != nil {
		c.session = nil
		return nil, fmt.Errorf("Failed to create NTLM server session: %w", err)
	}

	c.session = session
	c.session.SetRequireNtHash(true)
	c.session.SetComputerName(c.b.ServerName)
	c.session.SetDomainName(c.b.DomainName)
	c.session.SetDnsComputerName(c.b.DnsServerName)
	c.session.SetDnsDomainName(c.b.DnsDomainName)

	if err = c.session.ProcessNegotiateMessage(nm); err != nil {
		return nil, fmt.Errorf("Failed to process NTLM negotiate message: %w", err)
	}

	// In connection-oriented mode go-ntlm answers the client's NEGOTIATE
	// flags and sends the names set above.

	cm, err := c.session.GenerateChallengeMessage()
	if err != nil {
		return nil, fmt.Errorf("Failed to generate NTLM challenge message: %w", err)
	}
	return cm.Bytes(), nil
}

func (c *localContext) Authenticate(authenticate []byte) (string, bool, error) {
	if c.session == nil {
		return "", false, fmt.Errorf("NTLM Authenticate requires active session: first call negotiate")
	}

	am, err := ntlm.ParseAuthenticateMessage(authenticate, 2)
	if err != nil {
		return "", false, fmt.Errorf("Failed to parse NTLM authenticate message: %w", err)
	}

	username := am.UserName.String()
	password := c.b.Database.GetPassword(username)
	if password == "" {
		log.Printf("NTLM: unknown username specified: %s", logName(username))
		return "", false, nil
	}

	c.session.SetUserInfo(username, password, "")

	if err := c.session.ProcessAuthenticateMessage(am); err != nil {
		log.Printf("Failed to process NTLM authenticate message: %s", err)
		return "", false, nil
	}

	return username, true, nil
}

func (c *localContext) Close() {
	c.session = nil
}
