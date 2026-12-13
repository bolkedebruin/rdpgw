package ntlm

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/bolkedebruin/rdpgw/cmd/auth/config"
	"github.com/bolkedebruin/rdpgw/cmd/auth/database"
	"github.com/bolkedebruin/rdpgw/shared/auth"
	"github.com/m7913d/go-ntlm/ntlm"
	"github.com/patrickmn/go-cache"
)

const (
	cacheExpiration = time.Minute
	cleanupInterval = time.Minute * 5

	// Fallbacks used when nothing is configured and the host name cannot
	// be used.
	defaultServerName = "RDPGW"
	defaultDomainName = "WORKGROUP"

	// NetBIOS names are limited to 15 characters.
	netbiosNameMaxLen = 15
)

// supportedFlags are the NEGOTIATE flags rdpgw-auth echoes back in the
// CHALLENGE when the client asks for them. go-ntlm hardcodes its own flag set,
// which includes NTLMSSP_NEGOTIATE_DATAGRAM (connectionless NTLM, wrong for
// HTTP) and NTLMSSP_NEGOTIATE_IDENTIFY, and omits SEAL. Some clients (Windows
// App on Android/iOS/macOS) reject that CHALLENGE.
//
// NTLMSSP_NEGOTIATE_LM_KEY is deliberately absent: it is mutually exclusive
// with EXTENDED_SESSIONSECURITY and meaningless for NTLMv2.
var supportedFlags = []ntlm.NegotiateFlag{
	ntlm.NTLMSSP_NEGOTIATE_UNICODE,
	ntlm.NTLMSSP_REQUEST_TARGET,
	ntlm.NTLMSSP_NEGOTIATE_SIGN,
	ntlm.NTLMSSP_NEGOTIATE_SEAL,
	ntlm.NTLMSSP_NEGOTIATE_NTLM,
	ntlm.NTLMSSP_NEGOTIATE_ALWAYS_SIGN,
	ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
	ntlm.NTLMSSP_NEGOTIATE_VERSION,
	ntlm.NTLMSSP_NEGOTIATE_128,
	ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH,
	ntlm.NTLMSSP_NEGOTIATE_56,
}

type NTLMAuth struct {
	contextCache *cache.Cache

	// Information about the server, returned to the client during authentication
	ServerName    string // NetBIOS computer name, e.g. EXAMPLE1
	DomainName    string // NetBIOS domain name, e.g. EXAMPLE
	DnsServerName string // e.g. example1.example.com
	DnsDomainName string // e.g. example.com
	DnsTreeName   string // e.g. example.com (omitted when empty)

	Database database.Database
}

// NewNTLMAuth creates an NTLM authenticator that advertises names derived
// from the host name.
func NewNTLMAuth(database database.Database) *NTLMAuth {
	return NewNTLMAuthWithConfig(database, config.NtlmConfig{})
}

// NewNTLMAuthWithConfig creates an NTLM authenticator that advertises the
// configured server identity. Empty fields get defaults derived from the
// host name.
func NewNTLMAuthWithConfig(database database.Database, conf config.NtlmConfig) *NTLMAuth {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = ""
	}
	h := &NTLMAuth{
		contextCache:  cache.New(cacheExpiration, cleanupInterval),
		Database:      database,
		ServerName:    conf.ServerName,
		DomainName:    conf.DomainName,
		DnsServerName: conf.DnsServerName,
		DnsDomainName: conf.DnsDomainName,
		DnsTreeName:   conf.DnsTreeName,
	}
	h.applyDefaults(hostname)
	return h
}

// applyDefaults fills empty server identity fields. Windows clients with the
// KB5135557 hardening require non-empty MsvAvNbComputerName and
// MsvAvNbDomainName when signing is negotiated, so those two are never left
// empty.
func (h *NTLMAuth) applyDefaults(hostname string) {
	hostname = strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	short, domain, _ := strings.Cut(hostname, ".")

	if h.ServerName == "" {
		h.ServerName = strings.ToUpper(short)
		if len(h.ServerName) > netbiosNameMaxLen {
			h.ServerName = h.ServerName[:netbiosNameMaxLen]
		}
		if h.ServerName == "" {
			h.ServerName = defaultServerName
		}
	} else if len(h.ServerName) > netbiosNameMaxLen {
		log.Printf("NTLM: configured server name %q is longer than %d characters; NetBIOS names are limited to %d",
			h.ServerName, netbiosNameMaxLen, netbiosNameMaxLen)
	}
	if h.DomainName == "" {
		h.DomainName = defaultDomainName
	}
	if h.DnsServerName == "" {
		if hostname != "" {
			h.DnsServerName = hostname
		} else {
			h.DnsServerName = strings.ToLower(h.ServerName)
		}
	}
	if h.DnsDomainName == "" {
		if domain != "" {
			h.DnsDomainName = domain
		} else {
			h.DnsDomainName = h.DomainName
		}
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

// challengeFlags computes the CHALLENGE flags from the client's NEGOTIATE
// flags: the intersection with supportedFlags, plus TARGET_INFO and
// TARGET_TYPE_SERVER. NTLM is always set, and exactly one of UNICODE/OEM.
// DATAGRAM and IDENTIFY are never set.
func challengeFlags(client ntlm.NegotiateFlags) ntlm.NegotiateFlags {
	flags := ntlm.NegotiateFlags(0)
	for _, f := range supportedFlags {
		if f.IsSet(client) {
			flags = f.Set(flags)
		}
	}
	if !ntlm.NTLMSSP_NEGOTIATE_UNICODE.IsSet(flags) {
		flags = ntlm.NTLM_NEGOTIATE_OEM.Set(flags)
	}
	flags = ntlm.NTLMSSP_NEGOTIATE_NTLM.Set(flags)
	flags = ntlm.NTLMSSP_NEGOTIATE_TARGET_INFO.Set(flags)
	flags = ntlm.NTLMSSP_TARGET_TYPE_SERVER.Set(flags)
	return flags
}

// utf16le encodes s as UTF-16 little endian, as NTLM requires for Unicode
// strings. (go-ntlm's own helper drops the high byte of every code unit.)
func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}

// targetInfo builds the CHALLENGE TargetInfo AV pairs, omitting empty
// values. MsvAvTimestamp is intentionally not sent: it makes clients send a
// MIC, which go-ntlm cannot verify.
func (h *NTLMAuth) targetInfo() *ntlm.AvPairs {
	pairs := new(ntlm.AvPairs)
	add := func(id ntlm.AvPairType, value string) {
		if value != "" {
			pairs.AddAvPair(id, utf16le(value))
		}
	}
	add(ntlm.MsvAvNbDomainName, h.DomainName)
	add(ntlm.MsvAvNbComputerName, h.ServerName)
	add(ntlm.MsvAvDnsDomainName, h.DnsDomainName)
	add(ntlm.MsvAvDnsComputerName, h.DnsServerName)
	add(ntlm.MsvAvDnsTreeName, h.DnsTreeName)
	pairs.AddAvPair(ntlm.MsvAvEOL, []byte{})
	return pairs
}

// normalizeAuthenticateMessage works around go-ntlm rejecting an
// AUTHENTICATE message whose LmChallengeResponse is empty. Windows App on
// Android/iOS/macOS sends LmChallengeResponseLen == 0 with NTLMv2. When that
// is the case, a 24-byte all-zero LM response is appended to the message so
// the parser accepts it.
//
// This is safe because rdpgw-auth sets SetRequireNtHash(true): the LM
// response is never used to accept a login, and go-ntlm does not verify the
// MIC. Only an LM length of exactly 0 is rewritten; truncated responses of
// 1..23 bytes are left alone and still rejected.
func normalizeAuthenticateMessage(msg []byte) []byte {
	const (
		minLen   = 64
		lmLenOff = 12
		lmOffOff = 16
		ntLenOff = 20
		lmV2Len  = 24
	)
	if len(msg) < minLen ||
		!bytes.Equal(msg[0:8], []byte("NTLMSSP\x00")) ||
		binary.LittleEndian.Uint32(msg[8:12]) != 3 ||
		binary.LittleEndian.Uint16(msg[lmLenOff:]) != 0 ||
		binary.LittleEndian.Uint16(msg[ntLenOff:]) == 0 {
		return msg
	}

	out := make([]byte, len(msg), len(msg)+lmV2Len)
	copy(out, msg)
	binary.LittleEndian.PutUint16(out[lmLenOff:], lmV2Len)   // Len
	binary.LittleEndian.PutUint16(out[lmLenOff+2:], lmV2Len) // MaxLen
	binary.LittleEndian.PutUint32(out[lmOffOff:], uint32(len(msg)))
	return append(out, make([]byte, lmV2Len)...)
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

	am, err := ntlm.ParseAuthenticateMessage(normalizeAuthenticateMessage(authorisation), 2)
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
	c.session.SetDomainName(c.h.DomainName)
	c.session.SetComputerName(c.h.ServerName)
	c.session.SetDnsDomainName(c.h.DnsDomainName)
	c.session.SetDnsComputerName(c.h.DnsServerName)
	c.session.SetDnsTreeName(c.h.DnsTreeName)

	err = c.session.ProcessNegotiateMessage(nm)
	if err != nil {
		return errors.New(fmt.Sprintf("Failed to process NTLM negotiate message: %s", err))
	}

	cm, err := c.session.GenerateChallengeMessage()
	if err != nil {
		return errors.New(fmt.Sprintf("Failed to generate NTLM challenge message: %s", err))
	}

	// Replace go-ntlm's hardcoded flags and TargetInfo. The session keeps
	// a pointer to cm, and cm.Bytes() serialises from these fields.
	// ProcessAuthenticateMessage uses the flags from the AUTHENTICATE
	// message, not these.
	cm.NegotiateFlags = challengeFlags(nm.NegotiateFlags)
	cm.TargetInfo = c.h.targetInfo()
	if ntlm.NTLMSSP_REQUEST_TARGET.IsSet(cm.NegotiateFlags) {
		// TARGET_TYPE_SERVER: TargetName is the server's NetBIOS name.
		var name []byte
		if ntlm.NTLMSSP_NEGOTIATE_UNICODE.IsSet(cm.NegotiateFlags) {
			name = utf16le(c.h.ServerName)
		} else {
			name = []byte(strings.ToUpper(c.h.ServerName))
		}
		cm.TargetName, _ = ntlm.CreateBytePayload(name)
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
