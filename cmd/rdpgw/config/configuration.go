package config

//go:generate go run ../../../tools/configdoc -out ../../../docs/configuration.md

import (
	"fmt"
	"log"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/clientip"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/security"
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

// knownDefaultSecrets is the list of placeholder session/token-key values
// that appear in README.md and the dev compose files. Operators that
// copy-paste the examples into a real deployment would be running with
// widely-published keys, so the gateway refuses to start when one of these
// is set for any of the session-/token-binding fields.
var knownDefaultSecrets = []string{
	"thisisasessionkeyreplacethisjetzt",
	"thisisasessionkeyreplacethisjetz",
	"thisisasessionkeyreplacethisnunu!",
	"thisisasessionkeyreplacethisnunu",
	"thisisasessionencryptionkey12345",
	"prettypleasereplacemeinproductio",
	"your-32-character-encryption-key",
}

func checkDefaultSecrets(c *Configuration) error {
	fields := []struct {
		name  string
		value string
	}{
		{"server.sessionkey", c.Server.SessionKey},
		{"server.sessionencryptionkey", c.Server.SessionEncryptionKey},
		{"security.paatokensigningkey", c.Security.PAATokenSigningKey},
		{"security.paatokenencryptionkey", c.Security.PAATokenEncryptionKey},
		{"security.usertokensigningkey", c.Security.UserTokenSigningKey},
		{"security.usertokenencryptionkey", c.Security.UserTokenEncryptionKey},
		{"security.querytokensigningkey", c.Security.QueryTokenSigningKey},
	}
	for _, f := range fields {
		if f.value == "" {
			continue
		}
		for _, def := range knownDefaultSecrets {
			if f.value == def {
				return fmt.Errorf("%s is set to a known placeholder value (%q); replace it with a unique secret before starting", f.name, def)
			}
		}
	}
	return nil
}

const (
	TlsDisable = "disable"
	TlsAuto    = "auto"

	HostSelectionSigned     = "signed"
	HostSelectionRoundRobin = "roundrobin"

	SessionStoreCookie = "cookie"
	SessionStoreFile   = "file"

	AuthenticationOpenId   = "openid"
	AuthenticationBasic    = "local"
	AuthenticationKerberos = "kerberos"
	AuthenticationHeader   = "header"
)

// Configuration is the configuration of rdpgw. Each field is a section of
// the YAML file.
type Configuration struct {
	Server   ServerConfig   `koanf:"server"`
	OpenId   OpenIDConfig   `koanf:"openid"`
	Kerberos KerberosConfig `koanf:"kerberos"`
	Header   HeaderConfig   `koanf:"header"`
	Caps     RDGCapsConfig  `koanf:"caps"`
	Security SecurityConfig `koanf:"security"`
	Client   ClientConfig   `koanf:"client"`
}

// ServerConfig holds the settings of the listener, TLS, the authentication
// modes, the session store and the RDP hosts.
type ServerConfig struct {
	// GatewayAddress is the public address of the gateway, as clients reach
	// it. Write it as a host name, as `host:port` or as a URL. Without a
	// scheme, rdpgw uses https.
	//
	// rdpgw writes the host and port of this address into each RDP file as
	// the gateway host name. With OpenID Connect, the redirect URL for the
	// IdP is this address with the path `/callback`. With ACME, rdpgw gets a
	// certificate for this host name.
	//
	// Set this key when users download RDP files from rdpgw.
	GatewayAddress string `koanf:"gatewayaddress"`
	// GatewayAddressIPv4 replaces Server.GatewayAddress in the RDP files
	// that clients download over IPv4. Use a host name that has only A
	// records. With ACME, rdpgw also gets a certificate for this name.
	//
	// rdpgw uses this key only when Caps.TokenAuth and
	// Security.VerifyClientIp are both true. Otherwise it ignores the key
	// and logs a message. The reason: Security.VerifyClientIp binds the
	// token to the address that downloads the RDP file. A dual-stack
	// client must then connect over the same address family.
	GatewayAddressIPv4 string `koanf:"gatewayaddressipv4"`
	// GatewayAddressIPv6 replaces Server.GatewayAddress in the RDP files
	// that clients download over IPv6. Use a host name that has only AAAA
	// records. The conditions of Server.GatewayAddressIPv4 also apply to
	// this key.
	GatewayAddressIPv6 string `koanf:"gatewayaddressipv6"`
	// Port is the TCP port of the listener for clients and browsers.
	Port int `koanf:"port"`
	// BindAddress is the IP address of the listener. Empty means all
	// addresses of the host. The ACME listener on port 80 also uses this
	// address.
	//configdoc:default all addresses
	BindAddress string `koanf:"bindaddress"`
	// CertFile is the path of the TLS certificate file in PEM format. Put
	// the intermediate certificates after the server certificate in the
	// same file.
	//
	// Set Server.CertFile and Server.KeyFile together. When one of the two
	// is empty, rdpgw uses ACME.
	//
	// Warning: when rdpgw cannot load the files, it logs `Cannot load
	// certfile or keyfile` and continues without a usable certificate. It
	// does not use ACME in this case. TLS connections then fail.
	CertFile string `koanf:"certfile"`
	// KeyFile is the path of the private key file for Server.CertFile, in
	// PEM format.
	KeyFile string `koanf:"keyfile"`
	// Hosts is the list of RDP hosts that users can connect to. Write each
	// entry as `host:port`, for example `10.0.0.5:3389`. The gateway compares
	// the host and port that the client requests with these entries.
	//
	// In an entry, rdpgw replaces `{{ preferred_username }}` with the user
	// name. With Server.HostSelection `any`, the web interface shows the
	// entries, but the gateway does not limit connections to them.
	//configdoc:required Always. rdpgw stops with `Not enough hosts to connect to specified` when the list is empty, also with Server.HostSelection `any`.
	Hosts []string `koanf:"hosts"`
	// HostSelection sets how rdpgw selects the RDP host:
	//   - `roundrobin`: rdpgw selects a random entry of Server.Hosts for each
	//     RDP file.
	//   - `unsigned`: the user selects the host with the `host` parameter of
	//     `/connect`. The value must be an entry of Server.Hosts.
	//   - `signed`: the `host` parameter of `/connect` holds a JWT, signed with
	//     Security.QueryTokenSigningKey. The subject of the token must be an
	//     entry of Server.Hosts. Write the entry with the port, for example
	//     `rdphost.example.com:3389`. Caps.TokenAuth must be true, because
	//     the gateway reads the host from the token in the RDP file.
	//   - `any`: the user selects any host with the `host` parameter of
	//     `/connect`. Server.AllowedDestinationPorts and
	//     Server.AllowPrivateDestinations limit the destinations.
	//
	// With Caps.TokenAuth set to false, the client selects the host itself.
	// The gateway then accepts each entry of Server.Hosts for `roundrobin`
	// and `unsigned`. For `any`, the gateway accepts each destination that
	// Server.AllowedDestinationPorts and Server.AllowPrivateDestinations
	// allow. For unknown values, the gateway refuses all channels. rdpgw
	// does not start with `signed`.
	//
	// Security: with `any`, each authenticated user can reach each public
	// host on an allowed port. Use `any` only when users must reach hosts
	// that you do not know in advance.
	HostSelection string `koanf:"hostselection"`
	// SessionKey is the key that authenticates the session cookie. Use
	// exactly 32 characters. Set the same value on all rdpgw instances. See
	// the section about secrets.
	//configdoc:default random at each start
	SessionKey string `koanf:"sessionkey"`
	// SessionEncryptionKey is the key that encrypts the session cookie. Use
	// exactly 32 characters. Set the same value on all rdpgw instances. See
	// the section about secrets.
	//configdoc:default random at each start
	SessionEncryptionKey string `koanf:"sessionencryptionkey"`
	// SessionStore sets where rdpgw keeps the session data of browsers:
	//   - `cookie`: in an encrypted cookie in the browser.
	//   - `file`: in files in the directory `rdpgw-sessions` in the temporary
	//     directory of the operating system. rdpgw removes expired files.
	//     Each rdpgw instance then has its own sessions.
	//
	// rdpgw uses `cookie` for all other values. The session cookie expires
	// 120 seconds after rdpgw last writes it.
	SessionStore string `koanf:"sessionstore"`
	// MaxSessionLength is the maximum size of one session file, in bytes.
	// rdpgw uses it only when Server.SessionStore is `file`. 0 means 8192.
	//configdoc:default `0` (8192 bytes)
	MaxSessionLength int `koanf:"maxsessionlength"`
	// SendBuf sets the size of the socket send buffer (SO_SNDBUF) for
	// client connections, in bytes. 0 keeps the default of the operating
	// system. rdpgw applies it only to the websocket transport, not to the
	// legacy HTTP transport.
	SendBuf int `koanf:"sendbuf"`
	// ReceiveBuf sets the size of the socket receive buffer (SO_RCVBUF) for
	// client connections, in bytes. The conditions of Server.SendBuf also
	// apply to this key.
	ReceiveBuf int `koanf:"receivebuf"`
	// Tls sets the TLS mode of the listener:
	//   - `disable`: rdpgw serves plain HTTP. Use it only when a reverse proxy
	//     in front of rdpgw does TLS. RDP clients require TLS.
	//   - `auto`, and all other values: rdpgw uses Server.CertFile and
	//     Server.KeyFile when you set both. Otherwise, rdpgw gets a
	//     certificate from Let's Encrypt with ACME.
	//
	// With ACME, rdpgw listens on port 80 for the HTTP-01 challenge and
	// keeps the certificates in `/tmp/rdpgw`. Port 80 must be open from the
	// internet. ACME cannot get a certificate for an IP address.
	//
	// rdpgw refuses to start with `disable` when Server.Authentication
	// contains `local` or `basic`.
	Tls string `koanf:"tls"`
	// Authentication is the list of authentication modes. The values are
	// case-sensitive. rdpgw ignores values that it does not know.
	//   - `openid`: users sign in at an OpenID Connect IdP in a browser. Then
	//     they download an RDP file from `/connect`. Requires Caps.TokenAuth.
	//   - `local`: the client sends a user name and password with HTTP Basic
	//     authentication. rdpgw-auth checks them with PAM. `basic` is another
	//     name for `local`.
	//   - `ntlm`: the client authenticates with NTLM. rdpgw-auth checks the
	//     credentials against its `Users` list.
	//   - `kerberos`: the client authenticates with Kerberos (SPNEGO).
	//   - `header`: a reverse proxy authenticates the user and sends the user
	//     name in an HTTP header.
	//
	// You can set more than one mode. You cannot set `ntlm` and `kerberos`
	// together: rdpgw refuses to start.
	//
	// With `openid` together with `local`, `ntlm` or `kerberos`, the gateway
	// asks for both: the HTTP sign-in and the PAA token. `openid` requires
	// Caps.TokenAuth, and Caps.TokenAuth applies to every gateway client.
	// Thus each client must use an RDP file from `/connect`; a client
	// without such a file cannot connect.
	//
	// rdpgw does not start with `openid` and `header` together.
	//
	// The default is `openid`. Thus, without this key, rdpgw needs
	// OpenId.ProviderUrl and stops when it cannot reach the IdP.
	Authentication []string `koanf:"authentication"`
	// AuthSocket is the path of the Unix socket of rdpgw-auth. rdpgw uses
	// it for `local` and `ntlm`. Set the same path in the `--socket` flag of
	// rdpgw-auth.
	AuthSocket string `koanf:"authsocket"`
	// BasicAuthTimeout is the time in seconds that rdpgw waits for an answer
	// from rdpgw-auth. It applies to `local` and `ntlm`.
	BasicAuthTimeout int `koanf:"basicauthtimeout"`
	// AllowedDestinationPorts is the list of TCP ports that
	// Server.HostSelection `any` can connect to. An empty list means port 3389
	// only. A host without a port means port 3389.
	//
	// rdpgw checks the port when it makes the RDP file, and again when the
	// client opens the channel. rdpgw ignores this key for the other values
	// of Server.HostSelection.
	//configdoc:default empty list (port 3389 only)
	AllowedDestinationPorts []int `koanf:"alloweddestinationports"`
	// AllowPrivateDestinations lets Server.HostSelection `any` connect to
	// loopback, private (RFC 1918 and IPv6 ULA), link-local, unspecified
	// and multicast addresses, and to the shared address space
	// `100.64.0.0/10`. When it is false, rdpgw refuses these addresses. It
	// also refuses NAT64 addresses (`64:ff9b::/96`) that contain an IPv4
	// address of these ranges. For a host name, rdpgw refuses the name
	// when one of its addresses is in these ranges. rdpgw checks the host
	// when it makes the RDP file, and it checks each address when it
	// connects. rdpgw ignores this key for the other values of
	// Server.HostSelection.
	//
	// Security: when it is true, each authenticated user can reach each
	// host that rdpgw can reach on an allowed port. This includes hosts on
	// your internal network. Set it to true only when all users can have
	// this access.
	AllowPrivateDestinations bool `koanf:"allowprivatedestinations"`
	// TrustedProxies is the list of reverse proxies, as CIDR ranges, for
	// example `10.0.0.0/24`. When a request comes from an address in these
	// ranges, rdpgw takes the client IP address from the `X-Forwarded-For`
	// headers: it is the last address that is not in these ranges. For
	// other requests, rdpgw ignores `X-Forwarded-For` and uses the TCP peer
	// address. rdpgw stops when an entry is not a valid CIDR range.
	//
	// rdpgw uses the client IP address for Security.VerifyClientIp and to
	// select Server.GatewayAddressIPv4 or Server.GatewayAddressIPv6.
	// Header.TrustedProxies is a different key.
	//
	// Security: add each proxy between the client and rdpgw. Versions
	// before 3.1.3 need a proxy that replaces the `X-Forwarded-For` header
	// that the client sent.
	TrustedProxies []string `koanf:"trustedproxies"`
}

// KerberosConfig holds the settings of Kerberos authentication and of the
// KDC proxy. rdpgw uses this section only when Server.Authentication
// contains `kerberos`.
type KerberosConfig struct {
	// Keytab is the path of the keytab file with the key of the service
	// principal of the gateway. rdpgw stops when it cannot load the file.
	//configdoc:required When Server.Authentication contains `kerberos`. Message: `kerberos is configured but no keytab was specified`.
	Keytab string `koanf:"keytab"`
	// Krb5Conf is the path of the krb5.conf file. The KDC proxy at
	// `/KdcProxy` uses it to find the KDCs. Empty means `/etc/krb5.conf`. rdpgw
	// stops when it cannot load the file.
	//configdoc:default `/etc/krb5.conf`
	Krb5Conf string `koanf:"krb5conf"`
}

// OpenIDConfig holds the settings of OpenID Connect authentication. rdpgw
// uses this section only when Server.Authentication contains `openid`.
//
// At the IdP, register the redirect URL `https://<gateway address>/callback`,
// with the address from Server.GatewayAddress. rdpgw requests the scopes
// `openid`, `profile` and `email`.
type OpenIDConfig struct {
	// ProviderUrl is the issuer URL of the IdP. At start, rdpgw reads the
	// discovery document of the IdP from this URL. When this fails, rdpgw
	// stops with `Cannot get oidc provider`.
	//configdoc:required When Server.Authentication contains `openid`.
	ProviderUrl string `koanf:"providerurl"`
	// ClientId is the client ID of rdpgw at the IdP. rdpgw accepts only ID
	// tokens with this client ID in the audience.
	ClientId string `koanf:"clientid"`
	// ClientSecret is the client secret of rdpgw at the IdP.
	ClientSecret string `koanf:"clientsecret"`
	// UsernameClaim is the claim of the ID token that holds the user name.
	// When it is empty, rdpgw uses the first claim that is present of
	// `preferred_username`, `unique_name`, `upn` and `username`.
	//
	// rdpgw accepts the `email` claim only when the `email_verified` claim
	// is true. Many IdPs let users change their email address.
	UsernameClaim string `koanf:"usernameclaim"`
}

// HeaderConfig holds the settings of header authentication. A reverse proxy
// authenticates the user and sends the identity in HTTP headers. rdpgw uses
// this section only when Server.Authentication contains `header`.
//
// rdpgw reads the headers only for the web interface, `/connect` and
// `/api/v1`. On the gateway endpoint, the PAA token in the RDP file
// authenticates the client. Thus keep Caps.TokenAuth set to true.
type HeaderConfig struct {
	// UserHeader is the name of the HTTP header that holds the user name,
	// for example `X-Forwarded-User`.
	//configdoc:required When Server.Authentication contains `header`. Message: `header authentication is configured but no user header was specified`.
	UserHeader string `koanf:"userheader"`
	// UserIdHeader is the name of an optional HTTP header that holds a user
	// ID. rdpgw stores the value with the identity of the user.
	UserIdHeader string `koanf:"useridheader"`
	// EmailHeader is the name of an optional HTTP header that holds the
	// email address of the user.
	EmailHeader string `koanf:"emailheader"`
	// DisplayNameHeader is the name of an optional HTTP header that holds
	// the display name of the user.
	DisplayNameHeader string `koanf:"displaynameheader"`
	// TrustedProxies is the list of proxies, as CIDR ranges, that can send
	// Header.UserHeader. rdpgw accepts the headers only when the TCP peer
	// address of the request is in these ranges. rdpgw does not use
	// `X-Forwarded-For` for this check. rdpgw stops when an entry is not a
	// valid CIDR range.
	//
	// Security: each host in these ranges can sign in as any user. Make the
	// ranges as small as possible. Configure the proxy to remove these
	// headers from client requests.
	//configdoc:required When Server.Authentication contains `header`. Message: `` header authentication is enabled but `header.trustedproxies` is empty; refusing to start in an exploitable configuration ``.
	TrustedProxies []string `koanf:"trustedproxies"`
}

// RDGCapsConfig holds the capabilities and policies that the gateway sends
// to the client in the RD Gateway protocol.
//
// Security: the client enforces Caps.IdleTimeout and the redirection keys.
// rdpgw only sends them. A modified client can ignore them. To enforce a
// redirection policy, also configure it on the RDP host.
type RDGCapsConfig struct {
	// SmartCardAuth tells the client in the handshake that the gateway
	// accepts smart card authentication. rdpgw does not check a smart card
	// itself.
	SmartCardAuth bool `koanf:"smartcardauth"`
	// TokenAuth makes the gateway require a PAA token from each client.
	// rdpgw puts the token in each RDP file that it serves from `/connect`.
	// The token holds the user name, the RDP host and the client IP
	// address. It expires after 5 minutes. The gateway connects the client
	// only to the RDP host in the token.
	//
	// `openid` and Server.HostSelection `signed` require true. rdpgw refuses
	// to start otherwise. Keep true
	// with `header`, because the token is the only authentication on the
	// gateway endpoint for `openid` and `header`.
	//
	// `local`, `ntlm` and `kerberos` have no `/connect`. Thus their clients
	// have no token. When Server.Authentication contains only these modes,
	// set false. With true, the gateway refuses these clients in the
	// handshake, with a message that ends in "the client does not support
	// them". These modes authenticate the client on the gateway endpoint.
	// With false, `/connect` does not work.
	TokenAuth bool `koanf:"tokenauth"`
	// IdleTimeout is the idle time in minutes after which the client must
	// disconnect. 0 means no limit. rdpgw does not close idle connections
	// itself.
	IdleTimeout int `koanf:"idletimeout"`
	// RedirectAll tells the client that it can redirect all device types.
	// When it is true, rdpgw ignores the `Caps.Enable*` keys.
	// Caps.DisableRedirect has priority over this key.
	RedirectAll bool `koanf:"redirectall"`
	// DisableRedirect tells the client to disable all device redirection.
	// This key has priority over all other redirection keys.
	DisableRedirect bool `koanf:"disableredirect"`
	// EnableClipboard tells the client that it can redirect the clipboard.
	// rdpgw ignores it when Caps.RedirectAll or Caps.DisableRedirect is
	// true.
	EnableClipboard bool `koanf:"enableclipboard"`
	// EnablePrinter tells the client that it can redirect printers. The
	// conditions of Caps.EnableClipboard also apply to this key.
	EnablePrinter bool `koanf:"enableprinter"`
	// EnablePort tells the client that it can redirect serial and parallel
	// ports. The conditions of Caps.EnableClipboard also apply to this key.
	EnablePort bool `koanf:"enableport"`
	// EnablePnp tells the client that it can redirect Plug and Play
	// devices. The conditions of Caps.EnableClipboard also apply to this
	// key.
	EnablePnp bool `koanf:"enablepnp"`
	// EnableDrive tells the client that it can redirect drives. The
	// conditions of Caps.EnableClipboard also apply to this key.
	EnableDrive bool `koanf:"enabledrive"`
}

// SecurityConfig holds the keys of the tokens that rdpgw makes and checks,
// and the check of the client IP address. See the section about secrets.
type SecurityConfig struct {
	// PAATokenEncryptionKey has no effect in this version. rdpgw signs PAA
	// tokens with Security.PAATokenSigningKey but does not encrypt them.
	// rdpgw still refuses to start when it has an example value.
	//configdoc:default random at each start
	PAATokenEncryptionKey string `koanf:"paatokenencryptionkey"`
	// PAATokenSigningKey is the HMAC-SHA256 key that signs and checks the
	// PAA tokens of Caps.TokenAuth. Use exactly 32 characters. Set the same
	// value on all rdpgw instances.
	//configdoc:default random at each start
	PAATokenSigningKey string `koanf:"paatokensigningkey"`
	// UserTokenEncryptionKey is the key that encrypts user tokens. Use
	// exactly 32 characters. rdpgw uses it only when
	// Security.EnableUserToken is true.
	//configdoc:default random at each start when Security.EnableUserToken is true, else empty
	UserTokenEncryptionKey string `koanf:"usertokenencryptionkey"`
	// UserTokenSigningKey is an optional HMAC-SHA256 key. When you set it,
	// rdpgw signs each user token before it encrypts the token. A signed
	// token is longer. rdpgw logs a warning when a token is longer than 511
	// characters.
	UserTokenSigningKey string `koanf:"usertokensigningkey"`
	// QueryTokenSigningKey is the HMAC-SHA256 key that checks the host
	// tokens of Server.HostSelection `signed`. rdpgw accepts each value that
	// is not empty. Use at least 32 random characters.
	//configdoc:required When Server.HostSelection is `signed`. Message: `` host selection is set to `signed` but `querytokensigningkey` is not set ``.
	QueryTokenSigningKey string `koanf:"querytokensigningkey"`
	// QueryTokenIssuer is the issuer (`iss` claim) that rdpgw requires in the
	// host tokens of Server.HostSelection `signed`. When it is empty, rdpgw
	// accepts each issuer.
	QueryTokenIssuer string `koanf:"querytokenissuer"`
	// VerifyClientIp makes the gateway check that the client connects from
	// the IP address that downloaded the RDP file. The gateway refuses the
	// client when the addresses are different. rdpgw uses this key only
	// when Caps.TokenAuth is true.
	//
	// Behind a reverse proxy, set Server.TrustedProxies. Otherwise, rdpgw
	// sees the address of the proxy for all clients.
	//
	// Security: when it is false, a person who gets the RDP file can use it
	// from a different address until the token expires.
	VerifyClientIp bool `koanf:"verifyclientip"`
	// ClientIpPrefixV4 relaxes the Security.VerifyClientIp check for IPv4. When it
	// is not 0, the client matches when its address and the address that
	// downloaded the RDP file share the first Security.ClientIpPrefixV4 bits. Use it
	// for clients behind carrier-grade NAT, whose address can change
	// between the download and the connection. The value must be 0 (exact
	// match) or from 16 to 32. rdpgw logs a warning below 24.
	//
	// Security: all clients in the prefix can use the RDP file until the
	// token expires, 5 minutes after the download. Behind CGNAT, the carrier
	// shares the prefix with other subscribers. Use the longest prefix that
	// works: /24 for IPv4.
	ClientIpPrefixV4 int `koanf:"clientipprefixv4"`
	// ClientIpPrefixV6 is the same as Security.ClientIpPrefixV4 for IPv6. The value
	// must be 0 (exact match) or from 32 to 128. rdpgw logs a warning below
	// 48. Use 64 when clients rotate privacy addresses.
	ClientIpPrefixV6 int `koanf:"clientipprefixv6"`
	// EnableUserToken makes rdpgw make an encrypted user token for each RDP
	// file. rdpgw replaces `{{ token }}` in Client.UsernameTemplate with the
	// token. The token holds the user name and expires after 5 minutes.
	//
	// The endpoint `/tokeninfo?access_token=<token>` decrypts a token and
	// returns its claims as JSON. It requires no other authentication.
	EnableUserToken bool `koanf:"enableusertoken"`
}

// ClientConfig holds the settings of the RDP files that rdpgw serves from
// `/connect`.
type ClientConfig struct {
	// Defaults is the path of an RDP file that rdpgw uses as the template
	// for each RDP file that it serves. rdpgw reads the file at each
	// download. rdpgw always sets the user name, the domain, the full
	// address and the gateway settings itself. Empty means built-in
	// defaults. When rdpgw cannot read the file, the download fails with
	// `unable to load RDP template`.
	//configdoc:default built-in defaults
	Defaults string `koanf:"defaults"`
	// UsernameTemplate sets the user name in the RDP file. rdpgw replaces
	// `{{ username }}` with the user name. With Security.EnableUserToken,
	// rdpgw replaces `{{ token }}` with the user token. Empty means the user
	// name.
	//
	// The template must contain `{{ username }}`. Otherwise, each download
	// fails with `invalid server configuration`.
	UsernameTemplate string `koanf:"usernametemplate"`
	// SplitUserDomain splits a user name of the form `user@domain`. rdpgw
	// writes `user` as the user name and `domain` as the domain in the RDP
	// file. The PAA token also holds only `user`.
	SplitUserDomain bool `koanf:"splituserdomain"`
	// NoUsername makes rdpgw leave the user name and the domain out of the
	// RDP file.
	NoUsername bool `koanf:"nousername"`
	// SigningCert is the path of a certificate file in PEM format. rdpgw
	// signs each RDP file with this certificate. Set Client.SigningCert and
	// Client.SigningKey together. rdpgw stops when it cannot load them.
	SigningCert string `koanf:"signingcert"`
	// SigningKey is the path of the private key file for
	// Client.SigningCert, in PEM format.
	SigningKey string `koanf:"signingkey"`
	// RdpOverridableKeys is the list of RDP settings that users can set with
	// query parameters of `/connect`, for example `/connect?usemultimon=1`.
	// An empty list disables these overrides. rdpgw compares the names in
	// lower case and without spaces. Thus `use multimon` and `usemultimon`
	// are the same.
	//
	// rdpgw refuses a download with a query parameter that is an RDP
	// setting but not in this list. rdpgw sets the gateway settings, the
	// full address and the user name after the overrides. Users cannot
	// change these.
	RdpOverridableKeys []string `koanf:"rdpoverridablekeys"`
}

func ToCamel(s string) string {
	s = strings.TrimSpace(s)
	n := strings.Builder{}
	n.Grow(len(s))
	var capNext bool = true
	for i, v := range []byte(s) {
		vIsCap := v >= 'A' && v <= 'Z'
		vIsLow := v >= 'a' && v <= 'z'
		if capNext {
			if vIsLow {
				v += 'A'
				v -= 'a'
			}
		} else if i == 0 {
			if vIsCap {
				v += 'a'
				v -= 'A'
			}
		}
		if vIsCap || vIsLow {
			n.WriteByte(v)
			capNext = false
		} else if vIsNum := v >= '0' && v <= '9'; vIsNum {
			n.WriteByte(v)
			capNext = true
		} else {
			capNext = v == '_' || v == ' ' || v == '-' || v == '.'
			if v == '.' {
				n.WriteByte(v)
			}
		}
	}
	return n.String()
}

var Conf Configuration

// defaults are the values of options that are not set in the
// configuration file or the environment.
var defaults = map[string]interface{}{
	"server.tls":                 "auto",
	"server.port":                443,
	"server.bindaddress":         "",
	"server.sessionstore":        "cookie",
	"server.hostselection":       "roundrobin",
	"server.authentication":      "openid",
	"server.authsocket":          "/tmp/rdpgw-auth.sock",
	"server.basicauthtimeout":    5,
	"client.networkautodetect":   1,
	"client.bandwidthautodetect": 1,
	"security.verifyclientip":    true,
	"caps.tokenauth":             true,
}

func Load(configFile string) Configuration {
	c, err := load(configFile)
	if err != nil {
		log.Fatalf("refusing to start: %s", err)
	}
	Conf = c

	if err := clientip.Validate(Conf.Security.ClientIpPrefixV4, Conf.Security.ClientIpPrefixV6); err != nil {
		log.Fatalf("invalid configuration: %s", err)
	}

	if len(Conf.Security.PAATokenEncryptionKey) != 32 {
		Conf.Security.PAATokenEncryptionKey, _ = security.GenerateRandomString(32)
		log.Printf("No valid `security.paatokenencryptionkey` specified (empty or not 32 characters). Setting to random")
	}

	if len(Conf.Security.PAATokenSigningKey) != 32 {
		Conf.Security.PAATokenSigningKey, _ = security.GenerateRandomString(32)
		log.Printf("No valid `security.paatokensigningkey` specified (empty or not 32 characters). Setting to random")
	}

	if Conf.Security.EnableUserToken {
		if len(Conf.Security.UserTokenEncryptionKey) != 32 {
			Conf.Security.UserTokenEncryptionKey, _ = security.GenerateRandomString(32)
			log.Printf("No valid `security.usertokenencryptionkey` specified (empty or not 32 characters). Setting to random")
		}
	}

	if len(Conf.Server.SessionKey) != 32 {
		Conf.Server.SessionKey, _ = security.GenerateRandomString(32)
		log.Printf("No valid `server.sessionkey` specified (empty or not 32 characters). Setting to random")
	}

	if len(Conf.Server.SessionEncryptionKey) != 32 {
		Conf.Server.SessionEncryptionKey, _ = security.GenerateRandomString(32)
		log.Printf("No valid `server.sessionencryptionkey` specified (empty or not 32 characters). Setting to random")
	}

	if Conf.Server.HostSelection == "signed" && len(Conf.Security.QueryTokenSigningKey) == 0 {
		log.Fatalf("host selection is set to `signed` but `querytokensigningkey` is not set")
	}

	if Conf.Server.HostSelection == "signed" && !Conf.Caps.TokenAuth {
		log.Fatalf("host selection is set to `signed` but `caps.tokenauth` is disabled; the signed host is carried in the PAA token")
	}

	if Conf.Server.BasicAuthEnabled() && Conf.Server.Tls == "disable" {
		log.Fatalf("basicauth=local and tls=disable are mutually exclusive")
	}

	if Conf.Server.NtlmEnabled() && Conf.Server.KerberosEnabled() {
		log.Fatalf("ntlm and kerberos authentication are not stackable")
	}

	if !Conf.Caps.TokenAuth && Conf.Server.OpenIDEnabled() {
		log.Fatalf("openid is configured but tokenauth disabled")
	}

	if Conf.Server.OpenIDEnabled() && Conf.Server.HeaderEnabled() {
		log.Fatalf("openid and header authentication cannot be enabled together")
	}

	if err := checkHeaderTokenAuth(&Conf); err != nil {
		log.Fatalf("%s", err)
	}

	if Conf.Server.KerberosEnabled() && Conf.Kerberos.Keytab == "" {
		log.Fatalf("kerberos is configured but no keytab was specified")
	}

	if Conf.Server.HeaderEnabled() && Conf.Header.UserHeader == "" {
		log.Fatalf("header authentication is configured but no user header was specified")
	}

	return Conf
}

// load reads the defaults, the configuration file and the environment, in
// that order, and decodes them. Option names are not case sensitive. It
// returns an error when a value has the wrong type, when one source sets
// an option under two spellings, or when a key is a published placeholder.
func load(configFile string) (Configuration, error) {
	var c Configuration
	k := koanf.New(".")
	if err := k.Load(confmap.Provider(defaults, "."), nil); err != nil {
		return c, err
	}

	if _, err := os.Stat(configFile); os.IsNotExist(err) {
		log.Printf("Config file %s not found, using defaults and environment", configFile)
	} else {
		f := koanf.New(".")
		if err := f.Load(file.Provider(configFile), yaml.Parser()); err != nil {
			return c, fmt.Errorf("loading config from file: %w", err)
		}
		if err := mergeLower(k, f, configFile); err != nil {
			return c, err
		}
	}

	e := koanf.New(".")
	if err := e.Load(env.ProviderWithValue("RDPGW_", ".", func(s string, v string) (string, interface{}) {
		key := strings.Replace(strings.ToLower(strings.TrimPrefix(s, "RDPGW_")), "__", ".", -1)
		key = ToCamel(key)

		v = strings.Trim(v, " ")

		// A list option takes its items separated by spaces. Other
		// options keep the value as it is, spaces included.
		if listOptions[strings.ToLower(key)] && strings.Contains(v, " ") {
			return key, strings.Fields(v)
		}
		return key, v

	}), nil); err != nil {
		return c, fmt.Errorf("loading config from environment: %w", err)
	}
	if err := mergeLower(k, e, "the environment"); err != nil {
		return c, err
	}

	koanfTag := koanf.UnmarshalConf{Tag: "koanf"}
	sections := []struct {
		name string
		out  interface{}
	}{
		{"server", &c.Server},
		{"openid", &c.OpenId},
		{"header", &c.Header},
		{"caps", &c.Caps},
		{"security", &c.Security},
		{"client", &c.Client},
		{"kerberos", &c.Kerberos},
	}
	for _, sec := range sections {
		if err := k.UnmarshalWithConf(sec.name, sec.out, koanfTag); err != nil {
			return c, fmt.Errorf("%s: %w", sec.name, err)
		}
	}

	if err := checkDefaultSecrets(&c); err != nil {
		return c, err
	}
	return c, nil
}

// listOptions holds the lower-case names, as section.option, of the
// options of Configuration that are lists.
var listOptions = func() map[string]bool {
	m := map[string]bool{}
	top := reflect.TypeOf(Configuration{})
	for i := 0; i < top.NumField(); i++ {
		sec := top.Field(i)
		if sec.Type.Kind() != reflect.Struct {
			continue
		}
		for j := 0; j < sec.Type.NumField(); j++ {
			f := sec.Type.Field(j)
			if f.Type.Kind() == reflect.Slice {
				m[strings.ToLower(sec.Tag.Get("koanf")+"."+f.Tag.Get("koanf"))] = true
			}
		}
	}
	return m
}()

// mergeLower copies every option of src into k under its lower-case name,
// so that each spelling of a name sets the same option. A source that
// sets one option under two spellings is an error, because only one of
// the two values could apply.
func mergeLower(k *koanf.Koanf, src *koanf.Koanf, source string) error {
	keys := src.Keys()
	sort.Strings(keys)
	seen := make(map[string]string, len(keys))
	for _, key := range keys {
		lower := strings.ToLower(key)
		if first, ok := seen[lower]; ok {
			return fmt.Errorf("%s sets %s twice, as %q and %q; keep one", source, lower, first, key)
		}
		seen[lower] = key
		if err := k.Set(lower, src.Get(key)); err != nil {
			return fmt.Errorf("%s: %s: %w", source, key, err)
		}
	}
	return nil
}

// ParseGatewayAddress parses a gateway address given as a host, host:port
// or URL. Without a scheme it defaults to https.
func ParseGatewayAddress(address string) (*url.URL, error) {
	if !strings.Contains(address, "//") {
		address = "//" + address
	}
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "" {
		u.Scheme = "https"
	}
	return u, nil
}

// FamilyGatewayAddresses parses Server.GatewayAddressIPv4 and
// Server.GatewayAddressIPv6, each a host name with an optional port. It
// returns nil for an address that is not set. The addresses only apply
// when the PAA token is bound to the client ip (Caps.TokenAuth and
// Security.VerifyClientIp): without that binding a client that downloads
// over IPv6 can connect over IPv4, and an IPv6-only name would only break
// clients without a working IPv6 path. Otherwise both are nil.
func (c *Configuration) FamilyGatewayAddresses() (v4, v6 *url.URL, err error) {
	if v4, err = familyGatewayAddress("gatewayaddressipv4", c.Server.GatewayAddressIPv4); err != nil {
		return nil, nil, err
	}
	if v6, err = familyGatewayAddress("gatewayaddressipv6", c.Server.GatewayAddressIPv6); err != nil {
		return nil, nil, err
	}
	if (v4 != nil || v6 != nil) && !(c.Caps.TokenAuth && c.Security.VerifyClientIp) {
		log.Printf("Ignoring server.gatewayaddressipv4 and server.gatewayaddressipv6: " +
			"they only apply when caps.tokenauth and security.verifyclientip are enabled")
		return nil, nil, nil
	}
	return v4, v6, nil
}

// familyGatewayAddress parses an optional per address family gateway
// address. It returns nil when the address is not set.
func familyGatewayAddress(key string, address string) (*url.URL, error) {
	if address == "" {
		return nil, nil
	}
	u, err := ParseGatewayAddress(address)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("server.%s: invalid gateway address %q", key, address)
	}
	return u, nil
}

// checkHeaderTokenAuth refuses header authentication as the only method
// without Caps.TokenAuth. The proxy authenticates the web pages, and the
// gateway endpoint then relies on the PAA token.
func checkHeaderTokenAuth(c *Configuration) error {
	s := &c.Server
	if s.HeaderEnabled() && !c.Caps.TokenAuth &&
		!s.KerberosEnabled() && !s.BasicAuthEnabled() && !s.NtlmEnabled() {
		return fmt.Errorf("header authentication is configured but tokenauth disabled; " +
			"enable caps.tokenauth or add kerberos, local or ntlm for the gateway")
	}
	return nil
}

func (s *ServerConfig) OpenIDEnabled() bool {
	return s.matchAuth("openid")
}

func (s *ServerConfig) KerberosEnabled() bool {
	return s.matchAuth("kerberos")
}

func (s *ServerConfig) BasicAuthEnabled() bool {
	return s.matchAuth("local") || s.matchAuth("basic")
}

func (s *ServerConfig) NtlmEnabled() bool {
	return s.matchAuth("ntlm")
}

func (s *ServerConfig) HeaderEnabled() bool {
	return s.matchAuth("header")
}

func (s *ServerConfig) matchAuth(needle string) bool {
	for _, q := range s.Authentication {
		if q == needle {
			return true
		}
	}
	return false
}
