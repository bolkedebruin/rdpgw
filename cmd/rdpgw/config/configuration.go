package config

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

type Configuration struct {
	Server   ServerConfig   `koanf:"server"`
	OpenId   OpenIDConfig   `koanf:"openid"`
	Kerberos KerberosConfig `koanf:"kerberos"`
	Header   HeaderConfig   `koanf:"header"`
	Caps     RDGCapsConfig  `koanf:"caps"`
	Security SecurityConfig `koanf:"security"`
	Client   ClientConfig   `koanf:"client"`
}

type ServerConfig struct {
	GatewayAddress string `koanf:"gatewayaddress"`
	// GatewayAddressIPv4 and GatewayAddressIPv6 replace GatewayAddress in
	// rdp files downloaded over that address family. Point each at a name
	// with only A or only AAAA records: VerifyClientIp binds the token to
	// the download address, so a dual-stack client must reach the gateway
	// over the same family. They only apply with Caps.TokenAuth and
	// Security.VerifyClientIp enabled.
	GatewayAddressIPv4   string   `koanf:"gatewayaddressipv4"`
	GatewayAddressIPv6   string   `koanf:"gatewayaddressipv6"`
	Port                 int      `koanf:"port"`
	BindAddress          string   `koanf:"bindaddress"`
	CertFile             string   `koanf:"certfile"`
	KeyFile              string   `koanf:"keyfile"`
	Hosts                []string `koanf:"hosts"`
	HostSelection        string   `koanf:"hostselection"`
	SessionKey           string   `koanf:"sessionkey"`
	SessionEncryptionKey string   `koanf:"sessionencryptionkey"`
	SessionStore         string   `koanf:"sessionstore"`
	MaxSessionLength     int      `koanf:"maxsessionlength"`
	SendBuf              int      `koanf:"sendbuf"`
	ReceiveBuf           int      `koanf:"receivebuf"`
	Tls                  string   `koanf:"tls"`
	Authentication       []string `koanf:"authentication"`
	AuthSocket           string   `koanf:"authsocket"`
	BasicAuthTimeout     int      `koanf:"basicauthtimeout"`
	// AllowedDestinationPorts gates the TCP ports `hostselection: any` may
	// forward to. Empty defaults to {3389}. Ignored for the curated host
	// modes (roundrobin, signed, unsigned).
	AllowedDestinationPorts []int `koanf:"alloweddestinationports"`
	// AllowPrivateDestinations, when true, lets `hostselection: any`
	// forward to loopback, RFC1918, link-local, and IPv6 ULA targets.
	// Default false.
	AllowPrivateDestinations bool `koanf:"allowprivatedestinations"`
	// TrustedProxies is the CIDR allow-list of upstream proxies whose
	// X-Forwarded-For header is honored when deriving the client IP.
	// Empty (the default) makes the gateway ignore X-Forwarded-For
	// entirely and use r.RemoteAddr.
	TrustedProxies []string `koanf:"trustedproxies"`
}

type KerberosConfig struct {
	Keytab   string `koanf:"keytab"`
	Krb5Conf string `koanf:"krb5conf"`
}

type OpenIDConfig struct {
	ProviderUrl  string `koanf:"providerurl"`
	ClientId     string `koanf:"clientid"`
	ClientSecret string `koanf:"clientsecret"`
	// UsernameClaim is the ID token claim that holds the username. When it is
	// empty, the first of preferred_username, unique_name, upn and username
	// that is present is used.
	UsernameClaim string `koanf:"usernameclaim"`
}

type HeaderConfig struct {
	UserHeader      string `koanf:"userheader"`
	UserIdHeader    string `koanf:"useridheader"`
	EmailHeader     string `koanf:"emailheader"`
	DisplayNameHeader string `koanf:"displaynameheader"`
	// TrustedProxies is the CIDR allow-list of upstream proxies allowed to
	// stamp UserHeader (and friends). Empty disables header auth at runtime.
	TrustedProxies  []string `koanf:"trustedproxies"`
}

type RDGCapsConfig struct {
	SmartCardAuth   bool `koanf:"smartcardauth"`
	TokenAuth       bool `koanf:"tokenauth"`
	IdleTimeout     int  `koanf:"idletimeout"`
	RedirectAll     bool `koanf:"redirectall"`
	DisableRedirect bool `koanf:"disableredirect"`
	EnableClipboard bool `koanf:"enableclipboard"`
	EnablePrinter   bool `koanf:"enableprinter"`
	EnablePort      bool `koanf:"enableport"`
	EnablePnp       bool `koanf:"enablepnp"`
	EnableDrive     bool `koanf:"enabledrive"`
}

type SecurityConfig struct {
	PAATokenEncryptionKey  string `koanf:"paatokenencryptionkey"`
	PAATokenSigningKey     string `koanf:"paatokensigningkey"`
	UserTokenEncryptionKey string `koanf:"usertokenencryptionkey"`
	UserTokenSigningKey    string `koanf:"usertokensigningkey"`
	QueryTokenSigningKey   string `koanf:"querytokensigningkey"`
	QueryTokenIssuer       string `koanf:"querytokenissuer"`
	VerifyClientIp         bool   `koanf:"verifyclientip"`
	ClientIpPrefixV4       int    `koanf:"clientipprefixv4"`
	ClientIpPrefixV6       int    `koanf:"clientipprefixv6"`
	EnableUserToken        bool   `koanf:"enableusertoken"`
}

type ClientConfig struct {
	Defaults string `koanf:"defaults"`
	// kept for backwards compatibility
	UsernameTemplate string `koanf:"usernametemplate"`
	SplitUserDomain  bool   `koanf:"splituserdomain"`
	NoUsername       bool   `koanf:"nousername"`
	SigningCert      string `koanf:"signingcert"`
	SigningKey       string `koanf:"signingkey"`
	// RdpOverridableKeys is the operator allow-list of RDP setting keys that
	// the /connect endpoint may override from URL query parameters. Empty
	// disables URL-based overrides. Entries are normalized (lowercase, no
	// whitespace), so "use multimon" and "usemultimon" are equivalent.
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
