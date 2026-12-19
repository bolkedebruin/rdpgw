package main

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// envDescriptions describes the environment variables that the code reads
// directly with os.Getenv or os.LookupEnv. configdoc fails when the code
// reads a variable that is not in this map, so that each one gets a
// description.
var envDescriptions = map[string]string{
	"SSLKEYLOGFILE": "Path of a file. rdpgw writes the TLS session keys of each connection to this file, " +
		"in the NSS key log format. Use it only to debug TLS with a tool such as Wireshark. " +
		"Anyone who can read the file can decrypt the captured traffic. " +
		"rdpgw reads it only when `Server.Tls` is not `disable`. " +
		"rdpgw stops when it cannot open the file.",
}

// anchor returns the anchor of a key heading: the lower-case key path
// without dots and brackets. Server.HostSelection -> serverhostselection.
func anchor(path string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(path) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		}
	}
	return b.String()
}

type renderer struct {
	buf    bytes.Buffer
	keys   map[string]bool
	linkRe *regexp.Regexp
}

func newRenderer(progs ...program) *renderer {
	r := &renderer{keys: map[string]bool{}}
	var paths []string
	for _, p := range progs {
		for _, s := range p.Sections {
			for _, k := range s.Keys {
				r.keys[k.Path] = true
				paths = append(paths, k.Path)
			}
		}
	}
	// longest first, so that Server.GatewayAddressIPv4 wins over Server.GatewayAddress
	sort.Slice(paths, func(i, j int) bool { return len(paths[i]) > len(paths[j]) })
	quoted := make([]string, len(paths))
	for i, p := range paths {
		quoted[i] = regexp.QuoteMeta(p)
	}
	r.linkRe = regexp.MustCompile("`?(" + strings.Join(quoted, "|") + ")`?")
	return r
}

func (r *renderer) p(format string, a ...interface{}) {
	fmt.Fprintf(&r.buf, format, a...)
	r.buf.WriteString("\n")
}

// l writes a line of prose and links the key paths in it.
func (r *renderer) l(format string, a ...interface{}) {
	r.buf.WriteString(r.link(fmt.Sprintf(format, a...), ""))
	r.buf.WriteString("\n")
}

// link replaces each known key path in s with a link to its heading.
// self is not linked, only set in code format.
func (r *renderer) link(s, self string) string {
	var out strings.Builder
	last := 0
	for _, m := range r.linkRe.FindAllStringSubmatchIndex(s, -1) {
		start, end := m[0], m[1]
		path := s[m[2]:m[3]]
		// a key path must not continue with a letter or digit: Server.Port, not Server.PortX
		if m[3] < len(s) && isWordChar(s[m[3]]) && end == m[3] {
			continue
		}
		if m[2] > 0 && isWordChar(s[m[2]-1]) && start == m[2] {
			continue
		}
		out.WriteString(s[last:start])
		if path == self {
			out.WriteString("`" + path + "`")
		} else {
			out.WriteString("[`" + path + "`](#" + anchor(path) + ")")
		}
		last = end
	}
	out.WriteString(s[last:])
	return strings.ReplaceAll(out.String(), "the section about secrets", "[Secrets](#secrets)")
}

func isWordChar(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// doc renders a Go doc comment as Markdown. Paragraphs are separated by
// blank lines. Lines that start with "- " are list items. Indented lines
// after a list item continue that item. A paragraph that starts with
// "Security:" or "Warning:" gets a bold label.
func (r *renderer) doc(text, self string) {
	paras := strings.Split(strings.TrimSpace(text), "\n\n")
	for _, para := range paras {
		lines := strings.Split(para, "\n")
		var prose []string
		var items []string
		flushProse := func() {
			if len(prose) > 0 {
				t := strings.Join(prose, " ")
				for _, label := range []string{"Security:", "Warning:"} {
					if strings.HasPrefix(t, label) {
						t = "**" + label + "**" + strings.TrimPrefix(t, label)
					}
				}
				r.p("%s", r.link(t, self))
				r.p("")
				prose = nil
			}
		}
		flushItems := func() {
			if len(items) > 0 {
				for _, it := range items {
					r.p("- %s", r.link(it, self))
				}
				r.p("")
				items = nil
			}
		}
		for _, l := range lines {
			trimmed := strings.TrimSpace(l)
			switch {
			case strings.HasPrefix(trimmed, "- "):
				flushProse()
				items = append(items, strings.TrimPrefix(trimmed, "- "))
			case len(items) > 0 && strings.HasPrefix(l, " "):
				items[len(items)-1] += " " + trimmed
			default:
				flushItems()
				prose = append(prose, trimmed)
			}
		}
		flushProse()
		flushItems()
	}
}

func defaultText(k key) string {
	var v string
	if k.HasDef {
		v = k.Default
		if s, err := strconv.Unquote(v); err == nil {
			v = s
		}
		if v == "" {
			v = "empty"
		} else {
			v = "`" + v + "`"
		}
	}
	switch {
	case v != "" && k.DefNote != "":
		return v + " (" + k.DefNote + ")"
	case k.DefNote != "":
		return k.DefNote
	case v != "":
		return v
	}
	switch k.GoType {
	case "bool":
		return "`false`"
	case "int":
		return "`0`"
	case "string":
		return "empty"
	}
	return "empty list"
}

func (r *renderer) keyTable(s section) {
	if s.Keys[0].Env != "" {
		r.p("| Key | Type | Default | Environment variable |")
		r.p("|---|---|---|---|")
	} else {
		r.p("| Key | Type | Default |")
		r.p("|---|---|---|")
	}
	for _, k := range s.Keys {
		name := "[`" + k.Path + "`](#" + anchor(k.Path) + ")"
		if k.Required != "" {
			name += " (required)"
		}
		if k.Env != "" {
			r.p("| %s | %s | %s | `%s` |", name, k.Type, r.link(defaultText(k), k.Path), k.Env)
		} else {
			r.p("| %s | %s | %s |", name, k.Type, r.link(defaultText(k), k.Path))
		}
	}
	r.p("")
}

func (r *renderer) key(k key) {
	r.p("### `%s`", k.Path)
	r.p("")
	r.p("- Type: %s", k.Type)
	r.p("- Default: %s", r.link(defaultText(k), k.Path))
	if k.Env != "" {
		r.p("- Environment variable: `%s`", k.Env)
	}
	if k.Required != "" {
		r.p("- Required: %s", r.link(k.Required, k.Path))
	}
	r.p("")
	text := k.Doc
	if strings.HasPrefix(text, k.Field+" ") {
		text = "`" + k.Path + "`" + strings.TrimPrefix(text, k.Field)
	}
	r.doc(text, k.Path)
}

func (r *renderer) flags(prog string, fl []cliFlag) {
	r.p("| Flag | Default | Description |")
	r.p("|---|---|---|")
	for _, f := range fl {
		var names []string
		if f.Short != "" {
			names = append(names, "`-"+f.Short+"`")
		}
		if f.Long != "" {
			names = append(names, "`--"+f.Long+"`")
		}
		def := "none"
		if f.Default != "" {
			def = "`" + f.Default + "`"
		}
		desc := f.Description
		if desc != "" {
			desc = strings.ToUpper(desc[:1]) + desc[1:]
			if !strings.HasSuffix(desc, ".") && !strings.HasSuffix(desc, ")") {
				desc += "."
			}
		}
		if f.Repeatable && !strings.Contains(desc, "repeatable") {
			desc += " You can give this flag more than one time."
		}
		r.p("| %s | %s | %s |", strings.Join(names, ", "), def, desc)
	}
	r.p("")
}

func render(gw, auth program, gwFlags, authFlags []cliFlag, envs []envVar) ([]byte, error) {
	r := newRenderer(gw, auth)

	r.p("<!-- Code generated by tools/configdoc. DO NOT EDIT. -->")
	r.p("<!-- Edit the doc comments in %s or %s, then run: go generate ./... -->", rdpgwConfigFile, authConfigFile)
	r.p("")
	r.p("# Configuration reference")
	r.p("")
	r.l("This page lists every configuration key of rdpgw and rdpgw-auth, their command-line flags and the environment variables that they read.")
	r.l("A tool makes this page from the source code. For each key, the type, the default and the environment variable come from the code.")
	r.l("The descriptions come from the doc comments in `%s` and `%s`.", rdpgwConfigFile, authConfigFile)
	r.p("")
	r.l("For examples of complete configuration files, see the how-to page of each authentication mode.")
	r.p("")

	r.p("## How rdpgw reads its configuration")
	r.p("")
	r.l("rdpgw reads its configuration from three sources. A later source replaces a value from an earlier source:")
	r.p("")
	r.l("1. The defaults in the code. The tables below show them.")
	r.l("2. The YAML file. The default path is `rdpgw.yaml` in the working directory. Use `--conf` to set a different path.")
	r.l("   If the file does not exist, rdpgw logs `Config file rdpgw.yaml not found, using defaults and environment` and continues.")
	r.l("3. Environment variables that start with `%s`.", gw.EnvPrefix)
	r.p("")
	r.l("A value from the environment overrides the same key in the YAML file.")
	r.l("rdpgw does not report a key name that it does not know. Check each key name against this page.")
	r.l("At start, rdpgw logs a message for each key that it replaces with a computed value.")
	r.l("rdpgw does not start when a value has the wrong type, or when one source sets a key under two spellings, for example `Tls` and `tls`. It also stops with a message for each error in the list below.")
	r.p("")

	r.p("### Spelling of keys in the YAML file")
	r.p("")
	r.l("Section names and key names are not case sensitive. For example, `HostSelection`, `hostselection` and `HOSTSELECTION` are the same key, and `Server` and `server` are the same section.")
	r.l("This page uses the spelling of the code. Set each key one time only: rdpgw does not start when the file sets a key two times with different spellings.")
	r.p("")

	r.p("### Environment variables")
	r.p("")
	r.l("Each key has an environment variable. The tables show its name. rdpgw makes the key from the name with these rules:")
	r.p("")
	r.l("1. rdpgw removes the `%s` prefix.", gw.EnvPrefix)
	r.l("2. A double underscore (`__`) separates the section from the key.")
	r.l("3. rdpgw removes each single underscore. Case is not important.")
	r.p("")
	r.l("For example, `RDPGW_SERVER__HOST_SELECTION` sets `Server.HostSelection`, and `RDPGW_OPEN_ID__PROVIDER_URL` sets `OpenId.ProviderUrl`.")
	r.p("")
	r.l("- Set each key with one variable only. For example, do not set `RDPGW_SERVER__HOST_SELECTION` and `RDPGW_SERVER__HOSTSELECTION` together: rdpgw does not start.")
	r.l("- For a list, separate the items with spaces: `RDPGW_SERVER__AUTHENTICATION=\"local ntlm\"`. rdpgw does not split a value at commas.")
	r.l("  Only list options split a value at spaces. A text option keeps the value with its spaces, for example `RDPGW_CLIENT__USERNAME_TEMPLATE=\"{{ username }}\"`.")
	r.p("")
	r.l("rdpgw-auth does not read environment variables for its configuration.")
	r.p("")

	r.p("### Secrets")
	r.p("")
	r.l("`Server.SessionKey`, `Server.SessionEncryptionKey`, `Security.PAATokenSigningKey`, `Security.PAATokenEncryptionKey` and `Security.UserTokenEncryptionKey` must be exactly 32 characters long.")
	r.l("If a value has a different length or is empty, rdpgw generates a random value at each start and logs a message, for example:")
	r.p("")
	r.p("```text")
	r.p("No valid `server.sessionkey` specified (empty or not 32 characters). Setting to random")
	r.p("```")
	r.p("")
	r.l("rdpgw makes a random `Security.UserTokenEncryptionKey` only when `Security.EnableUserToken` is true. `Security.PAATokenEncryptionKey` has no effect in this version.")
	r.l("A random key is safe, but it changes at each restart. Sessions and tokens from before the restart then become invalid.")
	r.l("If you run more than one rdpgw instance behind a load balancer, set the same keys on all instances.")
	r.p("")
	r.l("To make a key, use for example `openssl rand -hex 16`. This command writes 32 characters.")
	r.p("")
	if len(gw.Placeholders) > 0 {
		r.l("rdpgw refuses to start when a key or token key has one of these example values:")
		r.p("")
		for _, s := range gw.Placeholders {
			r.l("- `%s`", s)
		}
		r.p("")
	}

	r.p("### Errors that stop rdpgw at start")
	r.p("")
	r.l("The Required line of a key shows when rdpgw refuses to start without it. rdpgw also refuses to start in these cases:")
	r.p("")
	r.l("- `ntlm` and `kerberos` together in `Server.Authentication`. Message: `ntlm and kerberos authentication are not stackable`.")
	r.l("- `openid` in `Server.Authentication` with `Caps.TokenAuth` set to `false`. Message: `openid is configured but tokenauth disabled`.")
	r.l("- `openid` and `header` together in `Server.Authentication`. Message: `openid and header authentication cannot be enabled together`.")
	r.l("- `header` as the only gateway method in `Server.Authentication` (no `ntlm`, `local` or `kerberos`) with `Caps.TokenAuth` set to `false`. Message: `header authentication is configured but tokenauth disabled; enable caps.tokenauth or add kerberos, local or ntlm for the gateway`.")
	r.l("- `local` or `basic` in `Server.Authentication` with `Server.Tls` set to `disable`. Message: `basicauth=local and tls=disable are mutually exclusive`.")
	r.l("- `Server.GatewayAddress` is not a valid address. Message: `Cannot parse server gateway address <value> due to <error>`.")
	r.l("- `Server.GatewayAddressIPv4` or `Server.GatewayAddressIPv6` is not a valid address or has no host name. Message: `server.gatewayaddressipv4: invalid gateway address \"<value>\"` (or `gatewayaddressipv6`).")
	r.l("- rdpgw cannot parse the YAML file. Message: `refusing to start: loading config from file: <error>`.")
	r.p("")

	for _, s := range gw.Sections {
		r.p("## %s", s.Name)
		r.p("")
		r.doc(s.Doc, "")
		r.keyTable(s)
		for _, k := range s.Keys {
			r.key(k)
		}
	}

	r.p("## rdpgw command-line flags")
	r.p("")
	r.flags("rdpgw", gwFlags)

	r.p("## rdpgw-auth configuration")
	r.p("")
	r.p("rdpgw-auth reads a YAML file. The default path is `rdpgw-auth.yaml` in the working directory. Use `--conf` to set a different path.")
	r.p("If the file does not exist, rdpgw-auth logs `Config file rdpgw-auth.yaml not found, skipping config file` and continues without users.")
	r.p("rdpgw-auth stops when it cannot parse the file. Message: `Error loading config from file: <error>`.")
	r.p("Write the section names `Users` and `Ntlm` exactly as shown. With a different spelling, rdpgw-auth ignores the section and does not log a message.")
	r.p("")
	for _, s := range auth.Sections {
		r.doc(s.Doc, "")
		r.keyTable(s)
		for _, k := range s.Keys {
			r.key(k)
		}
	}
	r.p("## rdpgw-auth command-line flags")
	r.p("")
	r.flags("rdpgw-auth", authFlags)
	r.l("rdpgw-auth creates the socket with the file mode `0660`. It removes an old socket file at the same path before it starts.")
	r.l("On Linux, rdpgw-auth also checks the process that connects to the socket. It accepts the connection only in these cases:")
	r.p("")
	r.l("- The user ID of the process is the user ID of rdpgw-auth.")
	r.l("- The user ID of the process is a `--allow-uid` value.")
	r.l("- The primary group ID of the process is a `--allow-gid` value. rdpgw-auth does not check supplementary groups.")
	r.p("")
	r.l("On other operating systems, only the file mode controls access to the socket.")
	r.p("")

	r.p("## Other environment variables")
	r.p("")
	r.p("rdpgw and rdpgw-auth also read these environment variables:")
	r.p("")
	r.p("| Variable | Read in | Description |")
	r.p("|---|---|---|")
	seen := map[string]bool{}
	for _, e := range envs {
		if seen[e.Name] {
			continue
		}
		seen[e.Name] = true
		d, ok := envDescriptions[e.Name]
		if !ok {
			return nil, fmt.Errorf("%s reads environment variable %s: add a description to envDescriptions in tools/configdoc/render.go", e.File, e.Name)
		}
		r.p("| `%s` | `%s` | %s |", e.Name, e.File, r.link(d, ""))
	}
	r.p("")

	out := r.buf.Bytes()
	// one trailing newline
	out = append(bytes.TrimRight(out, "\n"), '\n')
	return out, nil
}
